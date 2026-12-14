"""Aplicação Flask do Amigo Secreto Natalino (salas públicas e links secretos)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
import urllib.parse
from collections.abc import Mapping
from datetime import date, datetime, timedelta, timezone
from typing import Any

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix

from app.repo import PostgresRepositorio, Repositorio
from app.sorteio import (
    MAX_EVENTO_LEN,
    MAX_LOCAL_LEN,
    MAX_NOME_LEN,
    MAX_PARTICIPANTES,
    MAX_VALOR_LEN,
    MIN_PARTICIPANTES,
    formatar_celular,
    limpar_texto,
    sortear,
    validar_participante,
)

RATE_LIMIT_SALAS_MAX = 10
RATE_LIMIT_SALAS_JANELA_SEG = 3600
MAX_TENTATIVAS_DIGITOS = 5
BLOQUEIO_DIGITOS_MIN = 15
LIMPEZA_INTERVALO_PADRAO_S = 21600


def _parse_bool(valor: str | None, padrao: bool = False) -> bool:
    if valor is None:
        return padrao
    return valor.strip().lower() in ("1", "true", "yes", "on")


def _tem_controle(texto: str) -> bool:
    return "\r" in texto or "\n" in texto or "\x00" in texto


def hash_token(token: str) -> str:
    """Calcula SHA-256 hexadecimal de um token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def derivar_token_participante(
    secret_key: str,
    sala_id: str,
    participante_id: str,
    nonce_sorteio: str,
) -> str:
    """Deriva o token secreto de participante via HMAC-SHA256 em base64url."""
    mensagem = f"{sala_id}:{participante_id}:{nonce_sorteio}".encode("utf-8")
    digest = hmac.new(secret_key.encode("utf-8"), mensagem, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def calcular_expiracao(data_troca: date | None, criada_em: datetime) -> datetime:
    """Calcula expiração: 30 dias após data_troca ou 60 dias após criação."""
    if data_troca is not None:
        base = datetime(data_troca.year, data_troca.month, data_troca.day, 23, 59, 59, tzinfo=timezone.utc)
        return base + timedelta(days=30)
    return criada_em + timedelta(days=60)


def montar_link_whatsapp(celular: str, nome: str, evento: str, link_absoluto: str) -> str:
    """Monta URL ``https://wa.me/...`` com a mensagem pronta codificada."""
    mensagem = (
        f"Oi {nome}! 🎄 Saiu o sorteio do amigo secreto {evento}. "
        f"Abra o link para ver quem você tirou (só abre uma vez!): {link_absoluto}"
    )
    return f"https://wa.me/{celular}?text={urllib.parse.quote(mensagem, safe='')}"


def montar_link_whatsapp_organizador(evento: str, link_organizador: str) -> str:
    """Monta URL ``https://wa.me/?text=...`` para o organizador guardar o próprio link."""
    mensagem = f"Link do painel do amigo secreto {evento}: {link_organizador}"
    return f"https://wa.me/?text={urllib.parse.quote(mensagem, safe='')}"


def _iniciais(nome: str) -> str:
    partes = [parte for parte in nome.strip().split() if parte]
    if not partes:
        return "?"
    if len(partes) == 1:
        return partes[0][:2].upper()
    return (partes[0][0] + partes[-1][0]).upper()


def create_app(
    repositorio: Repositorio | None = None,
    config: Mapping[str, Any] | None = None,
) -> Flask:
    """Cria e configura a aplicação Flask."""
    cfg = dict(config or {})

    secret_key = str(cfg.get("SECRET_KEY") if "SECRET_KEY" in cfg else os.environ.get("SECRET_KEY", "")).strip()
    if len(secret_key) < 32:
        raise RuntimeError("SECRET_KEY é obrigatória e deve ter pelo menos 32 caracteres.")

    if repositorio is None:
        database_url = str(
            cfg.get("DATABASE_URL") if "DATABASE_URL" in cfg else os.environ.get("DATABASE_URL", "")
        ).strip()
        if not database_url:
            raise RuntimeError("DATABASE_URL é obrigatória quando nenhum repositório é fornecido.")
        repositorio = PostgresRepositorio(database_url)

    app = Flask(__name__)
    app.config["SECRET_KEY"] = secret_key
    app.config["SESSION_COOKIE_NAME"] = "amigo_secreto_session"
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    if "SESSION_COOKIE_SECURE" in cfg:
        app.config["SESSION_COOKIE_SECURE"] = bool(cfg["SESSION_COOKIE_SECURE"])
    else:
        app.config["SESSION_COOKIE_SECURE"] = _parse_bool(os.environ.get("COOKIE_SECURE"), False)
    app.config["CRON_TOKEN"] = str(
        cfg.get("CRON_TOKEN") if "CRON_TOKEN" in cfg else os.environ.get("CRON_TOKEN", "")
    ).strip()
    app.config["LIMPEZA_INTERVALO_S"] = LIMPEZA_INTERVALO_PADRAO_S

    for chave, valor in cfg.items():
        if chave not in ("SECRET_KEY", "DATABASE_URL", "CRON_TOKEN", "SESSION_COOKIE_SECURE"):
            app.config[chave] = valor

    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)  # type: ignore[method-assign]

    rate_lock = threading.Lock()
    criacoes_por_ip: dict[str, list[float]] = {}
    limpeza_lock = threading.Lock()
    ultima_limpeza: float | None = None
    limpeza_em_andamento = False

    def _ip_cliente() -> str:
        return request.remote_addr or "unknown"

    def _limite_salas_excedido(ip: str) -> bool:
        agora = time.monotonic()
        with rate_lock:
            historico = [
                ts for ts in criacoes_por_ip.get(ip, []) if agora - ts < RATE_LIMIT_SALAS_JANELA_SEG
            ]
            if historico:
                criacoes_por_ip[ip] = historico
            else:
                criacoes_por_ip.pop(ip, None)
            return len(historico) >= RATE_LIMIT_SALAS_MAX

    def _registrar_criacao_sala(ip: str) -> None:
        agora = time.monotonic()
        with rate_lock:
            historico = [
                ts for ts in criacoes_por_ip.get(ip, []) if agora - ts < RATE_LIMIT_SALAS_JANELA_SEG
            ]
            historico.append(agora)
            criacoes_por_ip[ip] = historico

    def _obter_csrf_token() -> str:
        token = session.get("csrf_token")
        if not isinstance(token, str) or not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    @app.before_request
    def _verificar_csrf() -> None:
        if request.method != "POST":
            return None
        if request.path == "/tarefas/limpar":
            return None

        token_sessao = session.get("csrf_token")
        token_enviado = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
        if (
            not isinstance(token_sessao, str)
            or not token_sessao
            or not token_enviado
            or not hmac.compare_digest(token_enviado, token_sessao)
        ):
            abort(400)
        return None

    @app.before_request
    def _limpeza_oportunista() -> None:
        if request.path in ("/healthz", "/tarefas/limpar") or request.path.startswith("/static/"):
            return None

        nonlocal ultima_limpeza, limpeza_em_andamento
        agora = time.monotonic()
        intervalo = float(app.config.get("LIMPEZA_INTERVALO_S", LIMPEZA_INTERVALO_PADRAO_S))

        executar = False
        with limpeza_lock:
            if not limpeza_em_andamento and (
                ultima_limpeza is None or (agora - ultima_limpeza) >= intervalo
            ):
                limpeza_em_andamento = True
                executar = True

        if not executar:
            return None

        try:
            repositorio.apagar_expiradas()
        except Exception as exc:
            app.logger.error("limpeza automática falhou: %s", type(exc).__name__)
        finally:
            with limpeza_lock:
                ultima_limpeza = time.monotonic()
                limpeza_em_andamento = False
        return None

    @app.after_request
    def _cabecalhos_seguranca(response: Any) -> Any:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Cache-Control", "no-store")
        if request.path.startswith("/o/") or request.path.startswith("/v/"):
            response.headers["X-Robots-Tag"] = "noindex, nofollow"
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.context_processor
    def _contexto_global() -> dict[str, Any]:
        return {
            "csrf_token": _obter_csrf_token(),
            "min_participantes": MIN_PARTICIPANTES,
            "max_participantes": MAX_PARTICIPANTES,
            "max_nome_len": MAX_NOME_LEN,
            "max_evento_len": MAX_EVENTO_LEN,
            "max_valor_len": MAX_VALOR_LEN,
            "max_local_len": MAX_LOCAL_LEN,
        }

    def _montar_contexto_organizador(token: str, sala: Any) -> dict[str, Any]:
        participantes = repositorio.listar_participantes(sala.id)
        sorteada = sala.sorteada_em is not None and sala.nonce_sorteio is not None
        itens: list[dict[str, Any]] = []
        for p in participantes:
            wa_url: str | None = None
            if sorteada and sala.nonce_sorteio:
                token_p = derivar_token_participante(secret_key, sala.id, p.id, sala.nonce_sorteio)
                link_abs = url_for("ver_participante", token=token_p, _external=True)
                wa_url = montar_link_whatsapp(p.celular, p.nome, sala.evento, link_abs)
            itens.append(
                {
                    "id": p.id,
                    "nome": p.nome,
                    "iniciais": _iniciais(p.nome),
                    "celular_formatado": formatar_celular(p.celular),
                    "visto": p.visto_em is not None,
                    "wa_url": wa_url,
                }
            )
        link_organizador = url_for("painel_organizador", token=token, _external=True)
        return {
            "sala": sala,
            "participantes": itens,
            "sorteada": sorteada,
            "link_organizador": link_organizador,
            "link_whatsapp_org": montar_link_whatsapp_organizador(sala.evento, link_organizador),
            "token_org": token,
        }

    @app.get("/healthz")
    def healthz() -> tuple[dict[str, str], int]:
        return {"status": "ok"}, 200

    @app.route("/", methods=["GET", "POST"])
    def index() -> Any:
        if request.method == "GET":
            return render_template("index.html", form={})

        ip = _ip_cliente()
        if _limite_salas_excedido(ip):
            flash("Limite de criação de salas atingido (10 por hora). Tente novamente mais tarde.", "danger")
            return render_template("index.html", form=request.form), 429

        evento_bruto = request.form.get("evento", "")
        valor_bruto = request.form.get("valor", "")
        local_bruto = request.form.get("local", "")
        data_bruta = request.form.get("data_troca", "").strip()

        if _tem_controle(evento_bruto) or _tem_controle(valor_bruto) or _tem_controle(local_bruto):
            flash("Os campos não podem conter quebras de linha.", "danger")
            return render_template("index.html", form=request.form), 400

        evento = limpar_texto(evento_bruto)
        valor = limpar_texto(valor_bruto) or None
        local = limpar_texto(local_bruto) or None

        if not evento:
            flash("Informe o nome do evento.", "danger")
            return render_template("index.html", form=request.form), 400
        if len(evento) > MAX_EVENTO_LEN:
            flash(f"O nome do evento deve ter no máximo {MAX_EVENTO_LEN} caracteres.", "danger")
            return render_template("index.html", form=request.form), 400
        if valor and len(valor) > MAX_VALOR_LEN:
            flash(f"O valor sugerido deve ter no máximo {MAX_VALOR_LEN} caracteres.", "danger")
            return render_template("index.html", form=request.form), 400
        if local and len(local) > MAX_LOCAL_LEN:
            flash(f"O local deve ter no máximo {MAX_LOCAL_LEN} caracteres.", "danger")
            return render_template("index.html", form=request.form), 400

        data_troca: date | None = None
        if data_bruta:
            try:
                data_troca = date.fromisoformat(data_bruta)
            except ValueError:
                flash("Data da troca inválida.", "danger")
                return render_template("index.html", form=request.form), 400

        agora = datetime.now(timezone.utc)
        expira_em = calcular_expiracao(data_troca, agora)
        token_org = secrets.token_urlsafe(32)
        repositorio.criar_sala(
            token_org_hash=hash_token(token_org),
            evento=evento,
            valor=valor,
            data_troca=data_troca,
            local=local,
            expira_em=expira_em,
            agora=agora,
        )
        _registrar_criacao_sala(ip)

        return redirect(url_for("painel_organizador", token=token_org, novo=1))

    @app.get("/o/<token>")
    def painel_organizador(token: str) -> Any:
        sala = repositorio.obter_sala_por_token_org(hash_token(token))
        if sala is None:
            return render_template("erro.html", mensagem="Sala não encontrada ou expirada."), 404
        ctx = _montar_contexto_organizador(token, sala)
        if request.args.get("novo") == "1" and not ctx["participantes"]:
            return render_template("guarde_link.html", **ctx)
        return render_template("organizador.html", **ctx)

    @app.post("/o/<token>/participantes")
    def adicionar_participante_rota(token: str) -> Any:
        sala = repositorio.obter_sala_por_token_org(hash_token(token))
        if sala is None:
            return render_template("erro.html", mensagem="Sala não encontrada ou expirada."), 404

        if sala.sorteada_em is not None:
            flash("O sorteio já foi realizado; a lista está travada.", "warning")
            return render_template("organizador.html", **_montar_contexto_organizador(token, sala)), 409

        existentes = [
            {"nome": p.nome, "celular": p.celular} for p in repositorio.listar_participantes(sala.id)
        ]
        if len(existentes) >= MAX_PARTICIPANTES:
            flash(f"O limite máximo é de {MAX_PARTICIPANTES} participantes por sala.", "danger")
            return render_template("organizador.html", **_montar_contexto_organizador(token, sala)), 400

        nome_bruto = request.form.get("nome", "")
        celular_bruto = request.form.get("celular", "")
        ok, erro, limpo = validar_participante(nome_bruto, celular_bruto, existentes=existentes)
        if not ok or limpo is None:
            flash(erro or "Dados inválidos.", "danger")
            ctx = _montar_contexto_organizador(token, sala)
            ctx["form_nome"] = nome_bruto
            ctx["form_celular"] = celular_bruto
            return render_template("organizador.html", **ctx), 400

        adicionado, erro_repo, _ = repositorio.adicionar_participante(
            sala.id,
            limpo["nome"],
            limpo["celular"],
            max_participantes=MAX_PARTICIPANTES,
        )
        if not adicionado:
            flash(erro_repo or "Não foi possível adicionar participante.", "danger")
            return render_template("organizador.html", **_montar_contexto_organizador(token, sala)), 400

        flash(f"{limpo['nome']} adicionado(a) à sala!", "success")
        return redirect(url_for("painel_organizador", token=token))

    @app.post("/o/<token>/participantes/<participante_id>/remover")
    def remover_participante_rota(token: str, participante_id: str) -> Any:
        sala = repositorio.obter_sala_por_token_org(hash_token(token))
        if sala is None:
            return render_template("erro.html", mensagem="Sala não encontrada ou expirada."), 404

        if sala.sorteada_em is not None:
            flash("O sorteio já foi realizado; não é possível remover participantes.", "warning")
            return render_template("organizador.html", **_montar_contexto_organizador(token, sala)), 409

        removido, erro_repo = repositorio.remover_participante(sala.id, participante_id)
        if not removido:
            flash(erro_repo or "Participante não encontrado.", "danger")
            return render_template("organizador.html", **_montar_contexto_organizador(token, sala)), 400

        flash("Participante removido.", "info")
        return redirect(url_for("painel_organizador", token=token))

    def _executar_sorteio(token: str, sala: Any, permitir_resorteio: bool) -> Any:
        participantes = repositorio.listar_participantes(sala.id)
        if len(participantes) < MIN_PARTICIPANTES:
            flash(f"É necessário cadastrar pelo menos {MIN_PARTICIPANTES} participantes para sortear.", "danger")
            return render_template("organizador.html", **_montar_contexto_organizador(token, sala)), 400

        lista_entrada = [{"id": p.id, "nome": p.nome, "celular": p.celular} for p in participantes]
        pares = sortear(lista_entrada)
        nonce = secrets.token_urlsafe(24)

        tokens_hash = {
            p.id: hash_token(derivar_token_participante(secret_key, sala.id, p.id, nonce))
            for p in participantes
        }
        pares_ids = [(de["id"], para["id"]) for de, para in pares]

        ok, erro_repo = repositorio.gravar_sorteio(
            sala.id,
            nonce,
            tokens_hash,
            pares_ids,
            permitir_resorteio=permitir_resorteio,
        )
        if not ok:
            flash(erro_repo or "Não foi possível gravar o sorteio.", "warning")
            sala_atual = repositorio.obter_sala_por_token_org(hash_token(token)) or sala
            return render_template("organizador.html", **_montar_contexto_organizador(token, sala_atual)), 409

        if permitir_resorteio:
            flash("Novo sorteio realizado! Todos os links anteriores foram invalidados.", "success")
        else:
            flash("Sorteio realizado! Envie os links individuais pelo WhatsApp.", "success")
        return redirect(url_for("painel_organizador", token=token))

    @app.post("/o/<token>/sortear")
    def sortear_sala_rota(token: str) -> Any:
        sala = repositorio.obter_sala_por_token_org(hash_token(token))
        if sala is None:
            return render_template("erro.html", mensagem="Sala não encontrada ou expirada."), 404
        if sala.sorteada_em is not None:
            flash("O sorteio já foi realizado. Use 'Sortear de novo' se precisar refazer.", "warning")
            return render_template("organizador.html", **_montar_contexto_organizador(token, sala)), 409
        return _executar_sorteio(token, sala, permitir_resorteio=False)

    @app.post("/o/<token>/resorteio")
    def resortear_sala_rota(token: str) -> Any:
        sala = repositorio.obter_sala_por_token_org(hash_token(token))
        if sala is None:
            return render_template("erro.html", mensagem="Sala não encontrada ou expirada."), 404
        if sala.sorteada_em is None:
            flash("Faça o primeiro sorteio antes de sortear novamente.", "warning")
            return render_template("organizador.html", **_montar_contexto_organizador(token, sala)), 400
        return _executar_sorteio(token, sala, permitir_resorteio=True)

    @app.post("/o/<token>/apagar")
    def apagar_sala_rota(token: str) -> Any:
        sala = repositorio.obter_sala_por_token_org(hash_token(token))
        if sala is None:
            return render_template("erro.html", mensagem="Sala não encontrada ou expirada."), 404
        repositorio.apagar_sala(sala.id)
        flash("Sala apagada permanentemente.", "info")
        return redirect(url_for("index"))

    @app.route("/v/<token>", methods=["GET", "POST"])
    def ver_participante(token: str) -> Any:
        token_hash = hash_token(token)
        agora = datetime.now(timezone.utc)

        if request.method == "GET":
            achado = repositorio.obter_participante_por_token(token_hash, agora=agora)
            if achado is None:
                return render_template("erro.html", mensagem="Link inválido ou expirado."), 404
            sala, participante = achado
            if participante.visto_em is not None:
                return render_template("revelar.html", estado="ja_visto", sala=sala, participante=participante)
            if participante.bloqueado_ate is not None and participante.bloqueado_ate > agora:
                return render_template("revelar.html", estado="bloqueado", sala=sala, participante=participante), 429
            return render_template("revelar.html", estado="digitos", sala=sala, participante=participante)

        acao = request.form.get("acao", "verificar").strip()
        ultimos_4 = re.sub(r"\D", "", request.form.get("ultimos_4", ""))

        if not re.fullmatch(r"\d{4}", ultimos_4):
            achado = repositorio.obter_participante_por_token(token_hash, agora=agora)
            if achado is None:
                return render_template("erro.html", mensagem="Link inválido ou expirado."), 404
            sala, participante = achado
            if participante.visto_em is not None:
                return render_template("revelar.html", estado="ja_visto", sala=sala, participante=participante)
            if participante.bloqueado_ate is not None and participante.bloqueado_ate > agora:
                return render_template("revelar.html", estado="bloqueado", sala=sala, participante=participante), 429
            flash("Informe exatamente os 4 últimos dígitos do seu celular.", "danger")
            return render_template("revelar.html", estado="digitos", sala=sala, participante=participante), 400

        if acao == "revelar":
            res = repositorio.revelar_participante(
                token_hash,
                ultimos_4,
                max_tentativas=MAX_TENTATIVAS_DIGITOS,
                bloqueio_minutos=BLOQUEIO_DIGITOS_MIN,
                agora=agora,
            )
        else:
            res = repositorio.verificar_digitos_participante(
                token_hash,
                ultimos_4,
                max_tentativas=MAX_TENTATIVAS_DIGITOS,
                bloqueio_minutos=BLOQUEIO_DIGITOS_MIN,
                agora=agora,
            )

        status = res["status"]
        if status == "nao_encontrado":
            return render_template("erro.html", mensagem="Link inválido ou expirado."), 404

        sala = res["sala"]
        participante = res["participante"]

        if status == "ja_visto":
            return render_template("revelar.html", estado="ja_visto", sala=sala, participante=participante)
        if status == "bloqueado":
            return render_template("revelar.html", estado="bloqueado", sala=sala, participante=participante), 429
        if status == "erro_digitos":
            restantes = int(res.get("tentativas_restantes", 0))
            flash(
                f"Os 4 últimos dígitos não conferem. Tentativas restantes: {restantes}.",
                "danger",
            )
            return render_template("revelar.html", estado="digitos", sala=sala, participante=participante), 400
        if status == "confirmar":
            return render_template(
                "revelar.html",
                estado="confirmar",
                sala=sala,
                participante=participante,
                ultimos_4=ultimos_4,
            )
        if status == "revelado":
            return render_template(
                "revelar.html",
                estado="revelado",
                sala=sala,
                participante=participante,
                nome_sorteado=res["nome_sorteado"],
            )

        return render_template("erro.html", mensagem="Link inválido ou expirado."), 404

    @app.post("/tarefas/limpar")
    def limpar_expiradas() -> tuple[dict[str, Any], int]:
        cron_esperado = str(app.config.get("CRON_TOKEN") or "").strip()
        cron_enviado = request.headers.get("X-Cron-Token", "").strip()
        if (
            not cron_esperado
            or not cron_enviado
            or not hmac.compare_digest(cron_enviado, cron_esperado)
        ):
            return {"erro": "Não autorizado."}, 403

        removidas = repositorio.apagar_expiradas()
        return {"removidas": removidas}, 200

    return app
