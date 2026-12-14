"""Testes da aplicação Flask, rotas, segurança, expiração e fluxo completo."""

from __future__ import annotations

import os
import re
import secrets
import threading
import urllib.parse
from datetime import date, datetime, timedelta, timezone

import pytest

from app.app import create_app, derivar_token_participante, hash_token
from app.repo import MemoriaRepositorio, PostgresRepositorio

SECRET_KEY_TESTE = secrets.token_hex(32)
CRON_TOKEN_TESTE = secrets.token_hex(16)


def _novo_app(repo: MemoriaRepositorio | None = None):
    repositorio = repo or MemoriaRepositorio()
    app = create_app(
        repositorio=repositorio,
        config={
            "TESTING": True,
            "SECRET_KEY": SECRET_KEY_TESTE,
            "CRON_TOKEN": CRON_TOKEN_TESTE,
            "SESSION_COOKIE_SECURE": False,
        },
    )
    return app, repositorio


def _extrair_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "CSRF token não encontrado no HTML."
    return match.group(1)


def _criar_sala(client, evento: str = "Natal da Família", **extras: str) -> str:
    get_resp = client.get("/")
    assert get_resp.status_code == 200
    csrf = _extrair_csrf(get_resp.get_data(as_text=True))
    payload = {"csrf_token": csrf, "evento": evento, **extras}
    post_resp = client.post("/", data=payload, follow_redirects=False)
    assert post_resp.status_code == 302
    location = post_resp.headers["Location"]
    match = re.search(r"/o/([^/?#]+)", location)
    assert match is not None
    return match.group(1)


def _adicionar_participante(client, token_org: str, nome: str, celular: str):
    page = client.get(f"/o/{token_org}")
    csrf = _extrair_csrf(page.get_data(as_text=True))
    return client.post(
        f"/o/{token_org}/participantes",
        data={"csrf_token": csrf, "nome": nome, "celular": celular},
        follow_redirects=False,
    )


def _sortear(client, token_org: str):
    page = client.get(f"/o/{token_org}")
    csrf = _extrair_csrf(page.get_data(as_text=True))
    return client.post(
        f"/o/{token_org}/sortear",
        data={"csrf_token": csrf},
        follow_redirects=False,
    )


def _extrair_links_whatsapp(html: str) -> list[str]:
    return re.findall(r'href="(https://wa\.me/[^"]+)"', html)


def _extrair_token_participante_de_wa(wa_url: str) -> str:
    parsed = urllib.parse.urlparse(wa_url)
    qs = urllib.parse.parse_qs(parsed.query)
    texto = qs["text"][0]
    match = re.search(r"/v/([A-Za-z0-9_-]+)", texto)
    assert match is not None
    return match.group(1)


def test_app_sem_secret_key_ou_curta_nao_inicia(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError):
        create_app(repositorio=MemoriaRepositorio())

    with pytest.raises(RuntimeError):
        create_app(repositorio=MemoriaRepositorio(), config={"SECRET_KEY": "curta-demais"})


def test_csrf_ausente_retorna_400() -> None:
    app, _ = _novo_app()
    client = app.test_client()
    resp = client.post("/", data={"evento": "Teste"})
    assert resp.status_code == 400

    client.get("/")
    resp2 = client.post("/", data={"evento": "Teste", "csrf_token": "invalido"})
    assert resp2.status_code == 400


def test_fluxo_organizador_minimo_maximo_duplicado_e_travamento() -> None:
    app, repo = _novo_app()
    client = app.test_client()
    token_org = _criar_sala(client, evento="Firma 2026", valor="R$ 50", local="Escritório")

    resp_painel = client.get(f"/o/{token_org}")
    assert resp_painel.status_code == 200
    assert resp_painel.headers.get("X-Robots-Tag") == "noindex, nofollow"
    assert "no-store" in resp_painel.headers.get("Cache-Control", "")
    assert "guarde o link desta página" in resp_painel.get_data(as_text=True).lower()
    assert "única forma de gerenciar a sala" in resp_painel.get_data(as_text=True).lower()

    assert _adicionar_participante(client, token_org, "Ana Clara", "(11) 99999-0001").status_code == 302
    assert _adicionar_participante(client, token_org, "Beto Lima", "(11) 99999-0002").status_code == 302

    # Celular duplicado em formato diferente deve ser recusado
    dup = _adicionar_participante(client, token_org, "Outro Beto", "+55 11 999990002")
    assert dup.status_code == 400

    # Menos de 3 pessoas não pode sortear
    sort_menor = _sortear(client, token_org)
    assert sort_menor.status_code == 400

    # Remoção antes do sorteio funciona e ID inválido retorna 400
    assert _adicionar_participante(client, token_org, "Temp", "(11) 99999-0099").status_code == 302
    sala_pre = repo.obter_sala_por_token_org(hash_token(token_org))
    assert sala_pre is not None
    temp_p = [p for p in repo.listar_participantes(sala_pre.id) if p.nome == "Temp"][0]
    csrf_pre = _extrair_csrf(client.get(f"/o/{token_org}").get_data(as_text=True))
    rem_invalido = client.post(
        f"/o/{token_org}/participantes/nao-eh-uuid/remover",
        data={"csrf_token": csrf_pre},
    )
    assert rem_invalido.status_code == 400
    rem_pre = client.post(
        f"/o/{token_org}/participantes/{temp_p.id}/remover",
        data={"csrf_token": csrf_pre},
        follow_redirects=False,
    )
    assert rem_pre.status_code == 302

    # 3º participante permite sortear
    assert _adicionar_participante(client, token_org, "Caio Souza", "11999990003").status_code == 302
    assert _sortear(client, token_org).status_code == 302

    # Após sorteio, adicionar e remover ficam bloqueados
    add_pos = _adicionar_participante(client, token_org, "Duda", "11999990004")
    assert add_pos.status_code == 409

    sala = repo.obter_sala_por_token_org(hash_token(token_org))
    assert sala is not None
    participantes = repo.listar_participantes(sala.id)
    csrf = _extrair_csrf(client.get(f"/o/{token_org}").get_data(as_text=True))
    rem_pos = client.post(
        f"/o/{token_org}/participantes/{participantes[0].id}/remover",
        data={"csrf_token": csrf},
    )
    assert rem_pos.status_code == 409

    # Testar limite máximo de 50 participantes em outra sala
    token_org_50 = _criar_sala(client, evento="Sala Grande")
    for i in range(50):
        r = _adicionar_participante(client, token_org_50, f"Pessoa {i}", f"119{i:08d}")
        assert r.status_code == 302
    r_51 = _adicionar_participante(client, token_org_50, "Pessoa 51", "11999999999")
    assert r_51.status_code == 400


def test_organizador_nunca_ve_pares_e_wa_me_correto() -> None:
    app, repo = _novo_app()
    client = app.test_client()
    token_org = _criar_sala(client, evento="Natal Tech")

    pessoas = [
        ("Ana Alpha", "(11) 91111-1111"),
        ("Bruno Beta", "(21) 92222-2222"),
        ("Carla Gama", "(31) 93333-3333"),
    ]
    for nome, cel in pessoas:
        assert _adicionar_participante(client, token_org, nome, cel).status_code == 302

    assert _sortear(client, token_org).status_code == 302

    html_org = client.get(f"/o/{token_org}").get_data(as_text=True)
    wa_links = _extrair_links_whatsapp(html_org)
    assert len(wa_links) == 3

    sala = repo.obter_sala_por_token_org(hash_token(token_org))
    assert sala is not None
    participantes = repo.listar_participantes(sala.id)
    nomes_por_id = {p.id: p.nome for p in participantes}

    # Confere contra os pares reais no repositório que cada nome aparece apenas uma vez no seu próprio item
    # e nenhum texto de par sorteado aparece no HTML do organizador.
    assert len(repo._pares) == 3
    for p in participantes:
        par_id = repo._pares[(sala.id, p.id)]
        nome_sorteado = nomes_por_id[par_id]
        # Cada participante tem seu próprio nome exibido na lista e no texto de sua URL wa.me
        # Nenhum trecho associa p.nome a nome_sorteado.
        assert f"{p.nome} -> {nome_sorteado}" not in html_org
        assert f"tirou {nome_sorteado}" not in html_org
        assert html_org.count(p.nome) == 1

    # Verifica formato exato da URL wa.me
    for p, wa_url in zip(participantes, wa_links):
        parsed = urllib.parse.urlparse(wa_url)
        assert parsed.scheme == "https"
        assert parsed.netloc == "wa.me"
        assert parsed.path == f"/{p.celular}"
        qs = urllib.parse.parse_qs(parsed.query)
        texto = qs["text"][0]
        assert f"Oi {p.nome}! 🎄 Saiu o sorteio do amigo secreto Natal Tech." in texto
        assert "Abra o link para ver quem você tirou (só abre uma vez!): http://" in texto
        token_p = _extrair_token_participante_de_wa(wa_url)
        assert sala.nonce_sorteio is not None
        assert token_p == derivar_token_participante(SECRET_KEY_TESTE, sala.id, p.id, sala.nonce_sorteio)


def test_participante_digitos_bloqueio_revelacao_unica_e_resorteio() -> None:
    app, repo = _novo_app()
    client = app.test_client()
    token_org = _criar_sala(client, evento="Natal da Turma")

    assert _adicionar_participante(client, token_org, "Ana", "11999991111").status_code == 302
    assert _adicionar_participante(client, token_org, "Beto", "11999992222").status_code == 302
    assert _adicionar_participante(client, token_org, "Caio", "11999993333").status_code == 302
    assert _sortear(client, token_org).status_code == 302

    # Token inválido -> 404 neutro
    resp_404 = client.get("/v/token-que-nao-existe")
    assert resp_404.status_code == 404
    assert resp_404.headers.get("X-Robots-Tag") == "noindex, nofollow"

    sala = repo.obter_sala_por_token_org(hash_token(token_org))
    assert sala is not None
    participantes = repo.listar_participantes(sala.id)
    nomes_por_id = {p.id: p.nome for p in participantes}

    html_org = client.get(f"/o/{token_org}").get_data(as_text=True)
    wa_links = _extrair_links_whatsapp(html_org)
    token_ana = _extrair_token_participante_de_wa(wa_links[0])
    token_beto = _extrair_token_participante_de_wa(wa_links[1])

    # 5 tentativas erradas no link da Ana -> bloqueia por 15 min
    for i in range(4):
        page = client.get(f"/v/{token_ana}")
        assert page.status_code == 200
        csrf = _extrair_csrf(page.get_data(as_text=True))
        err = client.post(
            f"/v/{token_ana}",
            data={"csrf_token": csrf, "acao": "verificar", "ultimos_4": "0000"},
        )
        assert err.status_code == 400
        assert f"Tentativas restantes: {4 - i}" in err.get_data(as_text=True)

    page = client.get(f"/v/{token_ana}")
    csrf = _extrair_csrf(page.get_data(as_text=True))
    bloq = client.post(
        f"/v/{token_ana}",
        data={"csrf_token": csrf, "acao": "verificar", "ultimos_4": "0000"},
    )
    assert bloq.status_code == 429
    assert "bloqueado" in bloq.get_data(as_text=True).lower()

    # Mesmo tentando com dígitos certos enquanto bloqueada, continua bloqueado
    bloq2 = client.post(
        f"/v/{token_ana}",
        data={"csrf_token": csrf, "acao": "revelar", "ultimos_4": "1111"},
    )
    assert bloq2.status_code == 429

    # Link do Beto revela corretamente em 2 passos (verificar -> confirmar -> revelar)
    p_beto = participantes[1]
    esperado_beto = nomes_por_id[repo._pares[(sala.id, p_beto.id)]]
    page_beto = client.get(f"/v/{token_beto}")
    assert page_beto.status_code == 200
    csrf_b = _extrair_csrf(page_beto.get_data(as_text=True))

    conf_beto = client.post(
        f"/v/{token_beto}",
        data={"csrf_token": csrf_b, "acao": "verificar", "ultimos_4": "2222"},
    )
    assert conf_beto.status_code == 200
    assert "Você só verá isto UMA vez" in conf_beto.get_data(as_text=True)

    rev_beto = client.post(
        f"/v/{token_beto}",
        data={"csrf_token": csrf_b, "acao": "revelar", "ultimos_4": "2222"},
    )
    assert rev_beto.status_code == 200
    html_rev = rev_beto.get_data(as_text=True)
    assert esperado_beto in html_rev
    assert "Copiar nome" in html_rev
    assert "Salvar imagem" in html_rev
    assert "<canvas" in html_rev

    # Segunda abertura do link do Beto é recusada
    segunda_get = client.get(f"/v/{token_beto}")
    assert segunda_get.status_code == 200
    html_segunda = segunda_get.get_data(as_text=True)
    assert "Este link já foi aberto." in html_segunda
    assert "Se não foi você, avise quem organizou para sortear de novo." in html_segunda

    segunda_post = client.post(
        f"/v/{token_beto}",
        data={"csrf_token": csrf_b, "acao": "revelar", "ultimos_4": "2222"},
    )
    assert "Este link já foi aberto" in segunda_post.get_data(as_text=True)

    # Painel do organizador mostra ✅ para Beto e ⏳ para Ana e Caio
    html_org_apos = client.get(f"/o/{token_org}").get_data(as_text=True)
    assert "✅" in html_org_apos
    assert "⏳" in html_org_apos

    # Sortear de novo invalida todos os links antigos e libera novos links
    csrf_org = _extrair_csrf(html_org_apos)
    resorteio = client.post(
        f"/o/{token_org}/resorteio",
        data={"csrf_token": csrf_org},
        follow_redirects=False,
    )
    assert resorteio.status_code == 302

    assert client.get(f"/v/{token_ana}").status_code == 404
    assert client.get(f"/v/{token_beto}").status_code == 404

    novos_wa = _extrair_links_whatsapp(client.get(f"/o/{token_org}").get_data(as_text=True))
    novo_token_beto = _extrair_token_participante_de_wa(novos_wa[1])
    assert novo_token_beto != token_beto
    assert client.get(f"/v/{novo_token_beto}").status_code == 200
    assert client.get("/healthz").get_json() == {"status": "ok"}


def test_expiracao_e_tarefas_limpar() -> None:
    app, repo = _novo_app()
    client = app.test_client()

    # Sem token ou com token errado dá 403
    assert client.post("/tarefas/limpar").status_code == 403
    assert client.post("/tarefas/limpar", headers={"X-Cron-Token": "errado"}).status_code == 403

    # Cria uma sala com data_troca no passado (> 30 dias atrás) para já nascer expirada
    data_antiga = (date.today() - timedelta(days=45)).isoformat()
    token_org_exp = _criar_sala(client, evento="Sala Antiga", data_troca=data_antiga)
    assert client.get(f"/o/{token_org_exp}").status_code == 404

    # Cria uma sala ativa (sem data => +60 dias)
    token_org_ativa = _criar_sala(client, evento="Sala Ativa")
    assert client.get(f"/o/{token_org_ativa}").status_code == 200

    # Executa limpeza com token válido
    limpar = client.post("/tarefas/limpar", headers={"X-Cron-Token": CRON_TOKEN_TESTE})
    assert limpar.status_code == 200
    assert limpar.get_json() == {"removidas": 1}

    # Sala ativa permanece acessível
    assert client.get(f"/o/{token_org_ativa}").status_code == 200
    assert len(repo._salas) == 1


def test_rate_limit_criar_sala_por_ip_e_apagar_sala() -> None:
    app, _ = _novo_app()
    client = app.test_client()

    tokens: list[str] = []
    for i in range(10):
        t = _criar_sala(client, evento=f"Evento {i}", **{})
        tokens.append(t)

    # 11ª criação do mesmo IP deve retornar 429
    page = client.get("/")
    csrf = _extrair_csrf(page.get_data(as_text=True))
    resp_429 = client.post("/", data={"csrf_token": csrf, "evento": "Evento 11"})
    assert resp_429.status_code == 429

    # IP diferente via ProxyFix consegue criar normalmente
    resp_outro_ip = client.post(
        "/",
        data={"csrf_token": csrf, "evento": "Outro IP"},
        headers={"X-Forwarded-For": "203.0.113.55"},
    )
    assert resp_outro_ip.status_code == 302

    # Organizador consegue apagar sala agora
    token_alvo = tokens[0]
    csrf_org = _extrair_csrf(client.get(f"/o/{token_alvo}").get_data(as_text=True))
    apagar = client.post(f"/o/{token_alvo}/apagar", data={"csrf_token": csrf_org})
    assert apagar.status_code == 302
    assert client.get(f"/o/{token_alvo}").status_code == 404


def test_desbloqueio_apos_15_minutos_no_repositorio() -> None:
    repo = MemoriaRepositorio()
    t0 = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
    sala = repo.criar_sala(
        token_org_hash="org-hash",
        evento="Teste",
        valor=None,
        data_troca=None,
        local=None,
        expira_em=t0 + timedelta(days=60),
        agora=t0,
    )
    _, _, p1 = repo.adicionar_participante(sala.id, "Ana", "5511999991111", agora=t0)
    _, _, p2 = repo.adicionar_participante(sala.id, "Beto", "5511999992222", agora=t0)
    _, _, p3 = repo.adicionar_participante(sala.id, "Caio", "5511999993333", agora=t0)
    assert p1 and p2 and p3

    repo.gravar_sorteio(
        sala.id,
        "nonce-1",
        {p1.id: "h1", p2.id: "h2", p3.id: "h3"},
        [(p1.id, p2.id), (p2.id, p3.id), (p3.id, p1.id)],
        agora=t0,
    )

    for _ in range(5):
        res = repo.verificar_digitos_participante("h1", "0000", agora=t0)
    assert res["status"] == "bloqueado"

    # Ainda bloqueado após 10 min
    res_10 = repo.verificar_digitos_participante("h1", "1111", agora=t0 + timedelta(minutes=10))
    assert res_10["status"] == "bloqueado"

    # Desbloqueado após 16 min
    res_16 = repo.verificar_digitos_participante("h1", "1111", agora=t0 + timedelta(minutes=16))
    assert res_16["status"] == "confirmar"


def test_tela_guarde_seu_link_apos_criar_sala_e_painel_normal() -> None:
    app, repo = _novo_app()
    client = app.test_client()

    get_resp = client.get("/")
    assert get_resp.status_code == 200
    csrf = _extrair_csrf(get_resp.get_data(as_text=True))

    post_resp = client.post(
        "/",
        data={"csrf_token": csrf, "evento": "Natal da Turma 2026"},
        follow_redirects=False,
    )
    assert post_resp.status_code == 302
    location = post_resp.headers["Location"]
    assert "novo=1" in location
    match = re.search(r"/o/([^/?#]+)", location)
    assert match is not None
    token_org = match.group(1)

    # Seguindo o redirect (?novo=1 sem participantes), exibe a tela "Guarde este link!"
    resp_guarde = client.get(location)
    assert resp_guarde.status_code == 200
    assert resp_guarde.headers.get("X-Robots-Tag") == "noindex, nofollow"
    assert "no-store" in resp_guarde.headers.get("Cache-Control", "")
    html_guarde = resp_guarde.get_data(as_text=True)
    assert "Guarde este link!" in html_guarde
    assert "Já guardei, ir para o painel" in html_guarde
    assert f"/o/{token_org}" in html_guarde

    wa_links = _extrair_links_whatsapp(html_guarde)
    assert len(wa_links) == 1
    parsed = urllib.parse.urlparse(wa_links[0])
    assert parsed.scheme == "https"
    assert parsed.netloc == "wa.me"
    assert parsed.path == "/"
    qs = urllib.parse.parse_qs(parsed.query)
    link_esperado = f"http://localhost/o/{token_org}"
    assert qs["text"][0] == f"Link do painel do amigo secreto Natal da Turma 2026: {link_esperado}"

    # Sem novo=1, abre o painel normal do organizador
    resp_painel = client.get(f"/o/{token_org}")
    assert resp_painel.status_code == 200
    html_painel = resp_painel.get_data(as_text=True)
    assert "Guarde este link!" not in html_painel
    assert "Adicionar participante" in html_painel

    # Após adicionar participante, mesmo com ?novo=1 abre o painel normal
    assert _adicionar_participante(client, token_org, "Ana Clara", "11999990001").status_code == 302
    assert _adicionar_participante(client, token_org, "Beto Lima", "11999990002").status_code == 302
    assert _adicionar_participante(client, token_org, "Caio Souza", "11999990003").status_code == 302

    resp_com_participantes = client.get(f"/o/{token_org}?novo=1")
    assert resp_com_participantes.status_code == 200
    html_com_p = resp_com_participantes.get_data(as_text=True)
    assert "Guarde este link!" not in html_com_p
    assert "Sortear agora" in html_com_p

    # Mesmo após o sorteio, o HTML do organizador nunca contém nenhum par
    assert _sortear(client, token_org).status_code == 302
    html_sorteado = client.get(f"/o/{token_org}").get_data(as_text=True)
    sala = repo.obter_sala_por_token_org(hash_token(token_org))
    assert sala is not None
    participantes = repo.listar_participantes(sala.id)
    nomes_por_id = {p.id: p.nome for p in participantes}
    for p in participantes:
        par_id = repo._pares[(sala.id, p.id)]
        nome_sorteado = nomes_por_id[par_id]
        assert f"{p.nome} -> {nome_sorteado}" not in html_sorteado
        assert f"tirou {nome_sorteado}" not in html_sorteado
        assert html_sorteado.count(p.nome) == 1


@pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="DATABASE_URL não configurada")
def test_integracao_postgres_real() -> None:
    repo = PostgresRepositorio(os.environ["DATABASE_URL"])
    agora = datetime.now(timezone.utc)
    sala = repo.criar_sala(
        token_org_hash=hash_token("teste-integracao-" + agora.isoformat()),
        evento="Teste Integração",
        valor=None,
        data_troca=None,
        local=None,
        expira_em=agora + timedelta(days=1),
        agora=agora,
    )
    try:
        assert sala.evento == "Teste Integração"
    finally:
        repo.apagar_sala(sala.id)


def test_limpeza_oportunista_intervalo_e_rotas_ignoradas(monkeypatch: pytest.MonkeyPatch) -> None:
    agora_mono = 1000.0
    monkeypatch.setattr("app.app.time.monotonic", lambda: agora_mono)

    repo = MemoriaRepositorio()
    chamadas = 0
    original_apagar = repo.apagar_expiradas

    def contar_apagar(agora: datetime | None = None) -> int:
        nonlocal chamadas
        chamadas += 1
        return original_apagar(agora=agora)

    monkeypatch.setattr(repo, "apagar_expiradas", contar_apagar)

    agora_utc = datetime.now(timezone.utc)
    sala_expirada = repo.criar_sala(
        token_org_hash=hash_token("org-exp-1"),
        evento="Sala Expirada 1",
        valor=None,
        data_troca=None,
        local=None,
        expira_em=agora_utc - timedelta(days=1),
        agora=agora_utc - timedelta(days=61),
    )
    sala_ativa = repo.criar_sala(
        token_org_hash=hash_token("org-ativa"),
        evento="Sala Ativa",
        valor=None,
        data_troca=None,
        local=None,
        expira_em=agora_utc + timedelta(days=30),
        agora=agora_utc,
    )

    app, _ = _novo_app(repo)
    assert app.config["LIMPEZA_INTERVALO_S"] == 21600
    client = app.test_client()

    # /healthz e /static/ não disparam limpeza
    assert client.get("/healthz").status_code == 200
    client.get("/static/nao-existe.css")
    assert chamadas == 0
    assert sala_expirada.id in repo._salas

    # Primeira requisição normal dispara limpeza e remove sala vencida
    assert client.get("/").status_code == 200
    assert chamadas == 1
    assert sala_expirada.id not in repo._salas
    assert sala_ativa.id in repo._salas

    # Nova sala vencida criada depois da primeira limpeza
    sala_expirada_2 = repo.criar_sala(
        token_org_hash=hash_token("org-exp-2"),
        evento="Sala Expirada 2",
        valor=None,
        data_troca=None,
        local=None,
        expira_em=agora_utc - timedelta(hours=1),
        agora=agora_utc - timedelta(days=61),
    )

    # Segunda requisição dentro do intervalo não chama apagar_expiradas novamente
    agora_mono += 21599.0
    assert client.get("/").status_code == 200
    assert chamadas == 1
    assert sala_expirada_2.id in repo._salas

    # Depois do intervalo (6 horas), a limpeza roda de novo
    agora_mono += 1.0
    assert client.get("/").status_code == 200
    assert chamadas == 2
    assert sala_expirada_2.id not in repo._salas
    assert sala_ativa.id in repo._salas


def test_limpeza_oportunista_intervalo_configuravel(monkeypatch: pytest.MonkeyPatch) -> None:
    agora_mono = 500.0
    monkeypatch.setattr("app.app.time.monotonic", lambda: agora_mono)

    repo = MemoriaRepositorio()
    chamadas = 0

    def contar_apagar(agora: datetime | None = None) -> int:
        nonlocal chamadas
        chamadas += 1
        return 0

    monkeypatch.setattr(repo, "apagar_expiradas", contar_apagar)

    app = create_app(
        repositorio=repo,
        config={
            "TESTING": True,
            "SECRET_KEY": SECRET_KEY_TESTE,
            "CRON_TOKEN": CRON_TOKEN_TESTE,
            "SESSION_COOKIE_SECURE": False,
            "LIMPEZA_INTERVALO_S": 60,
        },
    )
    assert app.config["LIMPEZA_INTERVALO_S"] == 60
    client = app.test_client()

    assert client.get("/").status_code == 200
    assert chamadas == 1

    agora_mono += 59.0
    assert client.get("/").status_code == 200
    assert chamadas == 1

    agora_mono += 1.0
    assert client.get("/").status_code == 200
    assert chamadas == 2


def test_limpeza_oportunista_erro_nao_quebra_requisicao(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    agora_mono = 2000.0
    monkeypatch.setattr("app.app.time.monotonic", lambda: agora_mono)

    repo = MemoriaRepositorio()
    tentativas = 0

    def falhar_primeira(agora: datetime | None = None) -> int:
        nonlocal tentativas
        tentativas += 1
        if tentativas == 1:
            raise RuntimeError("dados-sensiveis-nao-devem-ir-para-log")
        return 0

    monkeypatch.setattr(repo, "apagar_expiradas", falhar_primeira)

    app, _ = _novo_app(repo)
    client = app.test_client()

    with caplog.at_level("ERROR", logger=app.logger.name):
        resp = client.get("/")
    assert resp.status_code == 200
    assert tentativas == 1
    assert "limpeza automática falhou: RuntimeError" in caplog.text
    assert "dados-sensiveis" not in caplog.text

    # Dentro do intervalo não tenta novamente
    agora_mono += 100.0
    assert client.get("/").status_code == 200
    assert tentativas == 1

    # No próximo intervalo tenta de novo com sucesso
    agora_mono += 21600.0
    assert client.get("/").status_code == 200
    assert tentativas == 2


def test_limpeza_oportunista_concorrente_nao_espera(monkeypatch: pytest.MonkeyPatch) -> None:
    repo = MemoriaRepositorio()
    iniciou = threading.Event()
    liberar = threading.Event()
    chamadas = 0
    chamadas_lock = threading.Lock()

    def apagar_lento(agora: datetime | None = None) -> int:
        nonlocal chamadas
        with chamadas_lock:
            chamadas += 1
        iniciou.set()
        assert liberar.wait(timeout=5.0)
        return 0

    monkeypatch.setattr(repo, "apagar_expiradas", apagar_lento)
    app, _ = _novo_app(repo)

    status_threads: list[int] = []

    def fazer_req() -> None:
        with app.test_client() as c:
            r = c.get("/")
            status_threads.append(r.status_code)

    t1 = threading.Thread(target=fazer_req)
    t1.start()
    assert iniciou.wait(timeout=5.0)

    # Segunda thread deve responder sem esperar t1 terminar a limpeza
    t2 = threading.Thread(target=fazer_req)
    t2.start()
    t2.join(timeout=2.0)
    assert not t2.is_alive()

    liberar.set()
    t1.join(timeout=5.0)
    assert not t1.is_alive()

    assert status_threads == [200, 200]
    assert chamadas == 1
