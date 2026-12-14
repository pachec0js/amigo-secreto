"""Camada de persistência (Postgres/Supabase e repositório em memória para testes)."""

from __future__ import annotations

import hmac
import threading
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any, Protocol

import psycopg
from psycopg.rows import dict_row

from app.sorteio import MAX_PARTICIPANTES, MIN_PARTICIPANTES


def _agora_utc(agora: datetime | None = None) -> datetime:
    if agora is None:
        return datetime.now(timezone.utc)
    if agora.tzinfo is None:
        return agora.replace(tzinfo=timezone.utc)
    return agora.astimezone(timezone.utc)


@dataclass(frozen=True)
class Sala:
    """Representação de uma sala de amigo secreto sem segredos em texto puro."""

    id: str
    evento: str
    valor: str | None
    data_troca: date | None
    local: str | None
    nonce_sorteio: str | None
    sorteada_em: datetime | None
    criada_em: datetime
    expira_em: datetime


@dataclass(frozen=True)
class Participante:
    """Participante de uma sala (sem expor par sorteado)."""

    id: str
    sala_id: str
    nome: str
    celular: str
    visto_em: datetime | None
    tentativas: int
    bloqueado_ate: datetime | None


class Repositorio(Protocol):
    """Interface comum entre o repositório Postgres real e o falso em memória."""

    def criar_sala(
        self,
        token_org_hash: str,
        evento: str,
        valor: str | None,
        data_troca: date | None,
        local: str | None,
        expira_em: datetime,
        agora: datetime | None = None,
    ) -> Sala: ...

    def obter_sala_por_token_org(
        self,
        token_org_hash: str,
        agora: datetime | None = None,
    ) -> Sala | None: ...

    def listar_participantes(self, sala_id: str) -> list[Participante]: ...

    def adicionar_participante(
        self,
        sala_id: str,
        nome: str,
        celular: str,
        max_participantes: int = MAX_PARTICIPANTES,
        agora: datetime | None = None,
    ) -> tuple[bool, str | None, Participante | None]: ...

    def remover_participante(
        self,
        sala_id: str,
        participante_id: str,
        agora: datetime | None = None,
    ) -> tuple[bool, str | None]: ...

    def gravar_sorteio(
        self,
        sala_id: str,
        nonce_sorteio: str,
        tokens_hash_por_participante: Mapping[str, str],
        pares_ids: Sequence[tuple[str, str]],
        permitir_resorteio: bool = False,
        agora: datetime | None = None,
    ) -> tuple[bool, str | None]: ...

    def apagar_sala(self, sala_id: str) -> bool: ...

    def obter_participante_por_token(
        self,
        token_hash: str,
        agora: datetime | None = None,
    ) -> tuple[Sala, Participante] | None: ...

    def verificar_digitos_participante(
        self,
        token_hash: str,
        ultimos_4: str,
        max_tentativas: int = 5,
        bloqueio_minutos: int = 15,
        agora: datetime | None = None,
    ) -> dict[str, Any]: ...

    def revelar_participante(
        self,
        token_hash: str,
        ultimos_4: str,
        max_tentativas: int = 5,
        bloqueio_minutos: int = 15,
        agora: datetime | None = None,
    ) -> dict[str, Any]: ...

    def apagar_expiradas(self, agora: datetime | None = None) -> int: ...


def _row_to_sala(row: Mapping[str, Any]) -> Sala:
    return Sala(
        id=str(row["id"]),
        evento=str(row["evento"]),
        valor=row.get("valor"),
        data_troca=row.get("data_troca"),
        local=row.get("local"),
        nonce_sorteio=row.get("nonce_sorteio"),
        sorteada_em=row.get("sorteada_em"),
        criada_em=row["criada_em"],
        expira_em=row["expira_em"],
    )


def _row_to_participante(row: Mapping[str, Any]) -> Participante:
    return Participante(
        id=str(row["id"]),
        sala_id=str(row["sala_id"]),
        nome=str(row["nome"]),
        celular=str(row["celular"]),
        visto_em=row.get("visto_em"),
        tentativas=int(row.get("tentativas") or 0),
        bloqueado_ate=row.get("bloqueado_ate"),
    )


class PostgresRepositorio:
    """Repositório Postgres/Supabase usando psycopg 3."""

    def __init__(self, database_url: str) -> None:
        dsn = database_url.strip()
        if not dsn:
            raise ValueError("DATABASE_URL não pode ser vazia.")
        self._database_url = dsn

    def _connect(self) -> psycopg.Connection[dict[str, Any]]:
        return psycopg.connect(self._database_url, row_factory=dict_row, connect_timeout=10)

    def criar_sala(
        self,
        token_org_hash: str,
        evento: str,
        valor: str | None,
        data_troca: date | None,
        local: str | None,
        expira_em: datetime,
        agora: datetime | None = None,
    ) -> Sala:
        criada = _agora_utc(agora)
        expira = _agora_utc(expira_em)
        with self._connect() as conn:
            with conn.transaction():
                row = conn.execute(
                    """
                    insert into salas (token_org_hash, evento, valor, data_troca, local, criada_em, expira_em)
                    values (%s, %s, %s, %s, %s, %s, %s)
                    returning id, evento, valor, data_troca, local, nonce_sorteio, sorteada_em, criada_em, expira_em
                    """,
                    (token_org_hash, evento, valor, data_troca, local, criada, expira),
                ).fetchone()
        if row is None:
            raise RuntimeError("Falha ao inserir sala.")
        return _row_to_sala(row)

    def obter_sala_por_token_org(
        self,
        token_org_hash: str,
        agora: datetime | None = None,
    ) -> Sala | None:
        ref = _agora_utc(agora)
        with self._connect() as conn:
            row = conn.execute(
                """
                select id, evento, valor, data_troca, local, nonce_sorteio, sorteada_em, criada_em, expira_em
                from salas
                where token_org_hash = %s and expira_em > %s
                """,
                (token_org_hash, ref),
            ).fetchone()
        return _row_to_sala(row) if row else None

    def listar_participantes(self, sala_id: str) -> list[Participante]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                select id, sala_id, nome, celular, visto_em, tentativas, bloqueado_ate
                from participantes
                where sala_id = %s
                order by criado_em asc, id asc
                """,
                (sala_id,),
            ).fetchall()
        return [_row_to_participante(r) for r in rows]

    def adicionar_participante(
        self,
        sala_id: str,
        nome: str,
        celular: str,
        max_participantes: int = MAX_PARTICIPANTES,
        agora: datetime | None = None,
    ) -> tuple[bool, str | None, Participante | None]:
        ref = _agora_utc(agora)
        with self._connect() as conn:
            with conn.transaction():
                sala = conn.execute(
                    """
                    select id, sorteada_em
                    from salas
                    where id = %s and expira_em > %s
                    for update
                    """,
                    (sala_id, ref),
                ).fetchone()
                if sala is None:
                    return False, "Sala não encontrada ou expirada.", None
                if sala["sorteada_em"] is not None:
                    return False, "O sorteio já foi realizado; a lista está travada.", None

                total_row = conn.execute(
                    "select count(*) as total from participantes where sala_id = %s",
                    (sala_id,),
                ).fetchone()
                total = int(total_row["total"]) if total_row else 0
                if total >= max_participantes:
                    return False, f"Limite máximo de {max_participantes} participantes atingido.", None

                duplicado = conn.execute(
                    "select 1 from participantes where sala_id = %s and celular = %s",
                    (sala_id, celular),
                ).fetchone()
                if duplicado is not None:
                    return False, "Já existe um participante com este celular nesta sala.", None

                row = conn.execute(
                    """
                    insert into participantes (sala_id, nome, celular)
                    values (%s, %s, %s)
                    returning id, sala_id, nome, celular, visto_em, tentativas, bloqueado_ate
                    """,
                    (sala_id, nome, celular),
                ).fetchone()
        if row is None:
            return False, "Não foi possível adicionar o participante.", None
        return True, None, _row_to_participante(row)

    def remover_participante(
        self,
        sala_id: str,
        participante_id: str,
        agora: datetime | None = None,
    ) -> tuple[bool, str | None]:
        try:
            uuid.UUID(participante_id)
        except (ValueError, TypeError):
            return False, "Participante não encontrado."

        ref = _agora_utc(agora)
        with self._connect() as conn:
            with conn.transaction():
                sala = conn.execute(
                    """
                    select id, sorteada_em
                    from salas
                    where id = %s and expira_em > %s
                    for update
                    """,
                    (sala_id, ref),
                ).fetchone()
                if sala is None:
                    return False, "Sala não encontrada ou expirada."
                if sala["sorteada_em"] is not None:
                    return False, "O sorteio já foi realizado; não é possível remover participantes."

                res = conn.execute(
                    "delete from participantes where id = %s and sala_id = %s",
                    (participante_id, sala_id),
                )
                if res.rowcount == 0:
                    return False, "Participante não encontrado."
        return True, None

    def gravar_sorteio(
        self,
        sala_id: str,
        nonce_sorteio: str,
        tokens_hash_por_participante: Mapping[str, str],
        pares_ids: Sequence[tuple[str, str]],
        permitir_resorteio: bool = False,
        agora: datetime | None = None,
    ) -> tuple[bool, str | None]:
        ref = _agora_utc(agora)
        with self._connect() as conn:
            with conn.transaction():
                sala = conn.execute(
                    """
                    select id, sorteada_em
                    from salas
                    where id = %s and expira_em > %s
                    for update
                    """,
                    (sala_id, ref),
                ).fetchone()
                if sala is None:
                    return False, "Sala não encontrada ou expirada."
                if not permitir_resorteio and sala["sorteada_em"] is not None:
                    return False, "O sorteio já foi realizado."

                atuais = conn.execute(
                    "select id from participantes where sala_id = %s",
                    (sala_id,),
                ).fetchall()
                ids_atuais = {str(r["id"]) for r in atuais}
                if len(ids_atuais) < MIN_PARTICIPANTES:
                    return False, f"É necessário cadastrar pelo menos {MIN_PARTICIPANTES} participantes."
                if set(tokens_hash_por_participante.keys()) != ids_atuais:
                    return False, "A lista de participantes mudou; tente novamente."
                if len(pares_ids) != len(ids_atuais):
                    return False, "Conjunto de pares inválido."

                conn.execute("delete from pares where sala_id = %s", (sala_id,))
                for pid, token_hash in tokens_hash_por_participante.items():
                    conn.execute(
                        """
                        update participantes
                        set token_hash = %s, visto_em = null, tentativas = 0, bloqueado_ate = null
                        where id = %s and sala_id = %s
                        """,
                        (token_hash, pid, sala_id),
                    )
                for de_id, para_id in pares_ids:
                    conn.execute(
                        """
                        insert into pares (sala_id, de_participante, para_participante)
                        values (%s, %s, %s)
                        """,
                        (sala_id, de_id, para_id),
                    )
                conn.execute(
                    """
                    update salas
                    set nonce_sorteio = %s, sorteada_em = %s
                    where id = %s
                    """,
                    (nonce_sorteio, ref, sala_id),
                )
        return True, None

    def apagar_sala(self, sala_id: str) -> bool:
        with self._connect() as conn:
            with conn.transaction():
                res = conn.execute("delete from salas where id = %s", (sala_id,))
                return res.rowcount > 0

    def obter_participante_por_token(
        self,
        token_hash: str,
        agora: datetime | None = None,
    ) -> tuple[Sala, Participante] | None:
        ref = _agora_utc(agora)
        with self._connect() as conn:
            row = conn.execute(
                """
                select
                    s.id as s_id, s.evento, s.valor, s.data_troca, s.local,
                    s.nonce_sorteio, s.sorteada_em, s.criada_em, s.expira_em,
                    p.id as p_id, p.sala_id, p.nome, p.celular,
                    p.visto_em, p.tentativas, p.bloqueado_ate
                from participantes p
                join salas s on s.id = p.sala_id
                where p.token_hash = %s
                  and s.expira_em > %s
                  and s.sorteada_em is not null
                """,
                (token_hash, ref),
            ).fetchone()
        if row is None:
            return None
        sala = Sala(
            id=str(row["s_id"]),
            evento=str(row["evento"]),
            valor=row.get("valor"),
            data_troca=row.get("data_troca"),
            local=row.get("local"),
            nonce_sorteio=row.get("nonce_sorteio"),
            sorteada_em=row.get("sorteada_em"),
            criada_em=row["criada_em"],
            expira_em=row["expira_em"],
        )
        participante = Participante(
            id=str(row["p_id"]),
            sala_id=str(row["sala_id"]),
            nome=str(row["nome"]),
            celular=str(row["celular"]),
            visto_em=row.get("visto_em"),
            tentativas=int(row.get("tentativas") or 0),
            bloqueado_ate=row.get("bloqueado_ate"),
        )
        return sala, participante

    def _carregar_participante_bloqueavel(
        self,
        conn: psycopg.Connection[dict[str, Any]],
        token_hash: str,
        ref: datetime,
    ) -> tuple[Sala, Participante] | None:
        row = conn.execute(
            """
            select
                s.id as s_id, s.evento, s.valor, s.data_troca, s.local,
                s.nonce_sorteio, s.sorteada_em, s.criada_em, s.expira_em,
                p.id as p_id, p.sala_id, p.nome, p.celular,
                p.visto_em, p.tentativas, p.bloqueado_ate
            from participantes p
            join salas s on s.id = p.sala_id
            where p.token_hash = %s
              and s.expira_em > %s
              and s.sorteada_em is not null
            for update of p
            """,
            (token_hash, ref),
        ).fetchone()
        if row is None:
            return None
        sala = Sala(
            id=str(row["s_id"]),
            evento=str(row["evento"]),
            valor=row.get("valor"),
            data_troca=row.get("data_troca"),
            local=row.get("local"),
            nonce_sorteio=row.get("nonce_sorteio"),
            sorteada_em=row.get("sorteada_em"),
            criada_em=row["criada_em"],
            expira_em=row["expira_em"],
        )
        participante = Participante(
            id=str(row["p_id"]),
            sala_id=str(row["sala_id"]),
            nome=str(row["nome"]),
            celular=str(row["celular"]),
            visto_em=row.get("visto_em"),
            tentativas=int(row.get("tentativas") or 0),
            bloqueado_ate=row.get("bloqueado_ate"),
        )
        return sala, participante

    def _validar_tentativa_digitos_pg(
        self,
        conn: psycopg.Connection[dict[str, Any]],
        sala: Sala,
        participante: Participante,
        ultimos_4: str,
        max_tentativas: int,
        bloqueio_minutos: int,
        ref: datetime,
    ) -> dict[str, Any] | None:
        """Retorna resultado de bloqueio/erro se inválido; ``None`` se os 4 dígitos conferem."""
        if participante.visto_em is not None:
            return {"status": "ja_visto", "sala": sala, "participante": participante}

        if participante.bloqueado_ate is not None and participante.bloqueado_ate > ref:
            return {
                "status": "bloqueado",
                "sala": sala,
                "participante": participante,
                "bloqueado_ate": participante.bloqueado_ate,
            }

        tentativas_atuais = participante.tentativas
        if participante.bloqueado_ate is not None and participante.bloqueado_ate <= ref:
            tentativas_atuais = 0

        if not hmac.compare_digest(ultimos_4, participante.celular[-4:]):
            novas_tentativas = tentativas_atuais + 1
            if novas_tentativas >= max_tentativas:
                bloqueado_ate = ref + timedelta(minutes=bloqueio_minutos)
                conn.execute(
                    "update participantes set tentativas = %s, bloqueado_ate = %s where id = %s",
                    (novas_tentativas, bloqueado_ate, participante.id),
                )
                return {
                    "status": "bloqueado",
                    "sala": sala,
                    "participante": participante,
                    "bloqueado_ate": bloqueado_ate,
                }
            conn.execute(
                "update participantes set tentativas = %s, bloqueado_ate = null where id = %s",
                (novas_tentativas, participante.id),
            )
            return {
                "status": "erro_digitos",
                "sala": sala,
                "participante": participante,
                "tentativas_restantes": max_tentativas - novas_tentativas,
            }

        return None

    def verificar_digitos_participante(
        self,
        token_hash: str,
        ultimos_4: str,
        max_tentativas: int = 5,
        bloqueio_minutos: int = 15,
        agora: datetime | None = None,
    ) -> dict[str, Any]:
        ref = _agora_utc(agora)
        with self._connect() as conn:
            with conn.transaction():
                par_reg = self._carregar_participante_bloqueavel(conn, token_hash, ref)
                if par_reg is None:
                    return {"status": "nao_encontrado"}
                sala, participante = par_reg

                falha = self._validar_tentativa_digitos_pg(
                    conn, sala, participante, ultimos_4, max_tentativas, bloqueio_minutos, ref
                )
                if falha is not None:
                    return falha

                if participante.tentativas != 0 or participante.bloqueado_ate is not None:
                    conn.execute(
                        "update participantes set tentativas = 0, bloqueado_ate = null where id = %s",
                        (participante.id,),
                    )
                return {"status": "confirmar", "sala": sala, "participante": participante}

    def revelar_participante(
        self,
        token_hash: str,
        ultimos_4: str,
        max_tentativas: int = 5,
        bloqueio_minutos: int = 15,
        agora: datetime | None = None,
    ) -> dict[str, Any]:
        ref = _agora_utc(agora)
        with self._connect() as conn:
            with conn.transaction():
                par_reg = self._carregar_participante_bloqueavel(conn, token_hash, ref)
                if par_reg is None:
                    return {"status": "nao_encontrado"}
                sala, participante = par_reg

                falha = self._validar_tentativa_digitos_pg(
                    conn, sala, participante, ultimos_4, max_tentativas, bloqueio_minutos, ref
                )
                if falha is not None:
                    return falha

                atualizado = conn.execute(
                    """
                    update participantes
                    set visto_em = %s, tentativas = 0, bloqueado_ate = null
                    where id = %s
                      and visto_em is null
                      and (bloqueado_ate is null or bloqueado_ate <= %s)
                      and right(celular, 4) = %s
                    returning id
                    """,
                    (ref, participante.id, ref, ultimos_4),
                ).fetchone()
                if atualizado is None:
                    return {"status": "ja_visto", "sala": sala, "participante": participante}

                par_row = conn.execute(
                    """
                    select para.nome as nome_sorteado
                    from pares pr
                    join participantes para on para.id = pr.para_participante
                    where pr.sala_id = %s and pr.de_participante = %s
                    """,
                    (sala.id, participante.id),
                ).fetchone()
                if par_row is None:
                    raise RuntimeError("Par sorteado não encontrado para o participante.")

                return {
                    "status": "revelado",
                    "sala": sala,
                    "participante": participante,
                    "nome_sorteado": str(par_row["nome_sorteado"]),
                }

    def apagar_expiradas(self, agora: datetime | None = None) -> int:
        ref = _agora_utc(agora)
        with self._connect() as conn:
            with conn.transaction():
                res = conn.execute("delete from salas where expira_em <= %s", (ref,))
                return int(res.rowcount)


class MemoriaRepositorio:
    """Repositório falso em memória para testes sem banco real."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._salas: dict[str, dict[str, Any]] = {}
        self._participantes: dict[str, dict[str, Any]] = {}
        self._ordem_participantes: list[str] = []
        self._pares: dict[tuple[str, str], str] = {}

    def _to_sala(self, rec: Mapping[str, Any]) -> Sala:
        return _row_to_sala(rec)

    def _to_participante(self, rec: Mapping[str, Any]) -> Participante:
        return _row_to_participante(rec)

    def criar_sala(
        self,
        token_org_hash: str,
        evento: str,
        valor: str | None,
        data_troca: date | None,
        local: str | None,
        expira_em: datetime,
        agora: datetime | None = None,
    ) -> Sala:
        criada = _agora_utc(agora)
        expira = _agora_utc(expira_em)
        sala_id = str(uuid.uuid4())
        with self._lock:
            for existing in self._salas.values():
                if existing["token_org_hash"] == token_org_hash:
                    raise ValueError("token_org_hash duplicado")
            rec = {
                "id": sala_id,
                "token_org_hash": token_org_hash,
                "evento": evento,
                "valor": valor,
                "data_troca": data_troca,
                "local": local,
                "nonce_sorteio": None,
                "sorteada_em": None,
                "criada_em": criada,
                "expira_em": expira,
            }
            self._salas[sala_id] = rec
            return self._to_sala(rec)

    def obter_sala_por_token_org(
        self,
        token_org_hash: str,
        agora: datetime | None = None,
    ) -> Sala | None:
        ref = _agora_utc(agora)
        with self._lock:
            for rec in self._salas.values():
                if rec["token_org_hash"] == token_org_hash and rec["expira_em"] > ref:
                    return self._to_sala(rec)
        return None

    def listar_participantes(self, sala_id: str) -> list[Participante]:
        with self._lock:
            return [
                self._to_participante(self._participantes[pid])
                for pid in self._ordem_participantes
                if pid in self._participantes and self._participantes[pid]["sala_id"] == sala_id
            ]

    def adicionar_participante(
        self,
        sala_id: str,
        nome: str,
        celular: str,
        max_participantes: int = MAX_PARTICIPANTES,
        agora: datetime | None = None,
    ) -> tuple[bool, str | None, Participante | None]:
        ref = _agora_utc(agora)
        with self._lock:
            sala = self._salas.get(sala_id)
            if sala is None or sala["expira_em"] <= ref:
                return False, "Sala não encontrada ou expirada.", None
            if sala["sorteada_em"] is not None:
                return False, "O sorteio já foi realizado; a lista está travada.", None

            da_sala = [p for p in self._participantes.values() if p["sala_id"] == sala_id]
            if len(da_sala) >= max_participantes:
                return False, f"Limite máximo de {max_participantes} participantes atingido.", None
            if any(p["celular"] == celular for p in da_sala):
                return False, "Já existe um participante com este celular nesta sala.", None

            pid = str(uuid.uuid4())
            rec = {
                "id": pid,
                "sala_id": sala_id,
                "nome": nome,
                "celular": celular,
                "token_hash": None,
                "visto_em": None,
                "tentativas": 0,
                "bloqueado_ate": None,
            }
            self._participantes[pid] = rec
            self._ordem_participantes.append(pid)
            return True, None, self._to_participante(rec)

    def remover_participante(
        self,
        sala_id: str,
        participante_id: str,
        agora: datetime | None = None,
    ) -> tuple[bool, str | None]:
        try:
            uuid.UUID(participante_id)
        except (ValueError, TypeError):
            return False, "Participante não encontrado."

        ref = _agora_utc(agora)
        with self._lock:
            sala = self._salas.get(sala_id)
            if sala is None or sala["expira_em"] <= ref:
                return False, "Sala não encontrada ou expirada."
            if sala["sorteada_em"] is not None:
                return False, "O sorteio já foi realizado; não é possível remover participantes."
            rec = self._participantes.get(participante_id)
            if rec is None or rec["sala_id"] != sala_id:
                return False, "Participante não encontrado."
            self._participantes.pop(participante_id, None)
            self._ordem_participantes = [pid for pid in self._ordem_participantes if pid != participante_id]
            return True, None

    def gravar_sorteio(
        self,
        sala_id: str,
        nonce_sorteio: str,
        tokens_hash_por_participante: Mapping[str, str],
        pares_ids: Sequence[tuple[str, str]],
        permitir_resorteio: bool = False,
        agora: datetime | None = None,
    ) -> tuple[bool, str | None]:
        ref = _agora_utc(agora)
        with self._lock:
            sala = self._salas.get(sala_id)
            if sala is None or sala["expira_em"] <= ref:
                return False, "Sala não encontrada ou expirada."
            if not permitir_resorteio and sala["sorteada_em"] is not None:
                return False, "O sorteio já foi realizado."

            ids_atuais = {pid for pid, p in self._participantes.items() if p["sala_id"] == sala_id}
            if len(ids_atuais) < MIN_PARTICIPANTES:
                return False, f"É necessário cadastrar pelo menos {MIN_PARTICIPANTES} participantes."
            if set(tokens_hash_por_participante.keys()) != ids_atuais:
                return False, "A lista de participantes mudou; tente novamente."
            if len(pares_ids) != len(ids_atuais):
                return False, "Conjunto de pares inválido."

            for k in [key for key in self._pares if key[0] == sala_id]:
                self._pares.pop(k, None)
            for pid, token_hash in tokens_hash_por_participante.items():
                p = self._participantes[pid]
                p["token_hash"] = token_hash
                p["visto_em"] = None
                p["tentativas"] = 0
                p["bloqueado_ate"] = None
            for de_id, para_id in pares_ids:
                self._pares[(sala_id, de_id)] = para_id
            sala["nonce_sorteio"] = nonce_sorteio
            sala["sorteada_em"] = ref
            return True, None

    def apagar_sala(self, sala_id: str) -> bool:
        with self._lock:
            if sala_id not in self._salas:
                return False
            self._salas.pop(sala_id, None)
            remover_pids = [pid for pid, p in self._participantes.items() if p["sala_id"] == sala_id]
            for pid in remover_pids:
                self._participantes.pop(pid, None)
            self._ordem_participantes = [pid for pid in self._ordem_participantes if pid not in remover_pids]
            for k in [key for key in self._pares if key[0] == sala_id]:
                self._pares.pop(k, None)
            return True

    def _buscar_por_token_locked(self, token_hash: str, ref: datetime) -> tuple[dict[str, Any], dict[str, Any]] | None:
        for p in self._participantes.values():
            if p.get("token_hash") == token_hash:
                sala = self._salas.get(p["sala_id"])
                if sala is not None and sala["expira_em"] > ref and sala["sorteada_em"] is not None:
                    return sala, p
        return None

    def obter_participante_por_token(
        self,
        token_hash: str,
        agora: datetime | None = None,
    ) -> tuple[Sala, Participante] | None:
        ref = _agora_utc(agora)
        with self._lock:
            achado = self._buscar_por_token_locked(token_hash, ref)
            if achado is None:
                return None
            sala, p = achado
            return self._to_sala(sala), self._to_participante(p)

    def _validar_tentativa_digitos_mem(
        self,
        sala_rec: Mapping[str, Any],
        p_rec: dict[str, Any],
        ultimos_4: str,
        max_tentativas: int,
        bloqueio_minutos: int,
        ref: datetime,
    ) -> dict[str, Any] | None:
        sala = self._to_sala(sala_rec)
        if p_rec["visto_em"] is not None:
            return {"status": "ja_visto", "sala": sala, "participante": self._to_participante(p_rec)}

        if p_rec["bloqueado_ate"] is not None and p_rec["bloqueado_ate"] > ref:
            return {
                "status": "bloqueado",
                "sala": sala,
                "participante": self._to_participante(p_rec),
                "bloqueado_ate": p_rec["bloqueado_ate"],
            }

        if p_rec["bloqueado_ate"] is not None and p_rec["bloqueado_ate"] <= ref:
            p_rec["tentativas"] = 0
            p_rec["bloqueado_ate"] = None

        if not hmac.compare_digest(ultimos_4, p_rec["celular"][-4:]):
            p_rec["tentativas"] += 1
            if p_rec["tentativas"] >= max_tentativas:
                p_rec["bloqueado_ate"] = ref + timedelta(minutes=bloqueio_minutos)
                return {
                    "status": "bloqueado",
                    "sala": sala,
                    "participante": self._to_participante(p_rec),
                    "bloqueado_ate": p_rec["bloqueado_ate"],
                }
            return {
                "status": "erro_digitos",
                "sala": sala,
                "participante": self._to_participante(p_rec),
                "tentativas_restantes": max_tentativas - p_rec["tentativas"],
            }

        return None

    def verificar_digitos_participante(
        self,
        token_hash: str,
        ultimos_4: str,
        max_tentativas: int = 5,
        bloqueio_minutos: int = 15,
        agora: datetime | None = None,
    ) -> dict[str, Any]:
        ref = _agora_utc(agora)
        with self._lock:
            achado = self._buscar_por_token_locked(token_hash, ref)
            if achado is None:
                return {"status": "nao_encontrado"}
            sala_rec, p_rec = achado
            falha = self._validar_tentativa_digitos_mem(
                sala_rec, p_rec, ultimos_4, max_tentativas, bloqueio_minutos, ref
            )
            if falha is not None:
                return falha

            p_rec["tentativas"] = 0
            p_rec["bloqueado_ate"] = None
            return {
                "status": "confirmar",
                "sala": self._to_sala(sala_rec),
                "participante": self._to_participante(p_rec),
            }

    def revelar_participante(
        self,
        token_hash: str,
        ultimos_4: str,
        max_tentativas: int = 5,
        bloqueio_minutos: int = 15,
        agora: datetime | None = None,
    ) -> dict[str, Any]:
        ref = _agora_utc(agora)
        with self._lock:
            achado = self._buscar_por_token_locked(token_hash, ref)
            if achado is None:
                return {"status": "nao_encontrado"}
            sala_rec, p_rec = achado
            falha = self._validar_tentativa_digitos_mem(
                sala_rec, p_rec, ultimos_4, max_tentativas, bloqueio_minutos, ref
            )
            if falha is not None:
                return falha

            p_rec["visto_em"] = ref
            p_rec["tentativas"] = 0
            p_rec["bloqueado_ate"] = None
            para_id = self._pares.get((sala_rec["id"], p_rec["id"]))
            if para_id is None or para_id not in self._participantes:
                raise RuntimeError("Par sorteado não encontrado para o participante.")
            nome_sorteado = str(self._participantes[para_id]["nome"])
            return {
                "status": "revelado",
                "sala": self._to_sala(sala_rec),
                "participante": self._to_participante(p_rec),
                "nome_sorteado": nome_sorteado,
            }

    def apagar_expiradas(self, agora: datetime | None = None) -> int:
        ref = _agora_utc(agora)
        with self._lock:
            expiradas = [sid for sid, s in self._salas.items() if s["expira_em"] <= ref]
            for sid in expiradas:
                self._salas.pop(sid, None)
                pids = [pid for pid, p in self._participantes.items() if p["sala_id"] == sid]
                for pid in pids:
                    self._participantes.pop(pid, None)
                self._ordem_participantes = [pid for pid in self._ordem_participantes if pid not in pids]
                for k in [key for key in self._pares if key[0] == sid]:
                    self._pares.pop(k, None)
            return len(expiradas)
