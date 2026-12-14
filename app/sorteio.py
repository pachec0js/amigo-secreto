"""Validação de participantes, normalização de celular BR e sorteio por ciclo único."""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

MIN_PARTICIPANTES = 3
MAX_PARTICIPANTES = 50
MAX_NOME_LEN = 60
MAX_EVENTO_LEN = 80
MAX_VALOR_LEN = 80
MAX_LOCAL_LEN = 80

_CHARS_CELULAR_PERMITIDOS_RE = re.compile(r"^[\d\s()+\-.]+$")


def _tem_controle(texto: str) -> bool:
    return "\r" in texto or "\n" in texto or "\x00" in texto


def limpar_texto(texto: str) -> str:
    """Remove excesso de espaços internos e nas pontas."""
    return " ".join(texto.strip().split())


def normalizar_celular(celular: str) -> str | None:
    """Normaliza celular brasileiro para ``55`` + DDD + número (12 ou 13 dígitos).

    Aceita 10 ou 11 dígitos nacionais, com ou sem máscara e com ou sem ``+55``.
    Retorna ``None`` se o formato for inválido.
    """
    if not isinstance(celular, str) or _tem_controle(celular):
        return None
    bruto = celular.strip()
    if not bruto or len(bruto) > 30 or not _CHARS_CELULAR_PERMITIDOS_RE.match(bruto):
        return None

    digitos = re.sub(r"\D", "", bruto)
    if len(digitos) in (12, 13) and digitos.startswith("55"):
        nacional = digitos[2:]
    elif len(digitos) in (10, 11):
        nacional = digitos
    else:
        return None

    ddd = int(nacional[:2])
    if ddd < 11 or ddd > 99 or nacional[1] == "0":
        return None

    if len(nacional) == 11:
        if nacional[2] != "9":
            return None
    elif nacional[2] in "01":
        return None

    return f"55{nacional}"


def formatar_celular(celular_norm: str) -> str:
    """Formata ``55DDDNNNNNNNNN`` para exibição legível no painel."""
    digitos = re.sub(r"\D", "", celular_norm)
    if len(digitos) in (12, 13) and digitos.startswith("55"):
        nacional = digitos[2:]
        ddd = nacional[:2]
        resto = nacional[2:]
        if len(resto) == 9:
            return f"({ddd}) {resto[:5]}-{resto[5:]}"
        return f"({ddd}) {resto[:4]}-{resto[4:]}"
    return celular_norm


def validar_participante(
    nome: str,
    celular: str,
    existentes: Iterable[Mapping[str, Any]] = (),
) -> tuple[bool, str | None, dict[str, str] | None]:
    """Valida nome, celular BR e duplicidade na sala."""
    if not isinstance(nome, str) or not isinstance(celular, str):
        return False, "Nome e celular devem ser textos válidos.", None

    if _tem_controle(nome) or _tem_controle(celular):
        return False, "Nome e celular não podem conter quebras de linha.", None

    nome_limpo = limpar_texto(nome)
    if not nome_limpo:
        return False, "Informe o nome do participante.", None
    if len(nome_limpo) > MAX_NOME_LEN:
        return False, f"O nome deve ter no máximo {MAX_NOME_LEN} caracteres.", None

    celular_norm = normalizar_celular(celular)
    if celular_norm is None:
        return False, "Informe um celular brasileiro válido com DDD (10 ou 11 dígitos).", None

    for item in existentes:
        existente_cel = item.get("celular", "")
        if isinstance(existente_cel, str):
            existente_norm = normalizar_celular(existente_cel) or existente_cel.strip()
            if existente_norm == celular_norm:
                return False, "Já existe um participante com este celular nesta sala.", None

    return True, None, {"nome": nome_limpo, "celular": celular_norm}


def validar_lista_participantes(
    participantes: Sequence[Mapping[str, Any]],
    minimo: int = MIN_PARTICIPANTES,
    maximo: int = MAX_PARTICIPANTES,
) -> tuple[bool, str | None]:
    """Valida lista completa de participantes (limites, formato e unicidade)."""
    if len(participantes) < minimo:
        return False, f"É necessário cadastrar pelo menos {minimo} participantes."
    if len(participantes) > maximo:
        return False, f"O limite máximo é de {maximo} participantes por sala."

    vistos: list[dict[str, str]] = []
    for p in participantes:
        if not isinstance(p, Mapping):
            return False, "Formato de participante inválido."
        ok, erro, limpo = validar_participante(
            p.get("nome", ""),
            p.get("celular", ""),
            existentes=vistos,
        )
        if not ok or limpo is None:
            return False, erro
        vistos.append(limpo)

    return True, None


def _chave_participante(participante: Any) -> str | None:
    """Extrai chave canônica única para validar bijeção e ausência de ponto fixo."""
    if isinstance(participante, Mapping):
        pid = participante.get("id")
        if pid is not None and str(pid).strip():
            return f"id:{str(pid).strip()}"
        celular = participante.get("celular")
        if isinstance(celular, str) and celular.strip():
            return normalizar_celular(celular) or celular.strip()
        return None
    if isinstance(participante, str):
        limpo = participante.strip()
        return limpo.lower() if limpo else None
    return None


def validar(pares: Sequence[tuple[Any, Any]] | Mapping[Any, Any]) -> bool:
    """Valida se os pares formam uma bijeção sem pontos fixos (mínimo 3)."""
    if isinstance(pares, Mapping):
        lista = list(pares.items())
    elif isinstance(pares, Sequence) and not isinstance(pares, (str, bytes)):
        lista = list(pares)
    else:
        return False

    if len(lista) < MIN_PARTICIPANTES:
        return False

    doadores: list[str] = []
    receptores: list[str] = []

    for item in lista:
        if not isinstance(item, tuple) or len(item) != 2:
            return False
        doador, receptor = item
        chave_d = _chave_participante(doador)
        chave_r = _chave_participante(receptor)
        if chave_d is None or chave_r is None or chave_d == chave_r:
            return False
        doadores.append(chave_d)
        receptores.append(chave_r)

    if len(set(doadores)) != len(doadores):
        return False
    if len(set(receptores)) != len(receptores):
        return False
    if set(doadores) != set(receptores):
        return False

    return True


def sortear(participantes: Sequence[Mapping[str, Any]]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Realiza o sorteio por ciclo único fechado usando ``secrets.SystemRandom``.

    Garante ``p[0] -> p[1] -> ... -> p[n-1] -> p[0]``, bijeção e ausência de
    pontos fixos. Valida com ``validar(pares)`` antes de retornar.
    """
    ok, erro = validar_lista_participantes(participantes)
    if not ok:
        raise ValueError(erro or "Lista de participantes inválida.")

    ordem = [dict(p) for p in participantes]
    rng = secrets.SystemRandom()
    rng.shuffle(ordem)

    total = len(ordem)
    pares = [(ordem[i], ordem[(i + 1) % total]) for i in range(total)]

    if not validar(pares):
        raise ValueError("Falha na validação interna do sorteio: pares inválidos.")

    return pares
