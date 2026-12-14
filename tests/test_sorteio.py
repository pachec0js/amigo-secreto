"""Testes do algoritmo de sorteio, validação de participantes e normalização de celular."""

from __future__ import annotations

import pytest

from app.sorteio import (
    MAX_PARTICIPANTES,
    MIN_PARTICIPANTES,
    formatar_celular,
    normalizar_celular,
    sortear,
    validar,
    validar_lista_participantes,
    validar_participante,
)


def _participantes(qtd: int) -> list[dict[str, str]]:
    return [
        {"id": f"id-{i}", "nome": f"Pessoa {i}", "celular": f"55119{i:08d}"}
        for i in range(qtd)
    ]


def _eh_ciclo_unico(pares: list[tuple[dict[str, str], dict[str, str]]]) -> bool:
    mapa = {d["id"]: r["id"] for d, r in pares}
    inicio = next(iter(mapa))
    atual = inicio
    visitados: set[str] = set()
    for _ in range(len(mapa)):
        if atual in visitados:
            return False
        visitados.add(atual)
        atual = mapa[atual]
    return atual == inicio and len(visitados) == len(mapa)


def test_sortear_10000_rodadas_de_3_a_30_pessoas() -> None:
    tamanhos = list(range(3, 31))
    for i in range(10_000):
        qtd = tamanhos[i % len(tamanhos)]
        participantes = _participantes(qtd)
        pares = sortear(participantes)

        assert len(pares) == qtd
        assert validar(pares)
        assert _eh_ciclo_unico(pares)

        doadores = [d["id"] for d, _ in pares]
        receptores = [r["id"] for _, r in pares]
        esperados = {p["id"] for p in participantes}

        assert set(doadores) == esperados
        assert set(receptores) == esperados
        assert len(doadores) == len(set(doadores))
        assert len(receptores) == len(set(receptores))
        assert all(d != r for d, r in zip(doadores, receptores))


def test_sortear_rejeita_menos_que_minimo_e_mais_que_maximo() -> None:
    with pytest.raises(ValueError):
        sortear(_participantes(MIN_PARTICIPANTES - 1))

    with pytest.raises(ValueError):
        sortear(_participantes(MAX_PARTICIPANTES + 1))


@pytest.mark.parametrize(
    "pares_invalidos",
    [
        [],
        [("a", "b"), ("b", "a")],
        [("a", "a"), ("b", "c"), ("c", "b")],
        [("a", "b"), ("b", "b"), ("c", "a")],
        [("a", "b"), ("a", "c"), ("b", "a")],
        [("a", "b"), ("b", "c"), ("c", "d")],
        [("a", ""), ("b", "a"), ("c", "b")],
        [("a",)],
        "invalido",
    ],
)
def test_validar_rejeita_pares_invalidos(pares_invalidos: object) -> None:
    assert validar(pares_invalidos) is False  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("entrada", "esperado"),
    [
        ("11999998888", "5511999998888"),
        ("(11) 99999-8888", "5511999998888"),
        ("+55 (11) 99999-8888", "5511999998888"),
        ("5511999998888", "5511999998888"),
        ("11 3333-4444", "551133334444"),
        ("+55 21 3333-4444", "552133334444"),
        ("55999998888", "5555999998888"),
        ("5555999998888", "5555999998888"),
        ("", None),
        ("12345", None),
        ("00999998888", None),
        ("20999998888", None),
        ("11888887777", None),
        ("1100008888", None),
        ("1199999888a", None),
        ("11999998888\n", None),
        ("55119999988889", None),
    ],
)
def test_normalizar_celular(entrada: str, esperado: str | None) -> None:
    assert normalizar_celular(entrada) == esperado


def test_formatar_celular() -> None:
    assert formatar_celular("5511999998888") == "(11) 99999-8888"
    assert formatar_celular("551133334444") == "(11) 3333-4444"


def test_validar_participante_rejeita_duplicado_com_formatos_diferentes() -> None:
    existentes = [{"nome": "Ana", "celular": "5511999998888"}]
    ok, erro, limpo = validar_participante("Outra Ana", "(11) 99999-8888", existentes)
    assert ok is False
    assert erro is not None
    assert limpo is None


def test_validar_participante_limites_nome_e_controle() -> None:
    ok_vazio, _, _ = validar_participante("   ", "11999998888")
    ok_longo, _, _ = validar_participante("A" * 61, "11999998888")
    ok_ctrl, _, _ = validar_participante("Maria\nSilva", "11999998888")
    assert ok_vazio is False
    assert ok_longo is False
    assert ok_ctrl is False

    ok_ok, erro, limpo = validar_participante("  Maria   Silva ", "(11) 99999-8888")
    assert ok_ok is True
    assert erro is None
    assert limpo == {"nome": "Maria Silva", "celular": "5511999998888"}


def test_validar_lista_participantes_maximo_50() -> None:
    lista_50 = _participantes(50)
    ok_50, erro_50 = validar_lista_participantes(lista_50)
    assert ok_50 is True
    assert erro_50 is None

    lista_51 = _participantes(51)
    ok_51, erro_51 = validar_lista_participantes(lista_51)
    assert ok_51 is False
    assert erro_51 is not None
