"""Script de migração idempotente para aplicar db/schema.sql via DATABASE_URL."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import psycopg


def aplicar_schema(database_url: str | None = None, schema_path: Path | None = None) -> None:
    """Aplica o arquivo db/schema.sql no banco Postgres configurado em DATABASE_URL."""
    dsn = (database_url if database_url is not None else os.environ.get("DATABASE_URL", "")).strip()
    if not dsn:
        raise RuntimeError("DATABASE_URL não definida no ambiente.")

    caminho = schema_path or (Path(__file__).resolve().parent.parent / "db" / "schema.sql")
    sql = caminho.read_text(encoding="utf-8")

    with psycopg.connect(dsn, connect_timeout=15) as conn:
        with conn.transaction():
            conn.execute(sql)


def main() -> int:
    try:
        aplicar_schema()
    except Exception as exc:
        print(f"Erro ao aplicar schema ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1
    print("Schema aplicado com sucesso.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
