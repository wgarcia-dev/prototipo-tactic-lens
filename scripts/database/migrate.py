"""Apply reviewed, versioned SQL migrations without recreating the schema."""

import hashlib
import os
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import text

from backend.storage.db import migration_engine
from backend.storage.db_access import configure_runtime_grants, verify_migration_owner

MIGRATIONS = Path(__file__).resolve().parents[2] / "database" / "migrations"
# Keep the published SQL and its checksum for collaborators who already applied
# it. New installations must not delete historical evidence during integration.
DEFERRED_DATA_MIGRATIONS = {"008_limpieza_dominios.sql"}


def migrate(engine, runtime_role=None):
    applied, deferred = [], []
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(724610901)"))
        if runtime_role:
            verify_migration_owner(conn)
        conn.execute(
            text("""CREATE TABLE IF NOT EXISTS honeypot.schema_migration (
            version varchar(100) PRIMARY KEY, checksum varchar(64) NOT NULL,
            aplicado_en timestamptz NOT NULL DEFAULT now())""")
        )
        for path in sorted(MIGRATIONS.rglob("*.sql"), key=lambda path: path.name):
            sql = path.read_text(encoding="utf-8")
            digest = hashlib.sha256(sql.encode()).hexdigest()
            previous = conn.scalar(
                text("SELECT checksum FROM honeypot.schema_migration WHERE version=:v"),
                {"v": path.name},
            )
            if previous:
                if previous != digest:
                    raise RuntimeError("Migración aplicada modificada: " + path.name)
                continue
            if path.name in DEFERRED_DATA_MIGRATIONS:
                deferred.append(path.name)
                continue
            collision = conn.scalar(
                text("""SELECT count(*) FROM
                (SELECT lower(btrim(correo)) FROM honeypot.usuario
                 GROUP BY lower(btrim(correo)) HAVING count(*)>1) c""")
            )
            if collision:
                raise RuntimeError(
                    "Hay correos duplicados normalizados; resuélvalos antes de migrar"
                )
            # psycopg's simple-query protocol supports the reviewed multi-statement SQL.
            conn.connection.driver_connection.execute(sql, prepare=False)
            conn.execute(
                text("INSERT INTO honeypot.schema_migration(version,checksum) VALUES(:v,:c)"),
                {"v": path.name, "c": digest},
            )
            applied.append(path.name)
        if runtime_role:
            configure_runtime_grants(conn, runtime_role)
    return {"applied": applied, "deferred": deferred}


if __name__ == "__main__":
    load_dotenv()
    engine = migration_engine()
    try:
        result = migrate(engine, runtime_role=os.environ["DATABASE_USER"])
        print("Migraciones aplicadas. Los datos existentes se conservan.")
        if result["deferred"]:
            print("Limpieza destructiva NO ejecutada: " + ", ".join(result["deferred"]))
    finally:
        engine.dispose()
