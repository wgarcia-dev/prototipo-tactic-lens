"""Run D1/D2/Sigma integration against a fresh local PostgreSQL, never the project DB.

Requires PostgreSQL 18 with pgvector and the project's Python dependencies.
Artifacts remain in ignored .local; the temporary server always stops on exit.
"""

import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    root = Path(__file__).resolve().parents[2]
    binaries = Path(os.getenv("PG_BIN", "C:/Program Files/PostgreSQL/18/bin"))
    with socket.socket() as probe:
        if probe.connect_ex(("127.0.0.1", 56591)) == 0:
            raise RuntimeError("Port 56591 is occupied; no existing server will be modified")
    artifacts = root / ".local"
    artifacts.mkdir(exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="incidents-test-", dir=artifacts))
    data = folder / "postgres"
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0

    def pg(command, *args):
        # A Windows server child can inherit pipe handles beyond pg_ctl's exit.
        # Files let the parent return immediately without waiting for the server.
        output = folder / (command + ".log")
        with output.open("w", encoding="utf-8") as log:
            result = subprocess.run(
                [str(binaries / command), *map(str, args)],
                cwd=root,
                stdout=log,
                stderr=subprocess.STDOUT,
                creationflags=flags,
                timeout=90,
            )
        if result.returncode:
            raise RuntimeError(f"{command}: {output.read_text(encoding='utf-8', errors='replace')}")

    env = dict(
        os.environ,
        DATABASE_HOST="127.0.0.1",
        DATABASE_PORT="56591",
        DATABASE_NAME="tacticlens_incidentes_integracion",
        DATABASE_USER="fixture_owner",
        DATABASE_PASSWORD="isolated-fixture",
        DATABASE_ENFORCE_RUNTIME_ROLE="false",
        HONEYPOT_ID="00000000-0000-4000-8000-000000000001",
        HONEYPOT_ID_COWRIE_SHELL="",
        HONEYPOT_ID_COWRIE_PROXY="",
        HONEYPOT_ID_COWRIE_LLM="",
        INGEST_API_KEY="isolated-synthetic-fixture-key",
        SIGMA_ENABLED="false",
        INCIDENT_RESPONSE_AUTO_ENABLED="false",
        INCIDENT_RESPONSE_EMAIL_ENABLED="false",
        MAIL_OUTBOX_ENABLED="false",
        MAIL_TRANSPORT="file",
        MAIL_DEV_DIRECTORY=str(folder / "mail"),
        LLM_API_KEY="",
        LLM_BASE_URL="https://fixture.invalid",
        HF_HUB_OFFLINE="1",
        TRANSFORMERS_OFFLINE="1",
        AUTH_ENV="development",
        PYTHONUTF8="1",
    )
    os.environ.update(env)
    pg("initdb", "-D", data, "-U", "fixture_owner", "--auth=trust", "--encoding=UTF8", "--locale=C")
    started = False
    try:
        pg(
            "pg_ctl",
            "-D",
            data,
            "-l",
            folder / "postgres.log",
            "-o",
            "-h 127.0.0.1 -p 56591",
            "-w",
            "start",
        )
        started = True
        pg(
            "createdb",
            "-h",
            "127.0.0.1",
            "-p",
            "56591",
            "-U",
            "fixture_owner",
            env["DATABASE_NAME"],
        )
        options = (
            "-h",
            "127.0.0.1",
            "-p",
            "56591",
            "-U",
            "fixture_owner",
            "-d",
            env["DATABASE_NAME"],
            "-v",
            "ON_ERROR_STOP=1",
        )
        pg("psql", *options, "-c", "CREATE EXTENSION vector")
        pg("psql", *options, "-f", root / "database/honeypot_schema.sql")
        from backend.storage.db import database_engine
        from scripts.database.migrate import migrate
        from scripts.database.seed_catalog import seed_catalog
        from pgvector.sqlalchemy import VECTOR  # Register reflected vector columns.
        from sqlalchemy import MetaData, Table

        engine = database_engine()
        try:
            migrate(engine)
            meta = MetaData()
            tables = {
                name: Table(name, meta, schema="honeypot", autoload_with=engine)
                for name in (
                    "honeypot",
                    "tipo_ioc",
                    "tactica_mitre",
                    "tecnica_mitre",
                    "tecnica_tactica",
                )
            }
            with engine.begin() as conn:
                seed_catalog(conn, tables)
                conn.execute(
                    tables["honeypot"]
                    .insert()
                    .values(
                        id_honeypot=env["HONEYPOT_ID"], nombre="Fixture aislada", host="localhost"
                    )
                )
        finally:
            engine.dispose()
        tests = sys.argv[1:] or [
            "test_incident_draft_provider",
            "test_incident_response_flow",
            "test_incident_operational.OperationalWorker.test_budget_survives_restart_and_concurrency_without_consuming_attempts",
            "test_incident_operational.OperationalContracts",
            "test_sigma_intelligence.SigmaPostgres.test_catalog_replay_relationships_and_provenance",
            "test_sigma_intelligence.IntelligenceContracts",
        ]
        env["PYTHONPATH"] = str(root / "tests") + os.pathsep + str(root)
        print(f"Running tests. Log: {folder / 'tests.log'}", flush=True)
        with (folder / "tests.log").open("w", encoding="utf-8") as log:
            result = subprocess.run(
                [sys.executable, "-m", "scripts.quality.test_offline", *tests],
                cwd=root,
                env=env,
                creationflags=flags,
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=900,
            )
        print((folder / "tests.log").read_text(encoding="utf-8", errors="replace"))
        print(f"Artifacts: {folder}")
        return result.returncode
    finally:
        if started:
            pg("pg_ctl", "-D", data, "-m", "fast", "-w", "stop")


if __name__ == "__main__":
    raise SystemExit(main())
