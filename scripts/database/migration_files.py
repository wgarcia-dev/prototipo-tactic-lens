"""Locate versioned SQL by the filenames stored in PostgreSQL and backups."""

from pathlib import Path


MIGRATIONS = Path(__file__).resolve().parents[2] / "database" / "migrations"


def migration_files(directory=MIGRATIONS):
    files = {}
    for path in sorted(directory.rglob("*.sql"), key=lambda item: item.name):
        if path.name in files:
            raise ValueError(f"Nombre de migración duplicado: {path.name}")
        files[path.name] = path
    return files
