"""Load the local project's private configuration with explicit precedence."""

import os
from pathlib import Path

from dotenv import dotenv_values


def load_local_environment():
    config = Path(__file__).resolve().parents[2] / ".env"
    if not config.is_file():
        raise RuntimeError("Falta el archivo .env en la raíz del proyecto")
    values = dotenv_values(config, interpolate=False)
    os.environ.update({key: value for key, value in values.items() if value is not None})
    os.environ["PYTHON_DOTENV_DISABLED"] = "1"
