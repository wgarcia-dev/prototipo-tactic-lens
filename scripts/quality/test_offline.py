"""Run local tests with paid LLM calls and real SMTP explicitly blocked."""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch


def main():
    root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(root / "tests"))
    loader = unittest.defaultTestLoader
    suite = loader.loadTestsFromNames(sys.argv[1:]) if sys.argv[1:] else loader.discover(str(root / "tests"))
    with (
        patch(
            "httpx.HTTPTransport.handle_request",
            side_effect=AssertionError("HTTP externo bloqueado en pruebas"),
        ),
        patch(
            "httpx.AsyncHTTPTransport.handle_async_request",
            side_effect=AssertionError("HTTP externo bloqueado en pruebas"),
        ),
        patch("smtplib.SMTP", side_effect=AssertionError("SMTP real bloqueado en pruebas")),
        patch("smtplib.SMTP_SSL", side_effect=AssertionError("SMTP real bloqueado en pruebas")),
    ):
        result = unittest.TextTestRunner(verbosity=1).run(suite)
    raise SystemExit(not result.wasSuccessful())


if __name__ == "__main__":
    main()
