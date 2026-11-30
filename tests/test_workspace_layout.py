"""Smoke tests for package imports and runtime resources without external services."""

import json
from pathlib import Path
import unittest
from unittest.mock import patch

from backend.analysis.analysis_execution import AnalysisFailure, provider_configuration
from backend.analysis.analysis_model import OFFICIAL
from backend.analysis.analysis_state import implementation_version
from backend.api import app
from backend.observables.threat_evaluation import MATRIX


class WorkspaceLayoutTests(unittest.TestCase):
    def test_registered_api_routes(self):
        routes = app.openapi()["paths"]
        self.assertIn("get", routes["/api/health"])
        self.assertIn("post", routes["/api/sesiones/{id_sesion}/analizar"])
        self.assertIn("get", routes["/api/respuestas-incidentes/configuracion"])
        self.assertIn("get", routes["/api/salvaguardas/configuracion"])

    def test_analysis_loads_catalogs_and_fingerprint(self):
        self.assertTrue(OFFICIAL)
        self.assertTrue(MATRIX)
        self.assertEqual(len(implementation_version()), 64)
        catalog = (
            Path(__file__).resolve().parents[1] / "backend/resources/detection/known_hashes.json"
        )
        entries = json.loads(catalog.read_text(encoding="utf-8"))
        self.assertIsInstance(entries, list)
        self.assertTrue(entries)
        self.assertTrue(all("sha256" in entry for entry in entries))

    @patch.dict(
        "os.environ",
        {
            "LLM_PROVIDER": "example",
            "LLM_MODEL": "model",
            "LLM_API_KEY": "test-key",
            "LLM_BASE_URL": "https://example.invalid/v1/",
            "LLM_TIMEOUT_SECONDS": "12",
        },
        clear=True,
    )
    def test_provider_configuration_and_public_failure(self):
        self.assertEqual(
            provider_configuration(),
            ("https://example.invalid/v1", "model", "test-key", 12),
        )
        with patch.dict("os.environ", {"LLM_BASE_URL": "https://example.invalid/?query=1"}):
            with self.assertRaises(AnalysisFailure) as failure:
                provider_configuration()
        self.assertEqual(failure.exception.public()["fase"], "configuracion")
