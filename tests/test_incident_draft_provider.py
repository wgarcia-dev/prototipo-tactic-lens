"""Offline checks for the DeepSeek draft contract."""

import json
import os
import unittest
from unittest.mock import Mock, patch

import httpx

from backend.incidents.automation.draft_provider import DraftResult, EXAMPLE, SYSTEM, generate, total_usage

CONFIG = ("https://api.example.invalid", "deepseek-v4-pro", "fixture-only", 4, 5)
CONTEXT = {"evidencia": [{"evento": "1"}], "mitre": [], "antecedentes": []}
NOTE = "Verificar la evidencia sintética en revisión manual."


def proposal(event="1", *, second=False):
    action = {
        "clave": "A1", "fase": "investigacion", "medida": "Revisar evidencia sintética",
        **dict.fromkeys(("descripcion", "objetivo", "justificacion", "resultado_esperado",
                         "criterio_verificacion"), NOTE),
        "prioridad": "alta", "rol_sugerido": "administrador", "plazo_dias": 2,
        "eventos": [event],
    }
    return {"plan": {
        "titulo": "Respuesta de laboratorio",
        **dict.fromkeys(("objetivo", "resumen", "alcance", "estrategia", "resultado_esperado",
                         "criterio_resolucion", "criterio_cierre"), NOTE),
        "eventos": [event], "prioridad": "alta",
        "acciones": [action] + (
            [{**action, "clave": "A2", "medida": "Documentar revisión", "dependencias": ["A1"]}]
            if second else []
        ),
    }}


def response(finish="stop", content=None, status=200):
    return httpx.Response(
        status,
        json={
            "choices": [{"finish_reason": finish, "message": {"content": content}}],
            "usage": {"completion_tokens": 2800, "completion_tokens_details": {"reasoning_tokens": 2800}},
        },
        request=httpx.Request("POST", "https://api.example.invalid/chat/completions"),
    )


class IncidentDraftProviderTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {
            "INCIDENT_RESPONSE_DRAFT_MAX_TOKENS": "4096",
            "INCIDENT_RESPONSE_DRAFT_MAX_RETRY_TOKENS": "8192",
        }))

    def test_truncation_advances_budget_and_counts_usage_without_inline_retry(self):
        send = Mock(side_effect=[
            response("length", None),
            response(content=json.dumps(proposal())),
        ])
        first = generate(CONFIG, CONTEXT, send=send)
        self.assertEqual((first.error, first.retryable, send.call_count), ("respuesta_truncada", True, 1))
        second = generate(CONFIG, CONTEXT, previous_error=first.error, previous_usage=first.usage, send=send)
        self.assertIsNone(second.error)
        self.assertEqual(second.result.plan.acciones[0].eventos, ["1"])
        payloads = [call.kwargs["json"] for call in send.call_args_list]
        self.assertEqual([p["max_tokens"] for p in payloads], [4096, 8192])
        self.assertEqual(payloads[0]["thinking"], {"type": "disabled"})
        self.assertEqual(payloads[0]["response_format"], {"type": "json_object"})
        self.assertEqual(total_usage(first.usage, second.usage)["solicitudes"], 2)
        self.assertEqual(total_usage(first.usage, second.usage)["reasoning_tokens"], 5600)
        stopped = generate(CONFIG, CONTEXT, previous_usage=second.usage, send=Mock(return_value=response("length")))
        self.assertFalse(stopped.retryable)

    def test_distinguishes_terminal_and_transient_responses(self):
        for reply, code, retry in (
            (response(content="   "), "respuesta_vacia", True),
            (response(content="{"), "json_invalido", False),
            (response(content="{}"), "estructura_invalida", False),
            (response(content=json.dumps(proposal("999"))), "citas_invalidas", False),
            (response("content_filter"), "respuesta_filtrada", False),
            (response(status=401), "proveedor_no_disponible", False),
            (response(status=429), "proveedor_no_disponible", True),
            (response(status=503), "proveedor_no_disponible", True),
            (response(status=408), "proveedor_timeout", True),
        ):
            with self.subTest(code=code, status=reply.status_code):
                outcome = generate(CONFIG, CONTEXT, send=Mock(return_value=reply))
                self.assertEqual((outcome.error, outcome.retryable), (code, retry))
                self.assertIsNone(outcome.result)

    def test_timeout_retry_and_oversized_context_never_logs_input(self):
        failing = Mock(side_effect=httpx.ReadTimeout("contenido-privado"))
        with self.assertLogs("backend.incidents.automation.draft_provider", "INFO") as logs:
            result = generate(CONFIG, CONTEXT, send=failing)
        self.assertEqual((result.error, result.retryable), ("proveedor_timeout", True))
        self.assertNotIn("contenido-privado", "\n".join(logs.output))
        skipped = Mock()
        result = generate(CONFIG, {"extra": "x" * 14001}, send=skipped)
        self.assertEqual(result.error, "contexto_demasiado_grande")
        skipped.assert_not_called()

    def test_prompt_schema_example_and_abstention_match_validator(self):
        self.assertEqual(json.loads(SYSTEM.split("Esquema JSON de salida: ", 1)[1]), DraftResult.model_json_schema())
        for document in (EXAMPLE.model_dump(exclude_unset=True), {"abstencion": "Faltan citas verificables."}):
            outcome = generate(CONFIG, CONTEXT, send=Mock(return_value=response(content=json.dumps(document))))
            self.assertIsNone(outcome.error)

    def test_schema_diagnostic_reports_fields_and_types_without_provider_values(self):
        document = proposal()
        action = document["plan"]["acciones"][0]
        del action["eventos"]
        action.update(plazo_dias="valor-privado", **{"clave-privada": "dato-privado"})
        with self.assertLogs("backend.incidents.automation.draft_provider", "WARNING") as logs:
            outcome = generate(CONFIG, CONTEXT, send=Mock(return_value=response(content=json.dumps(document))))
        self.assertEqual(outcome.error, "estructura_invalida")
        diagnostics = json.loads(logs.output[0].split("(respuesta): ", 1)[1])
        self.assertIn({"ruta": ["plan", "acciones", 0, "plazo_dias"], "tipo": "int_type"}, diagnostics)
        self.assertIn({"ruta": ["plan", "acciones", 0, "eventos"], "tipo": "missing"}, diagnostics)
        self.assertIn({"ruta": ["plan", "acciones", 0, "<desconocido>"], "tipo": "extra_forbidden"}, diagnostics)
        self.assertNotIn("privad", "\n".join(logs.output))

    def test_mitre_and_antecedents_require_their_linked_evidence(self):
        context = {**CONTEXT, "mitre": [("1", "T1082", "confirmado")],
                   "antecedentes": [{"id": "anterior", "eventos": ["1"]}]}
        for technique, antecedent, expected in (
            ("T1082", "anterior", None),
            ("T1083", "anterior", "citas_invalidas"),
            ("T1082", "ajeno", "citas_invalidas"),
        ):
            with self.subTest(technique=technique, antecedent=antecedent):
                document = proposal()
                document["plan"]["acciones"][0].update(mitre=[technique], antecedente=antecedent)
                result = generate(CONFIG, context, send=Mock(return_value=response(content=json.dumps(document))))
                self.assertEqual(result.error, expected)
                self.assertFalse(result.retryable)
