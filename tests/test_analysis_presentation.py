from copy import deepcopy
from io import BytesIO
import json
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from backend.analysis.presentation import provider_instructions, report_presentation
from backend.reports.report_export import render_docx, render_pdf


class AnalysisPresentationTests(TestCase):
    def report(self):
        return {"title": "Respuesta del servidor señuelo", "status": "Sin impacto externo corroborado",
                "reference": "fixture", "snapshot_id": "preservado", "metadata": [["Fuente", "Sensor Cowrie"]],
                "sections": [{"title": "Sistema señuelo", "paragraphs": ["Actividad en el honeypot Cowrie."],
                              "columns": ["Entrada en Cowrie", "Evento", "Grado"],
                              "rows": [["echo entorno señuelo", "#123", "resultado_en_honeypot"]]}]}

    def test_reports_keep_snapshot_evidence_and_provenance(self):
        source = self.report()
        original = deepcopy(source)
        result = report_presentation(source)
        self.assertEqual(source, original)
        self.assertEqual(result["snapshot_id"], "preservado")
        self.assertEqual(result["metadata"], source["metadata"])
        self.assertEqual(result["sections"][0]["rows"][0][1], "#123")
        self.assertNotIn("echo", result["sections"][0]["rows"][0][0])
        self.assertNotRegex(json.dumps(result, ensure_ascii=False), r"(?i)honeypot|señuelo")

    def test_pdf_payload_and_word_document_use_the_same_prose(self):
        report = self.report()
        report["status"] = "Borrador aprobado"
        section = report["sections"][0]
        section["paragraphs"].append("El borrador histórico figura como borrador generado por IA.")
        with patch("backend.reports.report_export.subprocess.run") as renderer:
            render_pdf(report)
        payload = renderer.call_args.kwargs["input"].decode()
        self.assertNotRegex(payload, r"(?i)honeypot|señuelo|se\\u00f1uelo")
        self.assertIn("Propuesta aprobada", payload)
        self.assertNotRegex(payload, r"(?i)borrador")
        with ZipFile(BytesIO(render_docx(report))) as word:
            document = word.read("word/document.xml").decode()
        self.assertIn("servidor monitoreado", document)
        self.assertIn("Propuesta aprobada", document)
        self.assertIn("La propuesta histórica figura como propuesta generada por IA.", document)
        self.assertIn("#123", document)
        self.assertNotRegex(document, r"(?i)honeypot|señuelo|borrador")

    def test_proposal_terminology_preserves_links_and_provider_instructions(self):
        report = self.report()
        link = "https://example.com/borradores/1"
        report["sections"][0]["paragraphs"] = ["Consulte el borrador: " + link]
        self.assertEqual(report_presentation(report)["sections"][0]["paragraphs"], ["Consulte la propuesta: " + link])
        self.assertIn("Conserva el borrador.", provider_instructions("Conserva el borrador."))

    def test_provider_style_keeps_enum_values_and_the_original_input(self):
        original = "Resultado del honeypot. Valores: intento, resultado_en_honeypot."
        sent = provider_instructions(original)
        self.assertIn("sistema monitoreado", sent)
        self.assertIn("resultado_en_honeypot", sent)
        self.assertIn("corroboración independiente", sent)
        self.assertIn("del honeypot", original)
