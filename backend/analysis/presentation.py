"""Terminology shared by report views and the instructions sent to the provider."""

import json
from pathlib import Path
import re


_TERMS = Path(__file__).resolve().parents[2] / "frontend/src/presentation/analysisTerms.json"


def _read_rules(path):
    return tuple((re.compile(pattern, re.IGNORECASE), replacement)
                 for pattern, replacement in json.loads(path.read_text(encoding="utf-8")))


_RULES = _read_rules(_TERMS)
_RESPONSE_RULES = _read_rules(_TERMS.with_name("responseTerms.json"))
_LINKS = re.compile(r"((?:https?://|mailto:)\S+)", re.IGNORECASE)
_TECHNICAL_COLUMNS = {"Entrada en Cowrie", "Valor", "Evento Cowrie", "Tipo de evento"}
_GRADE = re.compile(r"\bresultado_en_honeypot\b")
_STYLE = (
    "\nEn títulos, resúmenes y textos narrativos, usa «servidor monitoreado», «sistema monitoreado», "
    "«activo objeto de análisis» o «infraestructura monitoreada», según corresponda. "
    "Mantén el origen y la condición simulada del registro en la procedencia técnica cuando corresponda. "
    "La terminología describe el activo observado. Conserva el grado de evidencia y la incertidumbre, "
    "y exige corroboración independiente para acreditar impacto o compromiso fuera de la captura. "
    "Copia las citas y los valores de las enumeraciones del esquema tal como se indican."
)


def _replace_terms(value, rules):
    for expression, replacement in rules:
        value = expression.sub(
            lambda match: replacement[:1].upper() + replacement[1:]
            if match.group()[0].isupper() else replacement,
            value,
        )
    return value


def analysis_text(value: str) -> str:
    return _replace_terms(value, _RULES)


def provider_instructions(original: str) -> str:
    # Display policy on the wire. Keep the methodology's stored base prompt and digest unchanged.
    return analysis_text(original) + _STYLE


def _report_text(value):
    if not isinstance(value, str):
        return value
    text = _GRADE.sub("resultado observado en el sistema monitoreado", analysis_text(value))
    return "".join(part if index % 2 else _replace_terms(part, _RESPONSE_RULES)
                   for index, part in enumerate(_LINKS.split(text)))


def _display_cell(column: str, value: str) -> str:
    displayed = _report_text(value)
    if column in _TECHNICAL_COLUMNS and displayed != value:
        return "Consulte el valor exacto en el evento citado."
    return displayed


def _display_section(section: dict) -> dict:
    columns = section["columns"]
    return {
        **section,
        "title": _report_text(section["title"]),
        "paragraphs": [_report_text(value) for value in section["paragraphs"]],
        "columns": [_report_text(column) for column in columns],
        "rows": [
            [_display_cell(columns[index] if index < len(columns) else "", value)
             for index, value in enumerate(row)]
            for row in section["rows"]
        ],
    }


def report_presentation(report: dict) -> dict:
    """Copy only visible report text, retaining the original evidence and signed snapshot."""
    return {
        **report,
        "title": _report_text(report["title"]),
        "status": _report_text(report["status"]),
        "metadata": [[_report_text(key), _report_text(value)] for key, value in report["metadata"]],
        "sections": [_display_section(section) for section in report["sections"]],
    }
