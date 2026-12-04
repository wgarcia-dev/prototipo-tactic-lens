"""Evidence-scoped projections of stored session analyses for draft generation."""

from ipaddress import ip_address
import re


IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6 = re.compile(r"(?<![\w:])[0-9a-fA-F:]*:[0-9a-fA-F:]+(?![\w:])")


def redact_nonpublic_addresses(value):
    if isinstance(value, dict):
        return {key: redact_nonpublic_addresses(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_nonpublic_addresses(item) for item in value]
    if not isinstance(value, str):
        return value

    def replace(match):
        candidate = match.group()
        try:
            address = ip_address(candidate)
        except ValueError:
            return candidate
        return candidate if address.is_global else "[direccion no publica omitida]"

    return IPV6.sub(replace, IPV4.sub(replace, value))


def allowed(value, choices):
    return value if isinstance(value, str) and value in choices else None


def session_finding(analysis_id, payload, refs):
    # Use structured classifications only. Raw commands, model narratives and credentials stay local.
    if not isinstance(payload, dict) or not refs:
        return None
    impact = payload.get("evaluacion_impacto")
    threat = payload.get("evaluacion_amenaza")
    if not isinstance(impact, dict) or not isinstance(threat, dict):
        return None
    impact_refs = impact.get("eventos")
    intersection = refs & {str(item) for item in impact_refs} if isinstance(impact_refs, list) else set()
    if not intersection:
        return None
    return {"analisis": analysis_id, "eventos": sorted(intersection, key=int),
            "impacto_observado": allowed(impact.get("impacto_observado"), {"IO01", "IO02", "IO03", "IO04", "IO05"}),
            "impacto_potencial": allowed(impact.get("impacto_potencial"), {"bajo", "moderado", "alto", "no_evaluable"}),
            "confianza": allowed(threat.get("confianza_evaluacion"), {"baja", "media", "alta", "no_evaluable"})}
