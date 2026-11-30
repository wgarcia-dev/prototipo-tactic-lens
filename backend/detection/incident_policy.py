from dataclasses import dataclass, field
import hashlib
import json
from collections import defaultdict
from datetime import datetime

LEVELS = ("informational", "low", "medium", "high", "critical")
POLICY_VERSION = "tacticlens-incidentes-1"


def classify(detections):
    categories = set()
    mapping = {
        "T1110": "fuerza_bruta",
        "T1003": "acceso_credenciales",
        "T1552": "acceso_credenciales",
        "T1098": "persistencia",
        "T1053": "persistencia",
        "T1562": "evasión_defensas",
        "T1485": "destruccion_datos",
        "T1105": "transferencia_archivos",
        "T1548": "elevacion_privilegios",
        "T1059": "ejecucion_comandos",
        "T1082": "descubrimiento",
    }
    for d in detections:
        for tag in d.get("mitre", []):
            key = tag.removeprefix("attack.").upper().split(".")[0]
            if key in mapping:
                categories.add(mapping[key])
        if d.get("verified_ioc"):
            categories.add("artefacto_malicioso_verificado")
    return sorted(categories) or ["actividad_sospechosa_por_clasificar"]


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


@dataclass(frozen=True)
class Policy:
    alert_threshold: str = "high"
    minimum_incident_level: str = "high"
    grouping_seconds: int = 300
    risk_weights: dict = field(default_factory=dict)
    risk_justification: str = ""

    def __post_init__(self):
        if (
            self.alert_threshold not in LEVELS
            or self.minimum_incident_level not in LEVELS
            or not 1 <= self.grouping_seconds <= 3600
        ):
            raise ValueError("Invalid incident policy")
        if self.risk_weights and (
            len(self.risk_justification.strip()) < 30
            or set(self.risk_weights) - {"severity", "correlation", "verified_ioc"}
            or any(type(v) is not int or not 0 <= v <= 100 for v in self.risk_weights.values())
            or sum(self.risk_weights.values()) > 100
        ):
            raise ValueError(
                "Risk weights require justification, supported factors and a total <=100"
            )

    @property
    def version(self):
        return POLICY_VERSION + ":" + digest(self.__dict__)[:16]


def identify(detections, events, policy):
    """Candidates need a correlation or independent rule/event evidence.

    Cross-session relationships require a shared file-transfer SHA256 and high
    detections within the window; IP never establishes incident membership.
    """
    eligible = [
        d
        for d in detections
        if LEVELS.index(d["severity"]) >= LEVELS.index(policy.minimum_incident_level)
    ]
    by_session = defaultdict(list)
    for d in eligible:
        for sid in d["session_ids"]:
            by_session[sid].append(d)
    candidates = []
    for sid, ds in by_session.items():
        # Sliding clusters, not fixed calendar buckets.
        ds.sort(key=lambda d: d["timestamp"])
        for end in ds:
            time = datetime.fromisoformat(end["timestamp"])
            window = [
                d
                for d in ds
                if 0
                <= (time - datetime.fromisoformat(d["timestamp"])).total_seconds()
                <= policy.grouping_seconds
            ]
            if any(
                d["kind"] == "correlation"
                or (d["severity"] == "critical" and d.get("verified_ioc"))
                for d in window
            ) or (
                len({d["rule_id"] for d in window}) >= 2
                and len({i for d in window for i in d["event_ids"]}) >= 2
            ):
                candidates.append(window)
    by_hash = defaultdict(list)
    for sid, ds in by_session.items():
        for e in events:
            raw = e.get("datos_originales") or {}
            value = raw.get("sha256") or raw.get("shasum")
            if (
                str(e["id_sesion"]) == sid
                and e.get("modalidad") != "desconocido"
                and e["tipo_evento"]
                in {"cowrie.session.file_download", "cowrie.session.file_upload"}
                and isinstance(value, str)
                and len(value) == 64
                and len(set(value.lower())) > 1
                and all(c in "0123456789abcdefABCDEF" for c in value)
            ):
                for d in ds:
                    if (
                        abs(
                            (
                                e["fecha_hora"] - datetime.fromisoformat(d["timestamp"])
                            ).total_seconds()
                        )
                        <= policy.grouping_seconds
                    ):
                        by_hash[value.lower()].append((d, str(e["id_evento"])))
    for pairs in by_hash.values():
        ds = [d for d, _ in pairs]
        for end in ds:
            time = datetime.fromisoformat(end["timestamp"])
            window = [
                d
                for d in ds
                if 0
                <= (time - datetime.fromisoformat(d["timestamp"])).total_seconds()
                <= policy.grouping_seconds
            ]
            if len({s for d in window for s in d["session_ids"]}) >= 2:
                for d in window:
                    d["related_event_ids"] = sorted(
                        set(d.get("related_event_ids", []))
                        | {
                            eid
                            for other, eid in pairs
                            if other["detection_id"] == d["detection_id"]
                        }
                    )
                candidates.append(window)
    # Union overlapping evidence sets; never count the same detection twice.
    groups = []
    for candidate in candidates:
        ids = {d["detection_id"] for d in candidate}
        merged = [group for group in groups if ids.intersection(group)]
        for group in merged:
            ids.update(group)
            groups.remove(group)
        groups.append(ids)
    index = {d["detection_id"]: d for d in eligible}
    return [[index[i] for i in sorted(group)] for group in groups]


def assess(detections, policy, verified_iocs=0):
    verified_iocs = verified_iocs or sum(bool(d.get("verified_ioc")) for d in detections)
    level = max((d["severity"] for d in detections), key=LEVELS.index)
    correlated = any(d["kind"] == "correlation" for d in detections)
    modes = sorted({m for d in detections for m in d["modalities"]})
    techniques = sorted({t.removeprefix("attack.").upper() for d in detections for t in d["mitre"]})
    confidence = (
        "media"
        if correlated or verified_iocs or len({d["rule_id"] for d in detections}) >= 2
        else "baja"
    )
    priority = (
        1
        if level == "critical" and confidence == "media"
        else 2
        if level in {"high", "critical"}
        else 3
    )
    factors = {
        "severity": LEVELS.index(level) / 4,
        "correlation": int(correlated),
        "verified_ioc": int(verified_iocs > 0),
    }
    score = (
        round(
            sum(policy.risk_weights[k] * v for k, v in factors.items() if k in policy.risk_weights)
        )
        if policy.risk_weights
        else None
    )
    return {
        "severidad": level,
        "prioridad": priority,
        "confianza": confidence,
        "clasificaciones": classify(detections),
        "impacto_observado": {
            m: "no_verificado; entorno_backend_aislado"
            if m == "proxy"
            else "no_verificado; respuesta_generada"
            if m == "llm"
            else "no_verificado; entorno_emulado"
            if m == "shell"
            else "no_verificado; procedencia_desconocida"
            for m in modes
        },
        "impacto_potencial": "Requiere contextualizar activos, autorización y efectos organizacionales; no demostrado por Cowrie.",
        "puntuacion": score,
        "version_politica": policy.version,
        "evaluacion": {
            "criterio": "correlacion_o_evidencias_independientes",
            "tecnicas": techniques,
            "reglas": sorted({d["rule_id"] for d in detections}),
            "eventos": sorted({i for d in detections for i in d["event_ids"]}),
            "eventos_correlacion_artefacto": sorted(
                {i for d in detections for i in d.get("related_event_ids", [])}
            ),
            "fundamento_severidad": "Máximo nivel de reglas sobre evidencia única; MITRE no incrementa gravedad.",
            "fundamento_prioridad": "P1: critical corroborado; P2: high/critical; P3: seguimiento. No representa impacto confirmado.",
            "fundamento_confianza": "Correlación o reglas independientes; no ejecución confirmada.",
            "pesos": policy.risk_weights,
            "justificacion_pesos": policy.risk_justification,
            "atribucion": "Relacionar evidencia no demuestra identidad de atacante.",
        },
    }
