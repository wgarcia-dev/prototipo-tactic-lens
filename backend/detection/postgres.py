"""PostgreSQL-native pySigma adapter, deliberately bounded to validated operators.

No SQLite query is translated or executed. Correlations consume pySigma's resolved
rule objects. Unsupported constructs fail compilation before processing events.
"""

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from sigma.conversion.base import TextQueryBackend
from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaRule
from sigma.types import SigmaString, SigmaRegularExpression
from sqlalchemy import text
from tacticlens_sigma.rule_loader import load_collection
from tacticlens_sigma.normalizer import normalize
from tacticlens_sigma.engine import detect
from tacticlens_sigma.intelligence import enrich_hashes

RULES = Path(__file__).resolve().parents[2] / "tacticlens-sigma-lab/rules"
ADAPTER_VERSION = "tacticlens-postgres-2"


class PostgresBackend(TextQueryBackend):
    name = "TacticLens PostgreSQL"
    formats = {"default": "PostgreSQL predicate"}
    requires_pipeline = False
    parenthesize = True
    group_expression = "({expr})"
    token_separator = " "
    or_token, and_token, not_token, eq_token = "OR", "AND", "NOT", "="
    str_quote = "'"
    escape_char = "\\"
    wildcard_multi, wildcard_single = "%", "_"
    add_escaped = "\\%_"
    bool_values = {True: "'true'", False: "'false'"}
    wildcard_match_expression = "{field} ILIKE '{value}' ESCAPE '\\'"
    re_expression = "{field} ~ '{regex}'"
    re_escape_char = ""
    re_escape = ()
    field_null_expression = "{field} IS NULL"
    field_exists_expression = "{field} IS NOT NULL"
    field_not_exists_expression = "{field} IS NULL"
    convert_or_as_in = False
    convert_and_as_in = False

    def escape_and_quote_field(self, field):
        return '"' + field.replace('"', '""') + '"'

    def convert_value_str(self, value, state):
        return super().convert_value_str(value, state).replace("\\'", "''")

    def convert_value_re(self, value, state):
        return str(value.regexp).replace("'", "''")

    def convert_condition_field_eq_val_str(self, cond, state):
        # Sigma default string matching is case insensitive; all projected fields are text.
        field = self.escape_and_quote_field(cond.field)
        value = self.convert_value_str(cond.value, state)
        return f"{field} ILIKE {value} ESCAPE '\\'"

    def convert_condition_not(self, cond, state):
        return "NOT COALESCE((" + self.convert_condition(cond.args[0], state) + "), FALSE)"


def metadata(rule):
    return {
        "id": str(rule.id),
        "title": rule.title,
        "level": rule.level.name.lower(),
        "tags": [str(t) for t in rule.tags],
        "name": rule.name,
    }


def correlation_sql(rule, predicates):
    names = [ref.rule.name for ref in rule.rules]
    groups = rule.group_by or []
    if not groups or any(not re.fullmatch(r"[a-z_]+", g) for g in groups):
        raise ValueError("Correlation requires explicit supported group fields")
    if rule.aliases or str(rule.condition.op.name) != "GTE":
        raise ValueError("Unsupported correlation aliases/operator")
    span = int(rule.timespan.seconds)
    if not 1 <= span <= 3600:
        raise ValueError("Correlation span must be 1..3600 seconds")
    projection = ", ".join(f'lower("{g}") AS "{g}"' for g in groups)
    not_null = " AND ".join(f'"{g}" IS NOT NULL' for g in groups)
    join = " AND ".join(f'a."{g}"=m."{g}"' for g in groups)
    group = ", ".join(f'a."{g}"' for g in groups)
    sources = []
    for i, name in enumerate(names):
        if name not in predicates:
            raise ValueError("Chained correlations not supported by this adapter")
        sources.append(
            f"SELECT id_evento, extract(epoch FROM timestamp::timestamptz) AS ts, {projection}, {i} AS slot FROM logs WHERE ({predicates[name]}) AND {not_null}"
        )
    matches = " UNION ALL ".join(sources)
    common = f"matches AS ({matches}), anchors AS (SELECT DISTINCT ts, {', '.join(chr(34) + g + chr(34) for g in groups)} FROM matches)"
    window = f"{join} AND m.ts BETWEEN a.ts-{span} AND a.ts"
    kind = str(rule.type)
    if kind == "event_count":
        selection = f"SELECT a.ts AS ending, a.ts-{span} AS beginning, array_agg(DISTINCT '0:' || m.id_evento) AS ids, count(DISTINCT m.id_evento) AS metric FROM anchors a JOIN matches m ON {window} GROUP BY a.ts, {group} HAVING count(DISTINCT m.id_evento)>={int(rule.condition.count)}"
    elif kind == "temporal_ordered" and len(names) == 2 and rule.condition.count == 2:
        # For each anchor choose earliest first and earliest strictly later second,
        # including tied evidence. This matches the SQLite backend's witness semantics.
        first = f"SELECT min(m.ts) FROM matches m WHERE {window} AND m.slot=0"
        second = f"SELECT min(m.ts) FROM matches m WHERE {window} AND m.slot=1 AND m.ts>({first})"
        selection = f"SELECT a.ts AS ending, a.ts-{span} AS beginning, array_agg(DISTINCT '0:' || m.id_evento) AS ids, 2 AS metric FROM anchors a JOIN matches m ON {window} WHERE (m.slot=0 AND m.ts=({first})) OR (m.slot=1 AND m.ts=({second})) GROUP BY a.ts, {group} HAVING count(DISTINCT m.slot)=2"
    else:
        raise ValueError(
            "Only event_count and two-stage temporal_ordered correlations are validated"
        )
    return f"SELECT array_to_json(ids)::text AS event_ids, beginning AS window_start, ending AS window_end, '{kind}' AS metric_name, metric AS metric_value FROM (WITH {common} {selection}) result"


@dataclass
class CompiledRules:
    version: str
    rules: list
    sources: list
    window: int
    catalog: list = field(default_factory=list)


def compile_rules(directory=RULES):
    collection = load_collection(directory)
    backend = PostgresBackend()
    predicates, sources, compiled = {}, [], []
    allowed = {
        "eventid",
        "input",
        "username",
        "protocol",
        "verified_malware",
        "src_ip",
        "id_honeypot",
        "instance_type",
        "id_sesion",
        "timestamp",
        "id_evento",
    }
    for rule in collection.rules:
        source = rule.to_dict()
        digest = hashlib.sha256(
            json.dumps(source, sort_keys=True, default=str).encode()
        ).hexdigest()
        sources.append({**metadata(rule), "sha256": digest, "source": source})
        if isinstance(rule, SigmaRule):
            for item in rule.detection.detections.values():
                # Modifier compatibility is checked on pySigma's structured objects.
                for detection in item.detection_items:
                    if not hasattr(detection, "field") or detection.field not in allowed:
                        raise ValueError("Unsupported field or nested selector in PostgreSQL rule")
                    if any(
                        m.__name__
                        not in {
                            "SigmaContainsModifier",
                            "SigmaStartswithModifier",
                            "SigmaEndswithModifier",
                            "SigmaRegularExpressionModifier",
                            "SigmaAllModifier",
                            "SigmaExistsModifier",
                        }
                        for m in detection.modifiers
                    ):
                        raise ValueError("Unsupported modifier")
            output = rule._output
            rule._output = True
            try:
                queries = backend.convert_rule(rule)
            finally:
                rule._output = output
            predicates[rule.name or str(rule.id)] = " OR ".join(f"({q})" for q in queries)
    for rule in collection.rules:
        if not rule._output:
            continue
        is_correlation = isinstance(rule, SigmaCorrelationRule)
        sql = (
            correlation_sql(rule, predicates)
            if is_correlation
            else "SELECT * FROM logs WHERE " + predicates[rule.name or str(rule.id)]
        )
        compiled.append(
            {
                **metadata(rule),
                "result_type": "correlation" if is_correlation else "event",
                "rule": [sql],
                "required_fields": sorted(allowed),
            }
        )
    version = hashlib.sha256(
        (
            ADAPTER_VERSION + json.dumps([(s["id"], s["sha256"]) for s in sources], sort_keys=True)
        ).encode()
    ).hexdigest()
    return CompiledRules(
        version,
        compiled,
        sources,
        max(
            (r.timespan.seconds for r in collection.rules if isinstance(r, SigmaCorrelationRule)),
            default=0,
        ),
    )


class PostgresStore:
    def __init__(self, conn, events, fields):
        self.conn = conn
        self.batch = json.dumps([{k: e.get(k) for k in fields} for e in events], default=str)
        columns = ",".join(f"value->>'{field}' AS \"{field}\"" for field in sorted(fields))
        self.cte = f"WITH logs AS (SELECT {columns} FROM jsonb_array_elements(CAST(:sigma_batch AS jsonb))) "

    def query(self, sql):
        return [
            dict(r)
            for r in self.conn.execute(text(self.cte + sql), {"sigma_batch": self.batch}).mappings()
        ]


def evaluate(conn, records, compiled):
    events, metrics = normalize(records)
    if metrics["rejected"]:
        raise ValueError("Invalid persisted event projection")
    enrich_hashes(events, compiled.catalog)
    fields = {f for r in compiled.rules for f in r["required_fields"]}
    detections = detect(PostgresStore(conn, events, fields), compiled.rules, events)
    verified = {e["id_evento"] for e in events if e["verified_malware"]}
    for detection in detections:
        detection["verified_ioc"] = bool(verified.intersection(detection["event_ids"]))
    return detections, metrics
