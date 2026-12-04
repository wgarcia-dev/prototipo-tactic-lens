"""Directed offline Sigma, replay and enrichment checks on synthetic telemetry."""

from collections import Counter, OrderedDict
from concurrent.futures import Future
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import func, select, text
import httpx

import test_incident_response_flow as flow
from backend.api import sensor_ids
from backend.detection import bridge, service
from backend.detection.incident_policy import Policy, identify
from backend.detection.postgres import compile_rules, evaluate
from backend.incidents.automation.draft_context import redact_nonpublic_addresses
from backend.observables import enrichment
from backend.observables.intelligence import extract_observables, normalize_domain, normalize_ip
from backend.rag.validation import _validate_proposal
from backend.telemetry.cowrie_provenance import SOURCES


STAMP = datetime(2026, 10, 5, tzinfo=timezone.utc)
HASH = hashlib.sha256(b"tacticlens-synthetic-fixture").hexdigest()


def fixture(n, mode, kind="cowrie.command.input", **fields):
    return {"id_evento": str(n), "id_sesion": "fixture-" + mode, "id_honeypot": mode, "instance_type": mode,
            "src_ip": "192.0.2.4", "timestamp": (STAMP + timedelta(seconds=n)).isoformat(), "eventid": kind, **fields}


def catalog_cases(compiled, mode):
    sources = {entry["name"]: entry["source"] for entry in compiled.sources}
    cases = {}
    for name in ("stop_controls", "disable_security", "sensitive_files", "private_key", "prompt_injection"):
        selector = sources[name]["detection"]["selection"]["input|contains"]
        cases[name] = [fixture(1, mode, input=selector[0] if isinstance(selector, list) else selector)]
    for name, fragment in {"basic_discovery": "whoami", "file_transfer": "curl https://example.invalid",
                           "privilege_escalation": "sudo --help", "destructive_command": "mkfs /dev/",
                           "persistence": "# fixture >> sample-authorized_keys", "cron_persistence": "# fixture >> /etc/cron"}.items():
        cases[name] = [fixture(1, mode, input=fragment)]
    cases["root_login"] = [fixture(1, mode, "cowrie.login.success", username="root")]
    cases["unknown_command"] = [fixture(1, mode, "cowrie.command.failed", input="tacticlens-fixture")]
    cases["verified_malware"] = [fixture(1, mode, "cowrie.session.file_download", sha256=HASH)]
    cases["ssh_bruteforce"] = [fixture(index, mode, "cowrie.login.failed", protocol="ssh") for index in range(1, 6)]
    cases["login_then_sensitive"] = [*cases["root_login"], {**cases["sensitive_files"][0], "id_evento": "2",
                                     "timestamp": (STAMP + timedelta(seconds=2)).isoformat()}]
    return cases


def positive_and_negative(compiled, conn):
    rules = {rule["name"]: rule for rule in compiled.rules}
    count = Counter()
    for mode in SOURCES:
        examples = catalog_cases(compiled, mode)
        if set(examples) != set(rules):
            raise AssertionError({"sin_casos": sorted(set(rules) - set(examples)), "sin_regla": sorted(set(examples) - set(rules))})
        for name, inputs in examples.items():
            identifier = rules[name]["id"]
            hits, metrics = evaluate(conn, inputs, compiled)
            result = next((item for item in hits if item["rule_id"] == identifier), None)
            if not result or not result["evidence"] or result["severity"] != rules[name]["level"]:
                raise AssertionError(f"Sin coincidencia, gravedad o citas correctas para {name} en {mode}")
            if metrics["events_by_mode"] != {SOURCES[mode][1]: len(inputs)}:
                raise AssertionError(f"Normalización incorrecta para {mode}")
            for row in result["evidence"]:
                if len(row["original_sha256"]) != 64:
                    raise AssertionError("Huella original de evidencia inválida")
            negative = [{**item, "eventid": "cowrie.session.connect"} for item in inputs]
            if name == "ssh_bruteforce":
                negative = inputs[:-1]
            elif name == "login_then_sensitive":
                negative = [inputs[0], {**inputs[1], "id_sesion": "otra-sesion"}]
            elif name == "verified_malware":
                negative = [{**inputs[0], "sha256": "0" * 64, "verified_malware": True}]
            rejected, _ = evaluate(conn, negative, compiled)
            if any(item["rule_id"] == identifier for item in rejected):
                raise AssertionError(f"Control negativo inesperado en {name} ({mode})")
            count.update(positivos=1, negativos=1)
    rule = rules["file_transfer"]["id"]
    for help_text in ("curl --version", "echo curl https://example.invalid"):
        result, _ = evaluate(conn, [fixture(1, "cowrie_shell", input=help_text)], compiled)
        if any(row["rule_id"] == rule for row in result):
            raise AssertionError("Consultar versión o citar un comando no es una transferencia")
        count.update(negativos=1)
    return dict(count)


class SigmaPostgres(flow.IncidentResponseFlowTests):
    def test_ioc_human_review_and_original_evidence(self):
        events = [{"session": "ioc-" + uuid4().hex, "eventid": "cowrie.session.file_download",
                   "timestamp": STAMP.isoformat(), "src_ip": "192.0.2.4", "sha256": HASH,
                   "_collector": {"source_id": "ioc-" + uuid4().hex}}]
        headers = {"X-API-Key": os.environ["INGEST_API_KEY"]}
        self.assertEqual(self.client.post("/api/ingesta/eventos", headers=headers, json={"eventos": events}).json()["insertados"], 1)
        with self.engine.connect() as conn:
            o, i = self.tables["observacion_ioc"], self.tables["ioc"]
            observation = conn.execute(select(o).join(i, i.c.id_ioc == o.c.id_ioc).where(i.c.valor == HASH)).mappings().one()
        self.assertEqual(observation.estado_revision, "pendiente")
        path = f"/api/inteligencia/observacion_ioc/{observation.id_observacion}/revision"
        revision = self.call("GET", path)["revision"]
        self.call("PATCH", path, {"revision_esperada": revision, "estado": "confirmado", "motivo": flow.NOTE})
        self.call("PATCH", path, {"revision_esperada": revision, "estado": "descartado", "motivo": flow.NOTE}, status=409)
        with self.engine.connect() as conn:
            current = conn.execute(select(o).where(o.c.id_observacion == observation.id_observacion)).mappings().one()
            self.assertEqual(current.estado_revision, "confirmado")
            self.assertEqual((current.id_evento, current.detalles), (observation.id_evento, observation.detalles))

    @staticmethod
    def compiled_with_fixture():
        compiled = compile_rules()
        compiled.catalog = [{"sha256": HASH, "source": "fixture", "reference": "fixture",
                             "verified": True, "verified_at": STAMP.isoformat()}]
        return compiled

    def test_catalog_contract_examples(self):
        compiled = self.compiled_with_fixture()
        with self.engine.begin() as conn:
            print("Sigma reglas/casos:", len(compiled.sources), len(compiled.rules), positive_and_negative(compiled, conn))

    def test_catalog_replay_relationships_and_provenance(self):
        compiled = self.compiled_with_fixture()
        policy = Policy()
        with self.engine.begin() as conn:
            for mode, (label, _, _) in SOURCES.items():
                ident = uuid4()
                conn.execute(self.tables["honeypot"].insert().values(id_honeypot=ident, nombre=label, host="localhost"))
                flow.app.state.instances[mode] = ident
            service.initialize(conn, self.tables, sensor_ids(), compiled)
        flow.app.state.sigma_rules = compiled
        headers = {"X-API-Key": os.environ["INGEST_API_KEY"]}
        events = [{"session": "fixture-" + mode, "eventid": "cowrie.session.file_download",
                   "timestamp": (STAMP + timedelta(days=index)).isoformat(), "src_ip": "192.0.2.4", "sha256": HASH,
                   "_collector": {"source_id": "sigma-" + mode, "instance_id": mode}}
                  for index, mode in enumerate(SOURCES)]
        result = self.client.post("/api/ingesta/eventos", headers=headers, json={"eventos": events})
        self.assertEqual(result.json()["insertados"], 3)
        duplicate = self.client.post("/api/ingesta/eventos", headers=headers, json={"eventos": events})
        self.assertEqual(duplicate.json()["insertados"], 0)
        for _ in range(3):
            self.assertTrue(service.tick(flow.app, compiled, policy))
        with self.engine.connect() as conn:
            counts = self.counts(conn)
            self.assertEqual(counts, (3, 3, 3, 3))
            detections = conn.scalars(select(self.tables["sigma_deteccion"].c.resultado)).all()
            self.assertEqual({item["modalities"][0] for item in detections}, {"shell", "proxy", "llm"})
            indicators = conn.scalar(text("SELECT count(*) FROM honeypot.ioc WHERE valor=:hash"), {"hash": HASH})
            observed = conn.scalar(text("SELECT count(*) FROM honeypot.observacion_ioc o JOIN honeypot.ioc i USING(id_ioc) WHERE i.valor=:hash"),
                                   {"hash": HASH})
            self.assertEqual((indicators, observed), (1, 3))
        with patch.dict(os.environ, {"SIGMA_ENABLED": "true"}):
            path = "/api/sigma/reprocesar"
            session = detections[0]["session_ids"][0]
            before = self.call("GET", path + "?id_sesion=" + session)
            self.assertEqual((before["seleccionados"], before["procesados"], before["elegibles"]), (1, 1, 0))
            for _ in range(2):
                replay = self.call("POST", path, {"id_sesion": session, "motivo": flow.NOTE}, status=202)
                self.assertEqual((replay["encolados"], replay["generados_desde_inicio"]["detecciones"]), (0, 0))
            with self.engine.begin() as conn:
                jobs = self.tables["sigma_trabajo"]
                conn.execute(jobs.update().where(jobs.c.id_evento == int(detections[0]["event_ids"][0])).values(estado="omitido"))
            queued = self.call("POST", path, {"id_sesion": session, "motivo": flow.NOTE}, status=202)
            self.assertEqual((queued["elegibles"], queued["encolados"], queued["pendientes"]), (1, 1, 1))
            self.assertTrue(service.tick(flow.app, compiled, policy))
        self.check_relation(policy, detections)
        with self.engine.connect() as conn:
            self.assertEqual(self.counts(conn), counts)
        print("Sigma persistencia (detecciones, evidencias, alertas, candidatos):", counts)

    def counts(self, conn):
        return tuple(conn.scalar(select(func.count()).select_from(self.tables[key])) for key in
                     ("sigma_deteccion", "sigma_evidencia", "sigma_alerta", "incidente"))

    def check_relation(self, policy, detections):
        same_address = [{"id_sesion": item["session_ids"][0], "ip_origen": "192.0.2.4",
                         "tipo_evento": "cowrie.session.connect"} for item in detections]
        groups = identify(detections, same_address, policy)
        self.assertEqual([len(group) for group in groups], [1, 1, 1])
        relations = self.tables["incidente_relacion"]
        first = detections[:2]
        with self.engine.begin() as conn:
            event = self.tables["evento"]
            dates = {row.id_evento: row.fecha_hora for row in conn.execute(select(event.c.id_evento, event.c.fecha_hora))}
            # Only the test copy changes time; persisted events and the original detections remain immutable.
            nearby = [{**item, "timestamp": STAMP.isoformat()} for item in first]
            shared = [{"id_sesion": item["session_ids"][0], "id_evento": int(item["event_ids"][0]), "modalidad": "cowrie_shell",
                       "tipo_evento": "cowrie.session.file_download", "fecha_hora": STAMP,
                       "datos_originales": {"sha256": HASH}} for item in first]
            self.assertEqual(len(dates), 3)
            [correlated] = identify(nearby, shared, policy)
            for _ in range(2):
                bridge.register(conn, self.tables, sensor_ids(), flow.app.state.instances, correlated, policy)
            [relation] = conn.execute(select(relations)).mappings().all()
        path = f"/api/incidentes/{relation.id_origen}/relaciones"
        self.assertEqual(len(self.call("GET", path)["items"]), 1)
        body = {"estado": "aceptada", "revision_esperada": 1, "motivo": flow.NOTE}
        self.assertEqual(self.call("POST", path + "/" + relation.id_relacion, body)["revision"], 2)
        self.call("POST", path + "/" + relation.id_relacion, body, status=409)
        with self.engine.connect() as conn:
            self.assertEqual(conn.scalar(text("SELECT count(*) FROM honeypot.auth_auditoria WHERE tipo='incidente_relacion_revisada'")), 1)


class IntelligenceContracts(unittest.TestCase):
    def test_normalization_and_provider_failure_without_private_egress(self):
        self.assertEqual(str(normalize_ip("2001:0db8:0:0::1")), "2001:db8::1")
        self.assertEqual(normalize_domain("Portal.Example.COM."), "portal.example.com")
        records = [SimpleNamespace(id_evento=1, datos_originales={"eventid":"cowrie.session.file_download",
                    "sha256": HASH, "src_ip": "192.168.0.3", "url": "https://panel.office.local/file"}),
                   SimpleNamespace(id_evento=2, datos_originales={"eventid":"cowrie.command.input",
                    "input":"nslookup panel.office.local"})]
        self.assertTrue(extract_observables(records[0].datos_originales))
        conflicting = dict(records[0].datos_originales, shasum="0"*64)
        self.assertNotIn("Hash", {item.tipo for item in extract_observables(conflicting)})
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "fixture"
            target.mkdir()
            (target / "list.json").write_text(json.dumps({"type": "hostname", "list": ["office.local"]}), encoding="utf-8")
            with patch.dict(os.environ, {"THREATFOX_AUTH_KEY":"fixture", "URLHAUS_AUTH_KEY":"fixture", "MISP_WARNING_LISTS_DIR":temp}), \
                 patch.object(enrichment, "_query", side_effect=lambda provider, *args: {"estado": "no_disponible"}) as external:
                summary = enrichment.enrich(records)
            self.assertEqual({call.args[:3] for call in external.call_args_list},
                             {("threatfox", "Hash", HASH), ("urlhaus", "Hash", HASH)})
            host = next(row for row in summary["observables"] if row["tipo"] == "Dominio")
            self.assertEqual(host["proveedores"]["threatfox"]["estado"], "omitido")
            self.assertEqual(host["proveedores"]["misp_warning_lists"]["estado"], "coincidencia")

    def test_mitre_rejects_invented_technology_and_foreign_citation(self):
        proposal = SimpleNamespace(codigo="T9999")
        self.assertEqual(_validate_proposal(proposal, None, [1], {1}, {}, {}, "cowrie_shell")[0], "catalogo_no_vigente")
        self.assertEqual(_validate_proposal(proposal, {"codigo_tecnica": "T1083"}, [2], {1}, {}, {}, "cowrie_shell")[0], "eventos_ajenos")

    def test_remote_provider_error_responses_stay_classified(self):
        with patch.dict(os.environ, {"ENRICHMENT_RETRIES": "0"}), patch.object(enrichment, "_request_slot", return_value=True), \
             patch.object(httpx, "post", side_effect=[httpx.Response(200, json={"query_status":"no_result"}),
                                                     httpx.Response(503), httpx.ReadTimeout("fixture")]):
            self.assertEqual(enrichment._remote("threatfox", "Hash", HASH, "fixture", monotonic()+1)["estado"], "sin_resultados")
            self.assertEqual(enrichment._remote("urlhaus", "Hash", HASH, "fixture", monotonic()+1)["estado"], "no_disponible")
            self.assertEqual(enrichment._remote("urlhaus", "Hash", HASH, "fixture", monotonic()+1)["estado"], "timeout")

    def test_provider_queries_share_inflight_work_and_cache_a_confirmed_negative(self):
        response = Future()
        with patch.object(enrichment, "_CACHE", OrderedDict()), patch.object(enrichment, "_INFLIGHT", {}), \
             patch.object(enrichment._POOL, "submit", return_value=response) as submit, \
             patch.dict(os.environ, {"ENRICHMENT_CACHE_TTL_SECONDS": "60"}):
            args = ("urlhaus", "Hash", HASH, "fixture", monotonic() + 1)
            self.assertIs(enrichment._query(*args), response)
            self.assertIs(enrichment._query(*args), response)
            response.set_result({"estado": "sin_resultados"})
            self.assertEqual(enrichment._query(*args), {"estado": "sin_resultados", "cache": True})
            submit.assert_called_once()

    def test_draft_removes_private_addresses_without_losing_citations(self):
        original = {"resumen": "192.168.1.2:22, [fd00::2], 08:31:00", "evidencia": [{"evento": "143"}]}
        filtered = redact_nonpublic_addresses(original)
        self.assertEqual(filtered["resumen"].count("omitida"), 2)
        self.assertIn("08:31:00", filtered["resumen"])
        self.assertEqual(filtered["evidencia"], original["evidencia"])
