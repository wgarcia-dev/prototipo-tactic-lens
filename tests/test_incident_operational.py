"""Directed checks for the operational draft worker. Use the isolated PostgreSQL runner."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import httpx
from sqlalchemy import select, text

import test_incident_response_flow as flow
from backend.incidents.automation import incident_automation as drafts
from backend.incidents.automation.draft_assignment import allocate
from backend.incidents.automation.draft_budget import Price, accounting_values
from backend.incidents.automation.draft_context import session_finding
from backend.storage.db import database_engine


class OperationalWorker(flow.IncidentResponseFlowTests):
    def test_budget_survives_restart_and_concurrency_without_consuming_attempts(self):
        first, refs, safeguard = self.candidate()
        second, other_refs, _ = self.candidate()
        jobs = self.tables["incidente_borrador"]
        ledger = self.tables["incidente_borrador_consumo"]
        [initial] = self.jobs(first)
        [queued] = self.jobs(second)
        self.assertEqual((initial["estado"], queued["estado"]), ("pendiente", "pendiente"))
        entered, release = Event(), Event()

        def provider(*args, **kwargs):
            entered.set()
            if not release.wait(6):
                raise RuntimeError("No llegó la comprobación concurrente")
            return flow.response(content=json.dumps(flow.proposal(refs[0])))

        def unexpected(*args, **kwargs):
            self.fail("La cuota agotada no debe llamar al proveedor")

        with patch.dict(os.environ, {"INCIDENT_RESPONSE_BUDGET_DAILY_REQUESTS": "1"}), ThreadPoolExecutor() as pool:
            active = pool.submit(drafts.work_once, flow.app, send=provider)
            try:
                self.assertTrue(entered.wait(5))
                drafts.work_once(flow.app, send=unexpected)
            finally:
                release.set()
            active.result(timeout=10)
            current = self.jobs(second)[0]
            self.assertEqual((current["estado"], current["intentos"], current["error_codigo"]), ("pendiente", 0, "presupuesto_agotado"))
            with self.engine.begin() as conn:
                rows = conn.execute(select(ledger)).all()
                self.assertEqual(len(rows), 1)
                self.assertIsNone(rows[0].consumo_nano)  # The simulated provider omitted input usage.
                conn.execute(jobs.update().where(jobs.c.id_borrador == queued["id_borrador"]).values(disponible_en=text("now()")))
            fresh = database_engine()
            try:
                app_restarted = SimpleNamespace(state=SimpleNamespace(engine=fresh, tables=self.tables))
                drafts.work_once(app_restarted, send=unexpected)
                with fresh.begin() as conn:
                    conn.execute(jobs.update().where(jobs.c.id_borrador == queued["id_borrador"]).values(disponible_en=text("now()")))
                with patch.dict(os.environ, {"INCIDENT_RESPONSE_BUDGET_DAILY_REQUESTS": "2"}):
                    drafts.work_once(app_restarted, send=lambda *a, **k: flow.response(content=json.dumps(flow.proposal(other_refs[0]))))
            finally:
                fresh.dispose()
        self.assertEqual(self.jobs(second)[0]["estado"], "disponible")
        notices = self.call("GET", "/api/respuestas-incidentes/avisos")["items"]
        self.assertEqual(sum(n["tipo"] == "presupuesto_agotado" for n in notices), 1)
        third, _, _ = self.candidate()
        with patch.dict(os.environ, {"INCIDENT_RESPONSE_BUDGET_DAILY_USD": "0.001",
                                     "INCIDENT_RESPONSE_BUDGET_MONTHLY_USD": "0.001"}):
            drafts.work_once(flow.app, send=unexpected)
        self.assertEqual(self.jobs(third)[0]["intentos"], 0)
        with self.engine.connect() as conn:
            self.assertEqual(set(conn.scalars(select(self.tables["incidente_presupuesto_aviso"].c.periodo))), {"diario", "mensual"})
            self.assertEqual(len(conn.execute(select(ledger)).all()), 2)
        path = first + "/respuesta/borradores/" + initial["id_borrador"]
        plan = flow.proposal(refs[0])["plan"]
        antecedent = self.call("GET", first+"/respuesta/antecedentes")["items"][0]
        self.assertEqual((antecedent["id_salvaguarda"], antecedent["original"]["estado"]), (str(safeguard), "pendiente"))
        self.assertEqual(self.call("GET", path)["antecedentes"][0]["id"], str(safeguard))
        self.call("PUT", path, {"revision_evaluacion": 1, "revision_esperada": 1,
                                "plan": {**plan, "resumen": "El registro documenta una observación sin corroborar ejecución.",
                                         "acciones": [{**plan["acciones"][0], "fase": "contencion",
                                                       "antecedente": str(safeguard)}]}})
        current = self.call("GET", path)
        self.assertEqual([item["version"] for item in current["versiones"]], [2, 1])
        self.assertEqual(current["versiones"][1]["propuesta"]["plan"]["resumen"], plan["resumen"])
        self.assertEqual(current["versiones"][0]["propuesta"]["plan"]["acciones"][0]["antecedente"], str(safeguard))
        self.call("POST", path+"/aprobar", {"revision_evaluacion": 1, "revision_esperada": 2,
                                          "acciones": ["A1"]}, status=409)
        self.confirm(second, other_refs[1:])
        self.assertIn("sustituido", {row["estado"] for row in self.jobs(second)})


class OperationalContracts(unittest.TestCase):
    def test_projection_balances_roles_and_honors_manual_selection(self):
        people = [dict(id_usuario=uid, nombre_usuario=uid, rol=role, carga=load, en_curso=0)
                  for uid, role, load in (("a", "analista", 0), ("b", "analista", 0), ("c", "administrador", 1))]
        current = [dict(clave=f"A{i}", rol_sugerido=role) for i, role in enumerate(("analista", "analista", "administrador"), 1)]
        prior = SimpleNamespace(id_borrador="anterior", propuesta={"plan": {"acciones": current[:1]}}, decisiones={})
        result = allocate(people, [prior], "nuevo", current, {"A1": {"id_responsable": "b"}})
        self.assertEqual([result[item["clave"]]["id_usuario"] for item in current], ["b", "a", "c"])

    def test_accounting_and_analysis_projection_require_allowed_values(self):
        response = httpx.Response(200, json={"usage": {"prompt_tokens": 10, "prompt_cache_hit_tokens": 4, "completion_tokens": 3}})
        self.assertEqual(accounting_values(response, Price(10, 1, 100))["consumo_nano"], 364)
        self.assertIsNone(accounting_values(flow.response(status=402), Price(10, 1, 100)))
        payload = {"evaluacion_impacto": {"impacto_observado":"IO03", "impacto_potencial":"alto", "eventos":["1", "2"]},
                   "evaluacion_amenaza": {"confianza_evaluacion":"alta", "fundamento":"material excluido"}}
        self.assertEqual(session_finding("analisis", payload, {"2"})["eventos"], ["2"])
        self.assertIsNone(session_finding("analisis", payload, {"3"}))
