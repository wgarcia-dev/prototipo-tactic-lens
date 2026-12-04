"""Directed incident integration. Run only with scripts.quality.test_incidents_isolated."""

from datetime import datetime, timedelta, timezone
import json
import os
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch
from uuid import uuid4
from zoneinfo import ZoneInfo

from fastapi.testclient import TestClient
from pydantic import SecretStr
import pyotp
from sqlalchemy import Text, select, text

from backend.api import app, sensor_ids
from backend.auth.mail import mailbox, notifications
from backend.auth.service import create_account
from backend.incidents.automation import incident_automation as drafts
from backend.incidents.incident_notices import incident_sensors, issue
from backend.incidents.incidents import register_candidate
from test_incident_draft_provider import NOTE, proposal, response


@unittest.skipUnless(
    os.getenv("DATABASE_NAME") == "tacticlens_incidentes_integracion"
    and os.getenv("DATABASE_PORT") == "56591"
    and os.getenv("DATABASE_USER") == "fixture_owner",
    "requiere PostgreSQL aislado",
)
class IncidentResponseFlowTests(unittest.TestCase):
    origin = "http://127.0.0.1:5173"
    def setUp(self):
        self.enterContext(patch("backend.incidents.automation.incident_automation.drain", new_callable=AsyncMock))
        self.enterContext(patch.dict(os.environ, {
            "LLM_PROVIDER": "deepseek", "LLM_MODEL": "deepseek-v4-pro",
            "LLM_BASE_URL": "https://api.example.invalid", "LLM_API_KEY": "solo-fixture",
            "INCIDENT_RESPONSE_AUTO_ENABLED": "true", "INCIDENT_RESPONSE_DRAFT_ATTEMPTS": "2",
            "INCIDENT_RESPONSE_DRAFT_MAX_TOKENS": "4096", "INCIDENT_RESPONSE_DRAFT_MAX_RETRY_TOKENS": "8192",
            "INCIDENT_RESPONSE_BUDGET_DAILY_USD": "1", "INCIDENT_RESPONSE_BUDGET_MONTHLY_USD": "10",
            "INCIDENT_RESPONSE_BUDGET_DAILY_REQUESTS": "50", "INCIDENT_RESPONSE_BUDGET_MONTHLY_REQUESTS": "500",
            "INCIDENT_RESPONSE_BUDGET_PRICES_JSON": '{"deepseek-v4-pro":{"input":1.32,"cache":0.044,"output":3.96}}',
        }))
        self.client = self.enterContext(TestClient(
            app, base_url=self.origin, client=("127.0.0.1", 49901)
        ))
        self.headers = {"Origin": self.origin, "X-CSRF-Token": self.client.get("/api/auth/csrf").json()["csrf_token"]}
        self.tables = app.state.tables
        self.engine = app.state.engine
        self.actor = self.authenticate(self.client, self.headers)

    def call(self, method, path, body=None, status=200):
        result = self.client.request(method, path, headers=self.headers, json=body)
        self.assertEqual(result.status_code, status, (path, result.text[:500]))
        return result.json()

    def authenticate(self, client, headers, *, admin=True):
        identifier = uuid4().hex[:8]
        profile = SimpleNamespace(nombres="Prueba", apellidos="Aislada",
            cedula=str(int(identifier, 16)).zfill(10), nombre_usuario="prueba" + identifier,
            correo=f"prueba{identifier}@example.com", password=SecretStr("Contraseña-fixture-02!"))
        request = SimpleNamespace(app=app, client=SimpleNamespace(host="127.0.0.1"))
        with self.engine.begin() as conn:
            identifier = create_account(conn, request, profile, admin=admin, verified_email=True).id_usuario
            if not admin:
                users = self.tables["usuario"]
                conn.execute(users.update().where(users.c.id_usuario == identifier).values(
                    autorizacion="aprobado", autorizado_por=self.actor, autorizado_en=text("now()")))

        def post(path, data):
            result = client.post("/api/auth/" + path, headers=headers, json=data)
            self.assertEqual(result.status_code, 200, (path, result.text[:200]))
            return result.json()

        post("login", {"correo": profile.correo, "password": profile.password.get_secret_value()})
        secret = post("mfa/configuracion", {})["clave_manual"]
        post("mfa/confirmar", {"codigo": pyotp.TOTP(secret).now()})
        return identifier

    def candidate(self):
        fixture = "fixture-" + uuid4().hex
        headers = {"X-API-Key": os.environ["INGEST_API_KEY"]}
        when = datetime.now(timezone.utc)
        batch = [{
            "session": fixture, "eventid": "cowrie.session.connect",
            "timestamp": when.isoformat(), "src_ip": "192.0.2.10",
            "_collector": {"source_id": fixture + "-" + str(i)},
        } for i in range(2)]
        inserted = self.client.post("/api/ingesta/eventos", headers=headers, json={"eventos": batch})
        self.assertEqual(inserted.json()["insertados"], 2)
        t = self.tables
        with self.engine.begin() as conn:
            sid = conn.scalar(select(t["sesion"].c.id_sesion).where(t["sesion"].c.cowrie_session_id == fixture))
            events = conn.execute(select(t["evento"]).where(t["evento"].c.id_sesion == sid).order_by(t["evento"].c.id_evento)).all()
            refs = [str(e.id_evento) for e in events]
            item = {"salvaguarda": "Actuación histórica de prueba", "objetivo": NOTE, "validacion": NOTE, "eventos": refs[:1]}
            llm = t["modelo_llm"]
            model_id = conn.scalar(llm.insert().values(
                proveedor="fixture", nombre_modelo=fixture, version_modelo="1",
            ).returning(llm.c.id_modelo))
            a = t["analisis_llm"]
            analysis = conn.scalar(a.insert().values(
                id_sesion=sid, id_modelo=model_id, estado="completado", fecha_inicio=when, fecha_fin=when,
                resultado_estructurado={"informe": {"recomendaciones": [item]}}
            ).returning(a.c.id_analisis))
            safeguards = t["salvaguarda"]
            safeguard = conn.scalar(safeguards.insert().values(id_sesion=sid, huella=uuid4().hex * 2,
                nivel_riesgo="bajo", nombre=item["salvaguarda"], id_responsable=self.actor
            ).returning(safeguards.c.id_salvaguarda))
            conn.execute(t["salvaguarda_origen"].insert().values(
                id_analisis=analysis, posicion=1, id_salvaguarda=safeguard,
                recomendacion=item, valoracion={}))
            source = SimpleNamespace(
                id_analisis=analysis, id_sesion=sid, cowrie_session_id=fixture,
                resumen=NOTE, ip_origen="192.0.2.10", modalidad="desconocido",
            )
            assessment = {"severidad": "S1", "prioridad": "media", "clasificacion": "actividad_sospechosa",
                          "modalidad_al_analizar": "desconocido"}
            ident = register_candidate(conn, t, sensor_ids(), {}, source, assessment, events)
            self.assertEqual(register_candidate(conn, t, sensor_ids(), {}, source, assessment, events), ident)
        return f"/api/incidentes/{ident}", refs, safeguard

    def jobs(self, path):
        return self.call("GET", path + "/respuesta/borradores")["items"]

    def confirm(self, path, refs):
        change = {"revision_esperada": 1, "decision": "incidente_confirmado", "severidad": "S1",
                  "prioridad": "media", "motivo": NOTE, "resumen": NOTE, "eventos": refs}
        self.call("POST", path + "/revisiones", change, status=201)

    def test_full_lifecycle_retry_and_controlled_import(self):
        path, refs, safeguard = self.candidate()
        root = path + "/respuesta"
        [queued] = self.jobs(path)
        self.assertEqual(queued["estado"], "pendiente")
        draft = root + "/borradores/" + queued["id_borrador"]
        with self.engine.connect() as first, self.engine.begin() as second:
            self.assertIsNotNone(drafts.claim(first, self.tables))
            self.assertIsNone(drafts.claim(second, self.tables))
            first.rollback()
        plan = proposal(refs[0], second=True)["plan"]
        plan["acciones"][0]["fase"] = "contencion"
        send = Mock(side_effect=[response("length"), response(content=json.dumps({"plan": plan}))])
        drafts.work_once(app, send=send)
        jobs = self.tables["incidente_borrador"]
        with self.engine.begin() as conn:
            pending = conn.execute(select(jobs).where(jobs.c.id_borrador == queued["id_borrador"])).mappings().one()
            self.assertEqual((pending.estado, pending.error_codigo), ("pendiente", "respuesta_truncada"))
            conn.execute(jobs.update().where(jobs.c.id_borrador == queued["id_borrador"]).values(disponible_en=text("now()")))
        drafts.work_once(app, send=send)
        self.assertEqual([args.kwargs["json"]["max_tokens"] for args in send.call_args_list], [4096, 8192])
        detail = self.call("GET", draft)
        self.assertEqual(detail["sugerencias"]["A1"]["id_usuario"], str(self.actor))
        incident_id = pending.id_incidente
        notice_table = self.tables["incidente_aviso"]
        inbox = "/api/respuestas-incidentes/avisos"
        with self.engine.begin() as conn:
            kinds = select(notice_table.c.tipo).where(notice_table.c.id_incidente == incident_id)
            self.assertEqual(list(conn.scalars(kinds).all()).count("plan_generado"), 1)
            self.assertNotIn("plan_pendiente", conn.scalars(kinds).all())
            # Simulate the two pre-existing notice types without removing the historical row.
            sensors = incident_sensors(conn, self.tables, incident_id)
            issue(conn, self.tables, incident_id, sensors, "plan_pendiente", queued["id_borrador"], admins=True)
        matching = [n["tipo"] for n in self.call("GET", inbox)["items"] if n["id_incidente"] == str(incident_id)]
        self.assertEqual(matching.count("plan_generado"), 1)
        self.assertNotIn("plan_pendiente", matching)
        with self.engine.connect() as conn:
            self.assertIn("plan_pendiente", conn.scalars(kinds).all())
        change = {"revision_evaluacion": 1, "revision_esperada": 1}
        self.call("POST", root + "/borradores", {}, status=422)
        self.call("POST", draft + "/rechazar", change, status=422)
        self.call("POST", draft + "/aprobar", {**change, "acciones": ["A1"]}, status=409)
        revision = {**change, "plan": {**plan, "resumen": NOTE + " Editado."}}
        self.call("PUT", draft, {**revision, "decisiones": {"A1": {"estado": "rechazada"}}}, status=422)
        self.call("PUT", draft, {**revision, "decisiones": {"A1": {
            "estado": "pendiente", "id_responsable": str(self.actor),
        }}})
        updated, original = self.call("GET", draft)["versiones"]
        self.assertEqual(original, detail["versiones"][0])
        self.assertEqual(updated["version"], 2)
        self.assertEqual(updated["id_actor"], str(self.actor))
        self.assertTrue(updated["actor"] and updated["creado_en"])
        self.assertEqual(updated["motivo"], "Propuesta de respuesta actualizada por el administrador")
        self.assertEqual(updated["propuesta"]["plan"]["resumen"], NOTE + " Editado.")
        with self.engine.connect() as conn:
            audit = self.tables["auth_auditoria"]
            metadata = conn.scalar(select(audit.c.metadatos).where(
                audit.c.tipo == "respuesta_borrador_editar", audit.c.actor_id == self.actor))
        self.assertEqual(metadata["version"], 2)
        self.assertEqual(metadata["cambios"]["campos_plan"], ["resumen"])
        self.assertEqual(metadata["cambios"]["responsables"], ["A1"])
        self.confirm(path, refs)
        approval = {"revision_evaluacion": 2, "revision_esperada": 2, "acciones": ["A1", "A2"]}
        self.call("POST", draft + "/aprobar", {**approval, "acciones": ["A2"]}, status=422)
        self.call("POST", draft + "/aprobar", approval)
        self.call("POST", draft + "/aprobar", approval, status=409)
        self.assertEqual([v["version"] for v in self.call("GET", draft)["versiones"]], [3, 2, 1])
        items = sorted(self.call("GET", root + "/acciones")["items"], key=lambda row: int(row["orden"]))
        self.assertEqual(len(items), 2)
        entries = self.call("GET", root + "/historial")["items"]
        [summary] = [entry for entry in entries if entry["operacion"] == "importar_borrador"]
        self.assertEqual(summary["id_actor"], str(self.actor))
        self.assertTrue(summary["actor"] and summary["creado_en"])
        approved = summary["detalle"]["actuaciones_aprobadas"]
        self.assertEqual({item["id_accion"] for item in approved}, {item["id_accion"] for item in items})
        self.assertEqual({(item["id_responsable"], item["estado_anterior"], item["estado"]) for item in approved},
                         {(str(self.actor), "propuesta", "aprobada")})
        self.assertTrue(all(item["responsable"] == summary["actor"] for item in approved))
        self.assertEqual(sum(entry["operacion"] == "aprobar" for entry in entries), 2)
        for item in items:
            self.assertEqual((item["estado"], item["prioridad"], item["id_responsable"]),
                             ("aprobada", "alta", str(self.actor)))
            self.assertTrue(item["vence_en"])
        self.act(root, items[1], "iniciar", status=409)
        imported = self.legacy_import(root, safeguard)
        imported = self.check_assignment_and_deadline_mail(root, imported)
        board = "/api/respuestas-incidentes/configuracion"
        settings = self.call("GET", board)
        self.call("PUT", board, dict(revision_esperada=settings["revision_config"], wip_activo=True, limite_wip=1))
        for item in items:
            current = self.act(root, item, "iniciar")
            if item == items[0]:
                self.act(root, imported, "iniciar", status=409)
                self.act(root, imported, "cancelar")
            current = self.act(root, current, "ejecutar", resultado=NOTE, eventos=refs[:1])
            self.act(root, current, "verificar", resultado=NOTE, eventos=refs[:1])
        for operation, target in (("resolver", "resuelto"), ("cerrar", "cerrado"), ("reabrir", "en_respuesta")):
            state = self.call("GET", root)
            result = self.call("POST", root + "/transiciones", dict(
                operacion=operation, revision_evaluacion=2, revision_esperada=state["revision_respuesta"],
                motivo=NOTE, resultado=NOTE, riesgos_pendientes=NOTE, referencia=NOTE))
            self.assertEqual(result["estado"], target)
        self.assertTrue(self.call("GET", root + "/historial")["items"])
        snapshot = self.call("GET", root + "/informe")["snapshot"]
        document = self.client.get(root + "/informe", params={"formato": "docx", "snapshot": snapshot})
        self.assertEqual(document.status_code, 200)
        self.assertTrue(document.content.startswith(b"PK"))
        pdf = self.client.get(root + "/informe", params={"formato": "pdf", "snapshot": snapshot})
        self.assertEqual(pdf.status_code, 200)
        self.assertTrue(pdf.content.startswith(b"%PDF"))
        notices = self.call("GET", "/api/respuestas-incidentes/avisos")["items"]
        self.assertTrue({"plan_generado", "asignada", "cerrar", "reabrir"} <= {row["tipo"] for row in notices})
        with self.engine.connect() as conn:
            self.assertTrue(conn.scalar(text("SELECT count(*) FROM honeypot.auth_auditoria WHERE tipo='respuesta_borrador_aprobar'")))

    def check_assignment_and_deadline_mail(self, root, action):
        due = datetime.now(ZoneInfo("America/Guayaquil")).date() + timedelta(days=1)
        notices = self.tables["incidente_aviso"]
        audit = self.tables["auth_auditoria"]
        queue = self.tables["auth_notificacion"]
        with patch.dict(os.environ, {"INCIDENT_RESPONSE_EMAIL_ENABLED": "true"}):
            action = self.act(root, action, "asignar", id_responsable=str(self.actor), vence_en=due.isoformat())
            action = self.act(root, action, "aprobar")
            drafts.deadline_tick(app)
            drafts.deadline_tick(app)
        notifications.dispatch_pending(app)
        with self.engine.connect() as conn:
            related = conn.execute(select(notices.c.tipo, queue.c.id_notificacion, queue.c.estado)
                .select_from(notices.join(audit, audit.c.metadatos["request_id"].astext ==
                    notices.c.id_aviso.cast(Text)).join(queue, audit.c.id_auditoria == queue.c.id_auditoria))
                .where(notices.c.id_accion == action["id_accion"], notices.c.destinatario == self.actor)).all()
        self.assertEqual(sorted(x.tipo for x in related), ["asignada", "proximo_vencimiento"])
        for row in related:
            self.assertEqual(row.estado, "aceptado")
            self.assertTrue(mailbox.receipt(f"tacticlens/notificacion/{row.id_notificacion}").is_file())
        return action

    def legacy_import(self, root, safeguard):
        source = next(row for row in self.call("GET", root + "/antecedentes")["items"] if row["id_salvaguarda"] == str(safeguard))
        self.assertTrue(source["importable"])
        def import_action():
            current = self.call("GET", root)
            return self.call("POST", root + "/importaciones", dict(revision_evaluacion=2,
                revision_esperada=current["revision_respuesta"], motivo=NOTE, fase="verificacion",
                id_salvaguarda=str(safeguard)), status=201)
        imported = import_action()
        self.assertEqual(import_action()["id_accion"], imported["id_accion"])
        self.assertEqual(imported["procedencia"]["responsable_anterior"], str(self.actor))
        return imported

    def act(self, root, action, operation, status=200, **details):
        return self.call("POST", root + f"/acciones/{action['id_accion']}/transiciones", dict(
            revision_evaluacion=2, revision_esperada=action["revision_accion"],
            motivo=NOTE, operacion=operation, **details), status=status)

    def test_scoped_analyst_transitions_and_privacy(self):
        client = TestClient(app, base_url=self.origin, client=("127.0.0.1", 49903))
        self.addCleanup(client.close)
        headers = {"Origin": self.origin, "X-CSRF-Token": client.get("/api/auth/csrf").json()["csrf_token"]}
        analyst = self.authenticate(client, headers, admin=False)
        with patch.dict(os.environ, {"INCIDENT_RESPONSE_AUTO_ENABLED": "false"}):
            path, refs, _ = self.candidate()
            self.confirm(path, refs)
        root = path + "/respuesta"
        self.call("POST", root, dict(revision_evaluacion=2, objetivo=NOTE, alcance=NOTE, criterio_cierre=NOTE), 201)

        def assigned(measure, owner):
            plan = self.call("GET", root)
            row = self.call("POST", root + "/acciones", dict(revision_evaluacion=2,
                revision_esperada=plan["revision_respuesta"], fase="verificacion", medida=measure,
                objetivo=NOTE, justificacion=NOTE, criterio_verificacion=NOTE, motivo=NOTE,
                eventos=refs[:1]), 201)
            return self.act(root, self.act(root, row, "asignar", id_responsable=str(owner)), "aprobar")

        def own(method, route, data=None, status=200):
            response = client.request(method, route, headers=headers, json=data)
            self.assertEqual(response.status_code, status, (route, response.text[:250]))
            return response.json()

        private = assigned("Actuación reservada de otro responsable", self.actor)
        action = assigned("Investigación asignada al analista", analyst)
        ident, hidden = action["id_accion"], private["id_accion"]
        board = "/api/respuestas-incidentes/acciones?id_incidente=" + path.rsplit("/", 1)[1]
        for route in (root + "/acciones", board, board + "&mias=false"):
            self.assertEqual([r["id_accion"] for r in own("GET", route)["items"]], [ident])
        self.assertEqual(own("GET", board + "&id_responsable=" + str(self.actor))["items"], [])
        self.assertEqual(len(self.call("GET", root + "/acciones")["items"]), 2)
        self.assertEqual(own("GET", root)["progreso"]["total"], 1)
        self.assertNotIn(private["medida"], json.dumps(own("GET", root + "/informe")))
        self.assertEqual({r["id_accion"] for r in own("GET", root + "/historial")["items"]}, {ident})
        own("GET", root + "/acciones/" + hidden, status=404)
        own("GET", root + "/acciones/" + hidden + "/eventos-citables", status=404)
        own("GET", root + "/historial?id_accion=" + hidden, status=404)
        own("GET", root + "/borradores", status=403)
        own("GET", root + "/recomendaciones", status=403)
        own("GET", path)
        choices = own("GET", root + "/acciones/" + ident + "/eventos-citables")
        self.assertEqual(choices["maximo"], 20)
        self.assertEqual({item["id_evento"] for item in choices["items"]}, set(refs))
        self.assertEqual({item["id_evento"] for item in choices["items"] if item["propuesta_inicial"]}, {refs[0]})
        self.assertTrue(all(item["tipo_evento"] == "cowrie.session.connect" and item["fecha_hora"]
                            for item in choices["items"]))

        def change(row, operation, status=200, *, admin=False, **fields):
            send = self.call if admin else own
            return send("POST", root + "/acciones/" + row["id_accion"] + "/transiciones", dict(
                revision_evaluacion=2, revision_esperada=row["revision_accion"], operacion=operation, **fields), status)

        change(private, "iniciar", 404)
        change(action, "asignar", 422, admin=True, id_responsable=str(self.actor))
        running = change(action, "iniciar")
        self.assertEqual(running["estado"], "en_curso")
        history = own("GET", root + "/historial?id_accion=" + ident)["items"][0]
        self.assertEqual((history["operacion"], history["id_actor"], history["detalle"]["responsable"]),
                         ("iniciar", str(analyst), str(analyst)))
        self.assertTrue(history["creado_en"])
        self.assertEqual((history["detalle"]["estado_anterior"], history["detalle"]["estado"]),
                         ("aprobada", "en_curso"))
        change(running, "avanzar", 422, motivo=NOTE)
        running = change(running, "avanzar", resultado=NOTE)
        change(running, "ejecutar", 422, resultado=NOTE)
        change(running, "ejecutar", 422, resultado=NOTE, eventos=["9223372036854775807"])
        document = "Acta externa de ejecución de prueba"
        executed = change(running, "ejecutar", resultado=NOTE, eventos=refs[:1], referencia=document)
        self.assertEqual(executed["estado"], "ejecutada")
        entry = own("GET", root + "/historial?id_accion=" + ident)["items"][0]
        self.assertEqual(entry["operacion"], "ejecutar")
        self.assertEqual(entry["actuacion"], action["medida"])
        self.assertEqual(entry["eventos_citados"], [
            {key: value for key, value in item.items() if key not in {"propuesta_inicial", "descripcion"}}
            for item in choices["items"] if item["id_evento"] == refs[0]
        ])
        change(executed, "verificar", 403, resultado=NOTE)
        change(executed, "devolver", 422, admin=True)
        detail_path = root + "/acciones/" + ident
        execution = self.call("GET", detail_path)["ejecucion"]
        self.assertEqual(execution["resultado"], NOTE)
        self.assertEqual(execution["fecha"], entry["creado_en"])
        self.assertEqual(execution["documentado_por"], entry["actor"])
        self.assertEqual(execution["responsable"], entry["actor"])
        self.assertEqual([e["id_evento"] for e in execution["evidencia"] if e["id_evento"]], refs[:1])
        self.assertTrue(any(e["referencia"] == document for e in execution["evidencia"]))
        change(executed, "verificar", 422, admin=True)
        self.assertEqual(change(executed, "verificar", admin=True, resultado=NOTE)["estado"], "verificada")
        verified = self.call("GET", root + "/historial?id_accion=" + ident)["items"][0]
        self.assertEqual(verified["id_actor"], str(self.actor))
        self.assertTrue(verified["creado_en"])
        self.assertEqual(verified["detalle"]["ejecucion_verificada"], {"id_cambio": entry["id_cambio"],
            "ids_evidencia": [e["id_evidencia"] for e in execution["evidencia"]]})
        self.assertEqual((verified["detalle"]["estado_anterior"], verified["detalle"]["estado"]),
                         ("ejecutada", "verificada"))
        self.assertEqual(self.call("GET", detail_path)["ejecucion"], execution)
        self.assertFalse(any(e["tipo"] == "verificacion" for e in self.call("GET", detail_path)["evidencia"]))

        reassigned = change(private, "asignar", admin=True, id_responsable=str(analyst), motivo=NOTE)
        self.assertEqual({r["id_accion"] for r in own("GET", board)["items"]}, {ident, hidden})
        first = change(change(reassigned, "iniciar"), "ejecutar", resultado=NOTE, eventos=refs[:1])
        returned = change(first, "devolver", admin=True, motivo=NOTE)
        change(returned, "cancelar", 422, admin=True)
        second_result = "Segunda ejecución tras la revisión de la actuación"
        second = change(change(returned, "iniciar"), "ejecutar", resultado=second_result, eventos=refs[1:])
        active_execution = self.call("GET", root + "/acciones/" + hidden)["ejecucion"]
        self.assertEqual(active_execution["resultado"], second_result)
        self.assertEqual([e["id_evento"] for e in active_execution["evidencia"]], refs[1:])
        change(second, "verificar", 422, admin=True, resultado=NOTE, eventos=["9223372036854775807"])
        change(second, "verificar", admin=True, resultado=NOTE, eventos=refs)
        evidence = self.call("GET", root + "/acciones/" + hidden)["evidencia"]
        self.assertEqual([e["id_evento"] for e in evidence if e["tipo"] == "verificacion"], refs[:1])

    def test_reject_and_invalidate_on_evidence_change(self):
        path, refs, _ = self.candidate()
        root = path + "/respuesta/borradores"
        [job] = self.jobs(path)
        send = Mock(return_value=response(content=json.dumps(proposal(refs[0]))))
        drafts.work_once(app, send=send)
        change = {"revision_evaluacion": 1, "revision_esperada": 1, "motivo": NOTE}
        self.call("POST", root + f"/{job['id_borrador']}/rechazar", change)
        self.assertEqual(self.jobs(path)[0]["estado"], "rechazado")
        self.call("POST", root, {"motivo": NOTE}, status=202)
        drafts.work_once(app, send=send)
        self.confirm(path, refs[1:])
        self.assertIn("sustituido", {row["estado"] for row in self.jobs(path)})
        self.assertIn("pendiente", {row["estado"] for row in self.jobs(path)})
