"""Targeted checks across authenticated clients on disposable PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from email import policy
from email.parser import BytesParser
import os
import re
from time import perf_counter
import tracemalloc
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr
import pyotp
from sqlalchemy import func, select

from backend.auth.mail import mailbox, notifications
from backend.auth.security import now
from backend.auth.service import create_account
from backend.live.realtime import PROTOCOL, notify_change


@unittest.skipUnless(
    (os.getenv("DATABASE_NAME"), os.getenv("DATABASE_PORT"), os.getenv("DATABASE_USER"))
    == ("tacticlens_incidentes_integracion", "56591", "fixture_owner"),
    "requiere PostgreSQL aislado",
)
class IntegratedContracts(unittest.TestCase):
    origin = "http://127.0.0.1:5173"
    monitor_url = "ws://127.0.0.1:5173/api/monitor/ws"
    password = "Frase-laboratorio-983!"

    def setUp(self):
        from backend.api import app, sensor_ids

        self.app = app
        self.owner = self.enterContext(TestClient(app, base_url=self.origin, client=("127.0.0.1", 42001)))
        self.tables, self.engine, self.sensors = app.state.tables, app.state.engine, sensor_ids()

    def browser(self):
        client = TestClient(self.app, base_url=self.origin, client=("127.0.0.1", 42002))
        client.portal = self.owner.portal
        self.addCleanup(client.close)
        csrf = client.get("/api/auth/csrf").json()["csrf_token"]
        client.headers.update({"Origin": self.origin, "X-CSRF-Token": csrf})
        return client

    def call(self, client, method, path, body=None, status=200):
        result = client.request(method, path, json=body)
        self.assertEqual(result.status_code, status, (path, result.status_code))
        return result.json()

    def mfa(self, client, correo, password):
        self.call(client, "POST", "/api/auth/login", {"correo": correo, "password": password})
        self.call(client, "GET", "/api/sesiones", status=403)
        secret = self.call(client, "POST", "/api/auth/mfa/configuracion", {})["clave_manual"]
        confirmed = self.call(client, "POST", "/api/auth/mfa/confirmar", {"codigo": pyotp.TOTP(secret).now()})
        return {**confirmed, "secret": secret}

    def account(self, *, admin):
        tag = uuid4().hex[:8]
        client = self.browser()
        profile = SimpleNamespace(nombres="Cuenta", apellidos="Aislada", cedula=str(int(tag, 16)).zfill(10),
                                  nombre_usuario="fixture" + tag, correo=f"fixture{tag}@example.com",
                                  password=SecretStr(self.password))
        request = SimpleNamespace(app=self.app, client=SimpleNamespace(host="127.0.0.1"))
        with self.engine.begin() as conn:
            user = create_account(conn, request, profile, admin=True, verified_email=True)
            if not admin:
                role, account = self.tables["rol"], self.tables["usuario"]
                analyst = select(role.c.id_rol).where(role.c.codigo == "analista").scalar_subquery()
                conn.execute(account.update().where(account.c.id_usuario == user.id_usuario).values(id_rol=analyst))
        return client, user, self.mfa(client, profile.correo, self.password)

    def message(self, recipient, pattern):
        for path in mailbox.directory().glob("*.eml"):
            mail = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
            if mail["To"].addresses[0].addr_spec == recipient:
                if match := re.search(pattern, mail.get_body(preferencelist=("plain",)).get_content()):
                    return match.group(1)
        self.fail("El buzón local no contiene el mensaje sintético esperado")

    def test_supervised_recovery_single_use_and_session_revocation(self):
        admin, _, factor = self.account(admin=True)
        existing, user, _ = self.account(admin=False)
        visitor = self.browser()
        for _ in range(2):
            self.call(visitor, "POST", "/api/auth/password/solicitar", {"correo": user.correo}, 202)
        pending = "/api/auth/admin/recuperaciones?estado=pendiente"
        self.call(existing, "GET", pending, status=403)
        [request] = [row for row in self.call(admin, "GET", pending) if row["id_usuario"] == str(user.id_usuario)]
        code = factor["codigos_recuperacion"][0]
        self.call(admin, "POST", f"/api/auth/admin/recuperaciones/{request['id_solicitud']}/resolver",
                  {"codigo": code, "recuperacion": True, "password": self.password, "decision":"aprobar",
                   "motivo": "Recuperación sintética supervisada"})
        notifications.dispatch_pending(self.app)
        link = self.message(user.correo, r"/recuperar#token=([0-9a-f]{64})")
        self.call(visitor, "POST", "/api/auth/password/validar", {"token": link})
        target = "/api/auth/password/restablecer"
        replacement = "Contraseña-nueva-laboratorio-283!"
        payload = {"token": link, "password": replacement, "confirmacion": replacement}
        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = self.browser(), self.browser()
            results = list(pool.map(lambda client: client.post(target, json=payload).status_code, [first, second]))
        self.assertEqual(sorted(results), [200, 400])
        self.call(existing, "GET", "/api/sesiones", status=401)
        self.call(visitor, "POST", "/api/auth/login", {"correo": user.correo, "password": replacement})
        self.call(visitor, "GET", "/api/sesiones", status=403)
        a = self.tables["auth_auditoria"]
        with self.engine.connect() as conn:
            self.assertEqual(conn.scalar(select(func.count()).select_from(a).where(
                a.c.id_usuario == user.id_usuario, a.c.tipo == "password_restablecida")), 1)

    def test_registration_binds_email_proof_and_requires_approval_then_mfa(self):
        admin, _, factor = self.account(admin=True)
        applicant, unrelated = self.browser(), self.browser()
        correo = "registro" + uuid4().hex[:8] + "@example.com"
        profile = {"correo": correo, "nombre_usuario": correo.split("@")[0], "cedula":"3010000010",
                   "nombres":"Persona", "apellidos":"Sintética"}
        pre = "/api/auth/registro/correo"
        self.call(applicant, "POST", "/api/auth/registro", profile, 403)
        self.call(applicant, "POST", pre + "/enviar", {"correo": correo}, 202)
        code = self.message(correo, r"código de verificación es: (\d{6})")
        proof = {"correo": correo, "codigo": code}
        self.call(unrelated, "POST", pre + "/verificar", proof, 400)
        self.call(applicant, "POST", pre + "/verificar", proof)
        self.call(applicant, "POST", pre + "/verificar", proof, 400)
        self.call(applicant, "POST", "/api/auth/registro", profile, 201)
        self.call(applicant, "POST", "/api/auth/registro", profile, 403)
        account = self.tables["usuario"]
        with self.engine.connect() as conn:
            row = conn.execute(select(account).where(account.c.correo == correo)).one()
        self.assertEqual(row.autorizacion, "pendiente")
        next_totp = pyotp.TOTP(factor["secret"]).at(now().timestamp() + 30)
        self.call(admin, "PATCH", f"/api/auth/admin/usuarios/{row.id_usuario}",
                  {"codigo":next_totp, "rol":"analista", "activo":True, "aprobar":True})
        notifications.dispatch_pending(self.app)
        token = self.message(correo, r"/recuperar#token=([0-9a-f]{64})")
        self.call(applicant, "POST", "/api/auth/password/restablecer",
                  {"token":token, "password":self.password, "confirmacion":self.password})
        self.mfa(applicant, correo, self.password)
        self.call(applicant, "GET", "/api/sesiones")

    def test_live_two_clients_receive_public_and_only_recipient_gets_private(self):
        one, owner, _ = self.account(admin=True)
        two, _, _ = self.account(admin=False)
        before = self.call(two, "GET", "/api/dashboard/resumen")["eventos"]
        with one.websocket_connect(self.monitor_url, subprotocols=[PROTOCOL]) as first, \
             two.websocket_connect(self.monitor_url, subprotocols=[PROTOCOL]) as second:
            self.assertEqual(first.receive_json()["tipo"], "listo")
            self.assertEqual(second.receive_json()["tipo"], "listo")
            with self.engine.begin() as conn:
                notify_change(conn, self.sensors, "analisis", "iocs", "sigma", "incidentes",
                              "respuesta_incidentes", "avisos_incidentes", recipients=[owner.id_usuario])
            other = second.receive_json()
            self.assertEqual(set(other["dominios"]), {"analisis", "iocs", "sigma", "incidentes", "respuesta_incidentes"})
            received = set()
            while "avisos_incidentes" not in received:
                frame = first.receive_json()
                self.assertNotIn("destinatarios", frame)
                received.update(frame["dominios"])
            self.assertIn("respuesta_incidentes", received)
            source = uuid4().hex
            ingested = [{"session": source, "eventid":"cowrie.session.connect", "timestamp":now().isoformat(),
                         "src_ip":"192.0.2.41", "_collector":{"source_id":source}}]
            response = one.post("/api/ingesta/eventos", json={"eventos":ingested},
                                headers={"X-API-Key":os.environ["INGEST_API_KEY"]})
            self.assertEqual(response.json()["insertados"], 1)
            for ws in (first, second):
                update = ws.receive_json()
                self.assertEqual(set(update["dominios"]), {"sesiones", "iocs", "panel"})
                self.assertEqual(len(update["eventos"]), 1)
            self.check_sigma_progress(first, update["eventos"][0])
        with two.websocket_connect(self.monitor_url, subprotocols=[PROTOCOL]) as reconnection:
            self.assertGreater(reconnection.receive_json()["revision"], 0)
        self.assertEqual(self.call(two, "GET", "/api/dashboard/resumen")["eventos"], before + 1)

    def check_sigma_progress(self, socket, event_id):
        from backend.detection import replay, service

        compiled, policy = service.prepare(self.app)
        jobs = self.tables["sigma_trabajo"]
        with self.engine.begin() as conn:
            self.assertEqual(replay.enqueue(conn, self.tables, compiled.version, [event_id]), 1)
        with patch.object(service, "process", side_effect=RuntimeError("fixture")):
            self.assertTrue(service.tick(self.app, compiled, policy))
        self.assertEqual(socket.receive_json()["dominios"], ["sigma"])
        statement = select(jobs.c.estado, jobs.c.intentos).where(jobs.c.version == compiled.version,
                                                                jobs.c.id_evento == event_id)
        with self.engine.connect() as conn:
            self.assertEqual(conn.execute(statement).one(), ("pendiente", 1))
        self.assertTrue(service.tick(self.app, compiled, policy))
        self.assertEqual(socket.receive_json()["dominios"], ["sigma"])
        with self.engine.begin() as conn:
            self.assertEqual(conn.execute(statement).one(), ("completado", 2))
            self.assertEqual(replay.enqueue(conn, self.tables, compiled.version, [event_id]), 0)

    def test_small_concurrent_batch_and_read_regression(self):
        client, _, _ = self.account(admin=False)
        source = uuid4().hex
        headers = {"X-API-Key":os.environ["INGEST_API_KEY"]}
        batch = [{"session": source, "eventid":"cowrie.session.connect", "timestamp":now().isoformat(),
                  "src_ip":"192.0.2.42", "_collector":{"source_id":f"{source}-{i}"}} for i in range(64)]
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        started = perf_counter()
        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(lambda _: client.post("/api/ingesta/eventos", headers=headers,
                                                             json={"eventos":batch}), range(2)))
        self.assertEqual([response.status_code for response in responses], [200, 200])
        self.assertEqual(sorted(response.json()["insertados"] for response in responses), [0, 64])
        timings = {"lotes_concurrentes_ms": round((perf_counter()-started)*1000)}
        session = self.tables["sesion"]
        with self.engine.connect() as conn:
            sid = conn.scalar(select(session.c.id_sesion).where(session.c.cowrie_session_id == source))
        for name, path in {
            "sesiones_filtradas": "/api/sesiones?q=" + source,
            "eventos": "/api/sesiones/" + str(sid) + "/eventos",
            "dashboard": "/api/dashboard/resumen",
            "iocs": "/api/iocs/resumen",
            "mitre": "/api/mitre/resumen",
        }.items():
            started = perf_counter()
            self.call(client, "GET", path)
            timings[name + "_ms"] = round((perf_counter()-started)*1000)
        self.assertEqual(self.engine.pool.checkedout(), 0)
        _, peak = tracemalloc.get_traced_memory()
        print("A14", timings, "conexiones pendientes", self.engine.pool.checkedout(),
              "pico asignaciones Python MiB", round(peak / (1024 ** 2), 2))
