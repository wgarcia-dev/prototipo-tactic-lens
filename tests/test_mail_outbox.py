"""Mail worker regression tests. PostgreSQL tests require the isolated runner."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import os
import smtplib
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select

from backend.auth.accounts.recovery import create_request, send_approved_link
from backend.auth.mail import mailbox, mailer, notifications
from backend.auth.mail.outbox_policy import Outcome, failure
from backend.auth.security import now
from backend.auth.service import create_account
from backend.auth.store import audit


class MailTransports(unittest.TestCase):
    def test_smtp_rejections_and_uncertain_delivery(self):
        cases = (
            (smtplib.SMTPDataError(451, b"fixture"), Outcome("fallido", "error_smtp", True)),
            (smtplib.SMTPDataError(550, b"fixture"), Outcome("fallido", "error_smtp")),
            (smtplib.SMTPRecipientsRefused({"recipient@example.com": (450, b"fixture")}),
             Outcome("fallido", "destinatario_rechazado", True)),
            (smtplib.SMTPServerDisconnected(), Outcome("incierto", "aceptacion_no_confirmada")),
        )
        with patch.dict(os.environ, {"MAIL_TRANSPORT": "smtp", "SMTP_HOST": "fixture.invalid",
                                      "SMTP_SSL": "false", "SMTP_STARTTLS": "false",
                                      "MAIL_FROM": "TacticLens <fixture@example.com>"}), \
             patch.object(smtplib, "SMTP") as smtp:
            settings = SimpleNamespace(production=False)
            client = smtp.return_value
            client.close.side_effect = OSError("fixture")
            for error, expected in cases:
                with self.subTest(error=type(error).__name__):
                    client.send_message.side_effect = error
                    with self.assertRaises((OSError, mailer.DeliveryUncertain)) as caught:
                        mailer.deliver(settings, "recipient@example.com", "Asunto", "Contenido")
                    self.assertEqual(failure(caught.exception), expected)
            client.send_message.side_effect = None
            mailer.deliver(settings, "recipient@example.com", "Asunto", "Contenido")

    def test_file_receipt_is_atomic_and_idempotent(self):
        messages = [f"fixture {index}".encode() for index in range(12)]
        with TemporaryDirectory() as folder, patch.dict(os.environ, {"MAIL_DEV_DIRECTORY": folder}):
            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(lambda content: mailbox.publish(content, "fixture/key"), messages))
            receipt = mailbox.receipt("fixture/key")
            self.assertIn(receipt.read_bytes(), messages)
            self.assertEqual(list(receipt.parent.iterdir()), [receipt])


@unittest.skipUnless(
    (os.getenv("DATABASE_NAME"), os.getenv("DATABASE_PORT"), os.getenv("DATABASE_USER"))
    == ("tacticlens_incidentes_integracion", "56591", "fixture_owner"),
    "requiere PostgreSQL aislado",
)
class MailQueue(unittest.TestCase):
    def setUp(self):
        from backend.api import app

        folder = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, {"MAIL_TRANSPORT": "file", "MAIL_DEV_DIRECTORY": folder,
                                                  "ADMIN_EMAIL": "", "SUPPORT_EMAIL": ""}))
        self.enterContext(TestClient(app))
        self.app = app
        self.request = SimpleNamespace(app=app, client=SimpleNamespace(host="127.0.0.1"))
        self.engine = app.state.engine
        self.queue = app.state.tables["auth_notificacion"]

    def row(self, identifier):
        with self.engine.connect() as conn:
            return conn.execute(select(self.queue).where(self.queue.c.id_notificacion == identifier)).one()

    def administrative(self):
        with self.engine.begin() as conn:
            event = audit(conn, self.request, "cuenta_bloqueada")
            return notifications.enqueue(conn, self.request, kind="administrativa",
                                         destination="fixture@example.com", event_id=event)

    def recovery(self, *, expired=False):
        tag = uuid4().hex[:8]
        profile = SimpleNamespace(nombres="Persona", apellidos="Prueba", cedula=str(int(tag, 16)).zfill(10),
                                  nombre_usuario="correoprueba" + tag, correo=f"{tag}@example.com",
                                  password=SecretStr("Clave-aislada-fixture-92!"))
        table = self.app.state.tables["auth_solicitud_password"]
        with self.engine.begin() as conn:
            user = create_account(conn, self.request, profile, admin=True, verified_email=True)
            record = create_request(conn, self.request, user)
            identifier = send_approved_link(conn, self.request, user, record, user.id_usuario, "Prueba aislada de correo")
            if expired:
                conn.execute(table.update().where(table.c.id_solicitud == record.id_solicitud)
                             .values(enlace_vence_en=now() - timedelta(seconds=1)))
        return identifier, record.id_solicitud

    def delivery_state(self, reference):
        table = self.app.state.tables["auth_solicitud_password"]
        with self.engine.connect() as conn:
            return conn.scalar(select(table.c.notificacion_estado).where(table.c.id_solicitud == reference))

    def test_publishes_valid_recovery_and_cancels_expired_link(self):
        ready, reference = self.recovery()
        expired, expired_reference = self.recovery(expired=True)
        notifications.dispatch_pending(self.app)
        receipt = mailbox.receipt(f"tacticlens/notificacion/{ready}")
        self.assertIn(b"/recuperar#token=", receipt.read_bytes())
        self.assertEqual((self.row(ready).estado, self.delivery_state(reference)), ("aceptado", "enviada"))
        self.assertEqual((self.row(expired).estado, self.delivery_state(expired_reference)), ("cancelado", "fallida"))
        self.assertEqual(list(receipt.parent.glob("*.eml")), [receipt])

    def test_recovers_interrupted_claim_without_duplicate_delivery(self):
        queued = {case: self.administrative() for case in ("file", "missing", "smtp")}
        previous = now() - timedelta(minutes=6)
        with self.engine.begin() as conn:
            for case, identifier in queued.items():
                marker = "envio_smtp_iniciado" if case == "smtp" else mailbox.claim_marker()
                conn.execute(self.queue.update().where(self.queue.c.id_notificacion == identifier)
                             .values(estado="en_proceso", intentos=1, primer_intento_en=previous,
                                     ultimo_intento_en=previous, resultado=marker))
        key = f"tacticlens/notificacion/{queued['file']}"
        mailbox.publish(b"first delivery", key)
        notifications.dispatch_pending(self.app)
        self.assertEqual((self.row(queued["file"]).estado, self.row(queued["file"]).intentos), ("aceptado", 1))
        self.assertEqual(self.row(queued["missing"]).estado, "reintento")
        self.assertEqual(self.row(queued["smtp"]).estado, "incierto")
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(notifications.dispatch_pending, [self.app, self.app]))
        self.assertEqual((self.row(queued["missing"]).estado, self.row(queued["missing"]).intentos), ("aceptado", 2))
        self.assertEqual(mailbox.receipt(key).read_bytes(), b"first delivery")
        self.assertEqual(len(list(mailbox.directory().glob("*.eml"))), 2)

    def test_retries_temporary_rejection_and_records_terminal_recovery_failure(self):
        temporary, reference = self.recovery()
        permanent, permanent_reference = self.recovery()
        with patch.object(mailer, "deliver", side_effect=smtplib.SMTPDataError(451, b"fixture")):
            notifications.dispatch_one(self.request, temporary)
        self.assertEqual((self.row(temporary).estado, self.delivery_state(reference)), ("reintento", "reintento"))
        with patch.object(mailer, "deliver", side_effect=smtplib.SMTPDataError(550, b"fixture")) as send:
            notifications.dispatch_pending(self.app)
            self.assertEqual(send.call_count, 1)
        self.assertEqual((self.row(permanent).estado, self.delivery_state(permanent_reference)), ("fallido", "fallida"))
        self.assertEqual(self.row(temporary).intentos, 1)
