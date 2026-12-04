"""Retry decisions shared by the outbox worker and administrative queue."""

from datetime import timedelta
import smtplib
from typing import NamedTuple

from backend.auth.mail.mailer import DeliveryUncertain


CLAIM_LEASE = timedelta(minutes=5)
IDEMPOTENCY_WINDOW = timedelta(hours=23)


class Outcome(NamedTuple):
    state: str
    reason: str
    retryable: bool = False


def failure(error):
    if isinstance(error, DeliveryUncertain):
        return Outcome("incierto", "aceptacion_no_confirmada")
    if isinstance(error, smtplib.SMTPRecipientsRefused):
        codes = [code for code, _ in error.recipients.values()]
        return Outcome("fallido", "destinatario_rechazado", bool(codes) and all(400 <= code < 500 for code in codes))
    if isinstance(error, smtplib.SMTPResponseException):
        return Outcome("fallido", "error_smtp", 400 <= error.smtp_code < 500)
    if isinstance(error, smtplib.SMTPServerDisconnected):
        return Outcome("fallido", "transporte_no_disponible", True)
    if isinstance(error, smtplib.SMTPException):
        return Outcome("fallido", "error_transporte")
    if isinstance(error, OSError):
        return Outcome("fallido", "transporte_no_disponible", True)
    return Outcome("fallido", "error_transporte")


def window_expired(row, moment):
    return bool(row.primer_intento_en and row.primer_intento_en <= moment - IDEMPOTENCY_WINDOW)


def retry_block(row, maximum, moment):
    if row.estado_registro != "vigente" or row.estado not in {"fallido", "reintento"} or row.intentos >= maximum:
        return "estado_o_limite"
    if window_expired(row, moment):
        return "ventana_idempotencia_vencida"
    if row.proximo_intento_en and row.proximo_intento_en > moment:
        return "reintento_programado"
    return None
