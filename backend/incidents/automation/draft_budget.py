"""Transactional spend reservations for the incident draft worker."""

from dataclasses import dataclass
from datetime import date, timedelta
from decimal import Decimal, InvalidOperation, ROUND_CEILING
import json
import os
from typing import NamedTuple

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert

from backend.analysis.analysis_execution import remaining
from backend.incidents.incident_notices import incident_sensors, issue
from backend.live.realtime import notify_change


LOCK = text("SELECT pg_advisory_xact_lock(2601128, 24)")
NANODOLLARS = 1_000_000_000
TIME_ZONE = "America/Guayaquil"


class BudgetBlocked(RuntimeError):
    def __init__(self, code: str, periods: tuple[tuple[str, date], ...] = ()):
        super().__init__(code)
        self.code = code
        self.periods = periods


class Price(NamedTuple):
    input: int
    cache: int
    output: int

    def cost(self, prompt: int, cached: int, output: int) -> int:
        return (prompt - cached) * self.input + cached * self.cache + output * self.output


def scaled(value, scale: int) -> int:
    number = Decimal(str(value))
    if not number.is_finite() or not 0 < number <= 1_000_000:
        raise ValueError("Importe presupuestario fuera de rango")
    return int((number * scale).to_integral_value(rounding=ROUND_CEILING))


@dataclass(frozen=True)
class Budget:
    daily: int
    monthly: int
    daily_requests: int
    monthly_requests: int
    price: Price

    @classmethod
    def load(cls, model: str):
        prefix = "INCIDENT_RESPONSE_BUDGET_"
        try:
            daily, monthly = (scaled(os.getenv(prefix + name), NANODOLLARS) for name in ("DAILY_USD", "MONTHLY_USD"))
            requests = tuple(int(os.getenv(prefix + name, "0")) for name in ("DAILY_REQUESTS", "MONTHLY_REQUESTS"))
            rates = json.loads(os.getenv(prefix + "PRICES_JSON", "{}"), parse_float=Decimal)[model]
            price = Price(*(scaled(rates[key], 1000) for key in ("input", "cache", "output")))
            if not (0 < requests[0] <= requests[1] <= 1_000_000 and daily <= monthly and price.cache <= price.input):
                raise ValueError("Límites presupuestarios incompatibles")
        except (ArithmeticError, InvalidOperation, KeyError, TypeError, ValueError):
            raise BudgetBlocked("presupuesto_sin_configurar") from None
        return cls(daily, monthly, *requests, price)


def period_totals(conn, table, today: date):
    charge = func.coalesce(table.c.consumo_nano, table.c.reservado_nano)
    daily = table.c.dia == today
    return conn.execute(select(
        func.coalesce(func.sum(charge).filter(daily), 0), func.count().filter(daily),
        func.coalesce(func.sum(charge), 0), func.count(),
    ).where(table.c.dia.between(today.replace(day=1), today))).one()


def reserve(conn, tables, budget, job, token, payload):
    conn.execute(LOCK)
    jobs = tables["incidente_borrador"]
    leased = conn.scalar(select(jobs.c.id_borrador).where(
        jobs.c.id_borrador == job, jobs.c.token_ejecucion == token, jobs.c.estado == "en_proceso",
        jobs.c.vence_en > func.clock_timestamp(),
    ).with_for_update())
    if not leased:
        raise BudgetBlocked("trabajo_sin_reserva")
    remaining("proveedor")  # Recheck the deadline after waiting for the database lock.
    table = tables["incidente_borrador_consumo"]
    today = conn.scalar(select(func.timezone(TIME_ZONE, func.clock_timestamp()))).date()
    input_upper = sum(len(message["content"].encode("utf-8")) for message in payload["messages"]) + 256
    amount = budget.price.cost(input_upper, 0, payload["max_tokens"])
    day_cost, day_count, month_cost, month_count = period_totals(conn, table, today)
    blocked = []
    if day_cost + amount > budget.daily or day_count >= budget.daily_requests:
        blocked.append(("diario", today))
    if month_cost + amount > budget.monthly or month_count >= budget.monthly_requests:
        blocked.append(("mensual", today.replace(day=1)))
    if blocked:
        raise BudgetBlocked("presupuesto_agotado", tuple(blocked))
    conn.execute(table.insert().values(token_ejecucion=token, id_borrador=job, modelo=payload["model"],
                                      dia=today, reservado_nano=amount))


def accounting_values(response, price: Price):
    if response.status_code != 200:
        return None
    try:
        usage = response.json()["usage"]
        prompt, output = (usage[k] for k in ("prompt_tokens", "completion_tokens"))
        cached = usage.get("prompt_cache_hit_tokens", 0)
        if not all(type(n) is int and 0 <= n <= 2_147_483_647 for n in (prompt, cached, output)) or cached > prompt:
            return None
    except (KeyError, ValueError, TypeError, AttributeError):
        return None
    return {"entrada": prompt, "entrada_cache": cached, "salida": output,
            "consumo_nano": price.cost(prompt, cached, output)}


class BudgetedTransport:
    def __init__(self, engine, tables, job, token, send):
        self.engine, self.tables, self.job, self.token, self.send = engine, tables, job, token, send

    def __call__(self, url, *, headers, json, timeout):
        budget = Budget.load(json["model"])
        with self.engine.begin() as conn:
            reserve(conn, self.tables, budget, self.job, self.token, json)
        response = self.send(url, headers=headers, json=json, timeout=remaining("proveedor", timeout))
        values = accounting_values(response, budget.price)
        if values is not None:
            table = self.tables["incidente_borrador_consumo"]
            with self.engine.begin() as conn:
                conn.execute(LOCK)
                conn.execute(table.update().where(table.c.token_ejecucion == self.token, table.c.consumo_nano.is_(None))
                             .values(**values, contabilizado_en=func.clock_timestamp()))
        return response


def defer(conn, tables, row, token, now, block):
    jobs = tables["incidente_borrador"]
    usage = dict(row.consumo or {})
    if row.error_codigo and not row.error_codigo.startswith("presupuesto_"):
        usage["error_previo_presupuesto"] = row.error_codigo
    changed = conn.execute(jobs.update().where(jobs.c.id_borrador == row.id_borrador,
        jobs.c.estado == "en_proceso", jobs.c.token_ejecucion == token,
    ).values(estado="pendiente", intentos=jobs.c.intentos - 1, token_ejecucion=None, vence_en=None,
             disponible_en=now + timedelta(minutes=5), error_codigo=block.code, consumo=usage)).rowcount
    if not changed:
        return
    sensors = incident_sensors(conn, tables, row.id_incidente)
    notices = tables["incidente_presupuesto_aviso"]
    for period, start in block.periods:
        if conn.scalar(insert(notices).values(periodo=period, inicio=start).on_conflict_do_nothing()
                       .returning(notices.c.periodo)):
            issue(conn, tables, row.id_incidente, sensors, "presupuesto_agotado", f"{period}:{start}", admins=True)
    notify_change(conn, sensors, "respuesta_incidentes")


def recover_expired(conn, tables, now):
    jobs, ledger = (tables[name] for name in ("incidente_borrador", "incidente_borrador_consumo"))
    expired = (jobs.c.estado == "en_proceso", jobs.c.vence_en <= now)
    sent = select(1).where(ledger.c.token_ejecucion == jobs.c.token_ejecucion).correlate(jobs).exists()
    conn.execute(jobs.update().where(*expired, ~sent).values(estado="pendiente", intentos=jobs.c.intentos - 1,
        token_ejecucion=None, vence_en=None, disponible_en=now))
    return conn.execute(jobs.update().where(*expired).values(estado="fallido", error_codigo="plazo_agotado",
        terminado_en=now, token_ejecucion=None, vence_en=None).returning(jobs.c.id_incidente, jobs.c.id_borrador)).all()
