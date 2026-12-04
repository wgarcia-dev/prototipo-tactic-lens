"""Durable per-event work; no network/model calls and no writes in ingestion."""

import asyncio
from datetime import datetime, timedelta
import json
import logging
import os
from pathlib import Path
from uuid import UUID

from sqlalchemy import select, text, func, exists
from sqlalchemy.dialects.postgresql import insert
from starlette.concurrency import run_in_threadpool

from backend.telemetry.cowrie_provenance import event_mode
from backend.live.realtime import notify_change
from backend.detection.incident_policy import Policy, LEVELS, digest, identify
from backend.detection.postgres import compile_rules, evaluate

logger = logging.getLogger(__name__)
MAX_CONTEXT = 5000


def initialize(conn, tables, sensors, compiled):
    """Baseline existing events once per ruleset; history requires explicit replay.

    Receipts, rather than max(id), also capture transactions committed out of order.
    A ruleset registration and its baseline are one atomic transaction.
    """
    conn.execute(text("SELECT pg_advisory_xact_lock(724610919)"))
    version, jobs, event, session = (
        tables[k] for k in ("sigma_version", "sigma_trabajo", "evento", "sesion")
    )
    fresh = conn.scalar(
        insert(version)
        .values(
            version=compiled.version, reglas=json.loads(json.dumps(compiled.sources, default=str))
        )
        .on_conflict_do_nothing()
        .returning(version.c.version)
    )
    if fresh:
        source = (
            select(text(":version"), event.c.id_evento, text("'omitido'"))
            .join(session, session.c.id_sesion == event.c.id_sesion)
            .where(session.c.id_honeypot.in_(sensors))
        )
        conn.execute(
            insert(jobs)
            .from_select(["version", "id_evento", "estado"], source)
            .on_conflict_do_nothing(),
            {"version": compiled.version},
        )


def discover(conn, tables, sensors, compiled):
    jobs, event, session = (tables[k] for k in ("sigma_trabajo", "evento", "sesion"))
    source = (
        select(text(":version"), event.c.id_evento, text("'pendiente'"))
        .join(session, session.c.id_sesion == event.c.id_sesion)
        .where(
            session.c.id_honeypot.in_(sensors),
            ~exists(
                select(1).where(
                    jobs.c.version == compiled.version, jobs.c.id_evento == event.c.id_evento
                )
            ),
        )
    )
    conn.execute(
        insert(jobs)
        .from_select(
            ["version", "id_evento", "estado"], source.order_by(event.c.id_evento).limit(500)
        )
        .on_conflict_do_nothing(),
        {"version": compiled.version},
    )


def project(row):
    # Relational identity/time/provenance overrides untrusted JSON fields.
    return {
        "datos_originales": row.datos_originales,
        "id_evento": str(row.id_evento),
        "id_sesion": str(row.id_sesion),
        "id_honeypot": str(row.id_honeypot),
        "eventid": row.tipo_evento,
        "timestamp": row.fecha_hora.isoformat(),
        "input": row.datos_originales.get("input")
        if isinstance(row.datos_originales.get("input"), str)
        else "",
        "src_ip": str(row.ip_origen) if row.ip_origen else None,
        "instance_type": row.modalidad,
    }


def process(conn, tables, sensors, modes, compiled, event_id, policy, *, request=None):
    event, session = tables["evento"], tables["sesion"]
    query = (
        select(
            event,
            session.c.id_honeypot,
            session.c.ip_origen,
            event_mode(event, session, modes).label("modalidad"),
        )
        .join(session, session.c.id_sesion == event.c.id_sesion)
        .where(session.c.id_honeypot.in_(sensors))
    )
    target = conn.execute(query.where(event.c.id_evento == event_id)).mappings().one()
    span = timedelta(seconds=max(compiled.window, policy.grouping_seconds))
    records = (
        conn.execute(
            query.where(
                event.c.fecha_hora.between(target.fecha_hora - span, target.fecha_hora + span)
            )
            .order_by(event.c.fecha_hora, event.c.id_evento)
            .limit(MAX_CONTEXT + 1)
        )
        .mappings()
        .all()
    )
    if len(records) > MAX_CONTEXT:
        raise ValueError("sigma_context_limit")
    detections, _ = evaluate(conn, [project(row) for row in records], compiled)
    jobs = tables["sigma_trabajo"]
    active = {
        str(eid)
        for eid in conn.scalars(
            select(jobs.c.id_evento).where(
                jobs.c.version == compiled.version,
                jobs.c.estado != "omitido",
                jobs.c.id_evento.in_([r.id_evento for r in records]),
            )
        )
    } | {str(event_id)}
    detections = [d for d in detections if active.intersection(d["event_ids"])]
    dtable, evidence, alerts = (
        tables[k] for k in ("sigma_deteccion", "sigma_evidencia", "sigma_alerta")
    )
    # Include context detections for incident evidence; every result has full original citations.
    for detection in detections:
        detection["detection_id"] = digest([compiled.version, detection["detection_id"]])
        key = detection["detection_id"]
        severe = LEVELS.index(detection["severity"]) >= LEVELS.index(policy.alert_threshold)
        # Fixed UTC windows bound alert volume; original detections/evidence stay distinct.
        detection["alert_group_id"] = (
            digest(
                [
                    "alert",
                    compiled.version,
                    policy.version,
                    detection["rule_id"],
                    detection["session_ids"],
                    int(datetime.fromisoformat(detection["timestamp"]).timestamp())
                    // policy.grouping_seconds,
                ]
            )
            if severe
            else None
        )
        created = conn.scalar(
            insert(dtable)
            .values(
                id_deteccion=key,
                version=compiled.version,
                id_regla=UUID(detection["rule_id"]),
                severidad=detection["severity"],
                fecha_hora=detection["timestamp"],
                resultado=json.loads(json.dumps(detection, default=str)),
            )
            .on_conflict_do_nothing()
            .returning(dtable.c.id_deteccion)
        )
        if created:
            conn.execute(
                insert(evidence),
                [{"id_deteccion": key, "id_evento": int(eid)} for eid in detection["event_ids"]],
            )
        if severe:
            alert_id = conn.scalar(
                insert(alerts)
                .values(
                    id_alerta=detection["alert_group_id"], id_deteccion=key, politica=policy.version
                )
                .on_conflict_do_nothing()
                .returning(alerts.c.id_alerta)
            )
            if alert_id and request and detection["severity"] in ("high", "critical"):
                from backend.incidents.incident_notices import eligible_people
                from backend.auth.store import audit
                from backend.auth.mail.notifications import enqueue

                admins = eligible_people(tables).where(tables["rol"].c.codigo == "administrador")
                for admin in conn.execute(admins):
                    event = audit(
                        conn,
                        request,
                        "sigma_alerta_correo",
                        user_id=admin.id_usuario,
                        referencia_hash=alert_id,
                        resultado=detection["severity"],
                        session_id=detection["session_ids"][0],
                    )
                    enqueue(
                        conn,
                        request,
                        kind="administrativa",
                        destination=admin.correo,
                        event_id=event,
                        logical_key=f"sigma:{alert_id}:{admin.id_usuario}",
                    )
    from backend.detection.bridge import register

    for candidate in identify(detections, records, policy):
        register(conn, tables, sensors, modes, candidate, policy)
    if detections:
        notify_change(conn, sensors, "incidentes")
    return len(detections)


def tick(app, compiled, policy):
    from backend.api import sensor_ids

    sensors, tables = sensor_ids(), app.state.tables
    with app.state.engine.begin() as conn:
        discover(conn, tables, sensors, compiled)
        jobs, event, session = (tables[k] for k in ("sigma_trabajo", "evento", "sesion"))
        job = (
            conn.execute(
                select(jobs)
                .join(event, event.c.id_evento == jobs.c.id_evento)
                .join(session, session.c.id_sesion == event.c.id_sesion)
                .where(
                    jobs.c.version == compiled.version,
                    jobs.c.estado == "pendiente",
                    session.c.id_honeypot.in_(sensors),
                )
                .order_by(jobs.c.id_evento)
                .with_for_update(of=jobs, skip_locked=True)
                .limit(1)
            )
            .mappings()
            .first()
        )
        if not job:
            return False
        try:
            with conn.begin_nested():
                conn.execute(text("SET LOCAL statement_timeout = '30s'"))
                from starlette.requests import Request

                request = Request(
                    {
                        "type": "http",
                        "app": app,
                        "headers": [],
                        "path": "/tareas/sigma",
                        "method": "POST",
                    }
                )
                process(
                    conn,
                    tables,
                    sensors,
                    app.state.instances,
                    compiled,
                    job.id_evento,
                    policy,
                    request=request,
                )
            state, code = "completado", None
        except Exception as exc:
            # Never log DB parameters, raw logs, captured credentials or provider text.
            state = "error" if job.intentos >= 2 else "pendiente"
            code = "limite_contexto" if str(exc) == "sigma_context_limit" else type(exc).__name__
            logger.warning("Sigma: trabajo no completado (%s).", code)
        conn.execute(
            jobs.update()
            .where(jobs.c.version == compiled.version, jobs.c.id_evento == job.id_evento)
            .values(
                estado=state,
                error_codigo=code,
                intentos=job.intentos + 1,
                actualizado_en=func.clock_timestamp(),
            )
        )
        notify_change(conn, sensors, "sigma")
        return True


async def drain(app, compiled, policy):
    while True:
        try:
            worked = await run_in_threadpool(tick, app, compiled, policy)
        except Exception as exc:
            logger.warning("Sigma: cola temporalmente inaccesible (%s).", type(exc).__name__)
            worked = False
        await asyncio.sleep(0.1 if worked else 3)


def configured_policy():
    return Policy(
        alert_threshold=os.getenv("SIGMA_ALERT_THRESHOLD", "high"),
        minimum_incident_level=os.getenv("SIGMA_INCIDENT_THRESHOLD", "high"),
        grouping_seconds=int(os.getenv("SIGMA_WINDOW_SECONDS", "300")),
        risk_weights=json.loads(os.getenv("SIGMA_RISK_WEIGHTS", "{}")),
        risk_justification=os.getenv("SIGMA_RISK_JUSTIFICATION", ""),
    )


def configured_rules(sensors):
    policy = configured_policy()
    compiled = compile_rules()
    if path := os.getenv(
        "SIGMA_HASH_CATALOG",
        str(Path(__file__).resolve().parents[1] / "resources" / "detection" / "known_hashes.json"),
    ):
        from tacticlens_sigma.intelligence import enrich_hashes

        compiled.catalog = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(compiled.catalog, list):
            raise ValueError("Sigma hash catalog must be a list")
        enrich_hashes([], compiled.catalog)
    compiled.version = digest(
        [compiled.version, policy.version, compiled.catalog, sorted(map(str, sensors))]
    )
    if compiled.catalog:
        compiled.sources.append({"kind": "verified_hash_catalog", "entries": compiled.catalog})
    return compiled, policy


def prepare(app):
    from backend.api import sensor_ids

    sensors = sensor_ids()
    compiled, policy = configured_rules(sensors)
    with app.state.engine.begin() as conn:
        initialize(conn, app.state.tables, sensors, compiled)
    app.state.sigma_rules = compiled
    return compiled, policy
