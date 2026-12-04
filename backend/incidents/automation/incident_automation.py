"""Durable DeepSeek drafts for the existing response workflow."""

import asyncio
from datetime import datetime, timedelta
import json
import logging
import os
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo

from fastapi import HTTPException, Request
from pydantic import ValidationError
from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert
from starlette.concurrency import run_in_threadpool

from backend.analysis.analysis_execution import post_provider
from backend.analysis.analysis_state import digest
from backend.observables.correlation import mapping_query
from backend.incidents.incident_notices import incident_sensors, issue, reminders
from backend.incidents.automation.draft_budget import BudgetBlocked, BudgetedTransport, defer, recover_expired
from backend.incidents.automation.draft_context import redact_nonpublic_addresses, session_finding
from backend.incidents.automation.draft_provider import (
    MAX_INPUT_BYTES, Transport, bounded_setting, generate, log_validation_failure, total_usage,
)
from backend.incidents.automation.draft_schema import DraftPlan as DraftPlan
from backend.incidents.automation.draft_schema import DraftResult, verify_plan
from backend.incidents.response.incident_response_recommendations import clock, configuration
from backend.incidents.incidents import evaluation_view, lock_incident, scoped
from backend.live.realtime import notify_change
from backend.controls.safeguard_risk import recommendation_references
from backend.sensitive import session_redactors

VERSION = "plan-respuesta-2"
ELIGIBLE = ("actividad_sospechosa", "incidente_confirmado")
LOG = logging.getLogger(__name__)


def enabled():
    return os.getenv("INCIDENT_RESPONSE_AUTO_ENABLED", "false").lower() == "true"


def enqueue_draft(
    conn, tables, incident_id, revision, evidence_hash, *, historical=False, again=False
):
    drafts = tables.get("incidente_borrador")
    if drafts is None or not enabled():
        return None
    # Callers hold (or have just updated) the incident row.
    conn.execute(
        drafts.update()
        .where(
            drafts.c.id_incidente == incident_id,
            drafts.c.estado == "pendiente",
            drafts.c.evidencia_sha256 != evidence_hash,
        )
        .values(estado="sustituido", terminado_en=clock(conn))
    )
    prior = (
        conn.execute(
            select(drafts)
            .where(
                drafts.c.id_incidente == incident_id,
                drafts.c.estado.in_(("pendiente", "en_proceso")),
            )
            .limit(1)
        )
        .mappings()
        .first()
    )
    if prior:
        return None
    previous = (
        conn.execute(
            select(drafts)
            .where(
                drafts.c.id_incidente == incident_id,
                drafts.c.evidencia_sha256 == evidence_hash,
                drafts.c.version_prompt == VERSION,
            )
            .order_by(drafts.c.generacion.desc())
            .limit(1)
        )
        .mappings()
        .first()
    )
    if not again and previous:
        return None
    generation = previous.generacion + 1 if previous else 0
    if generation >= bounded_setting("INCIDENT_RESPONSE_MAX_GENERATIONS", 3, 1, 8):
        raise HTTPException(409, "Se alcanzó el límite de propuestas para esta evidencia")
    # Keep one draft history per evidence, including when the human confirms
    # the original candidate without changing citations.
    return conn.scalar(
        insert(drafts)
        .values(
            id_incidente=incident_id,
            revision_evaluacion=revision,
            evidencia_sha256=evidence_hash,
            version_prompt=VERSION,
            historico=historical,
            generacion=generation,
        )
        .on_conflict_do_nothing()
        .returning(drafts.c.id_borrador)
    )


def on_evaluation(
    conn, tables, incident_id, revision, evidence_hash, sensors, decision, has_evidence, detail
):
    if "incidente_aviso" not in tables:
        return
    if revision == 1 and decision == "actividad_sospechosa":
        issue(conn, tables, incident_id, sensors, "candidato", 1, admins=True)
    drafts = tables["incidente_borrador"]
    conn.execute(
        drafts.update()
        .where(
            drafts.c.id_incidente == incident_id,
            drafts.c.estado.in_(("pendiente", "disponible")),
            (drafts.c.evidencia_sha256 != evidence_hash) | (decision not in ELIGIBLE),
        )
        .values(estado="sustituido", error_codigo="evidencia_modificada", terminado_en=clock(conn))
    )
    fresh_analysis = detail.get("origen") == "analisis_guardado"
    if (
        has_evidence
        and decision in ELIGIBLE
        and (fresh_analysis or not detail.get("retrospectiva"))
    ):
        enqueue_draft(conn, tables, incident_id, revision, evidence_hash)


def safe_payload(conn, tables, view, payload):
    ids = [UUID(str(sid)) for sid in view["alcance"]["sesiones"]]
    for redactor in session_redactors(conn, tables["evento"], ids).values():
        payload = redactor.payload(payload)
    return payload


def evidence_context(conn, tables, view):
    from backend.detection.context import context_for

    evidence = sorted(
        view["evidencias"], key=lambda row: (row["grado"] == "observacion", int(row["id_evento"]))
    )[:40]
    ids = [int(row["id_evento"]) for row in evidence]
    events, observations, ioc, types, action, edges, reference, analyses, origins = (
        tables[name]
        for name in (
            "evento",
            "observacion_ioc",
            "ioc",
            "tipo_ioc",
            "accion_identificada",
            "accion_evento",
            "mapeo_mitre_evento",
            "analisis_llm",
            "salvaguarda_origen",
        )
    )
    telemetry = dict(
        conn.execute(
            select(events.c.id_evento, events.c.tipo_evento).where(events.c.id_evento.in_(ids))
        ).all()
    )
    observed = conn.execute(
        select(observations.c.id_evento, types.c.nombre, observations.c.estado_revision)
        .select_from(
            observations.join(ioc, ioc.c.id_ioc == observations.c.id_ioc).join(
                types, types.c.id_tipo_ioc == ioc.c.id_tipo_ioc
            )
        )
        .where(observations.c.id_evento.in_(ids), observations.c.estado_revision != "descartado")
        .distinct().order_by(observations.c.id_evento, types.c.nombre, observations.c.estado_revision)
        .limit(25)
    ).all()
    behavior = conn.execute(
        select(edges.c.id_evento, action.c.tipo_accion)
        .join(action, action.c.id_accion == edges.c.id_accion)
        .where(edges.c.id_evento.in_(ids))
        .order_by(edges.c.id_evento, action.c.tipo_accion)
        .limit(30)
    ).all()
    mapping = mapping_query(tables).subquery()
    mitre = conn.execute(
        select(reference.c.id_evento, mapping.c.codigo_tecnica, mapping.c.estado_revision)
        .join(mapping, mapping.c.id_mapeo == reference.c.id_mapeo)
        .where(reference.c.id_evento.in_(ids), mapping.c.estado_revision != "descartado")
        .order_by(reference.c.id_evento, mapping.c.codigo_tecnica)
        .limit(30)
    ).all()
    by_analysis = {}
    for row in evidence:
        if row["id_analisis"]:
            by_analysis.setdefault(row["id_analisis"], set()).add(row["id_evento"])
    historical, rag, session_findings = [], [], []
    if by_analysis:
        registered = {
            (str(row.id_analisis), row.posicion): str(row.id_salvaguarda)
            for row in conn.execute(select(origins).where(origins.c.id_analisis.in_(by_analysis)))
        }
        for row in conn.execute(
            select(analyses.c.id_analisis, analyses.c.resultado_estructurado)
            .where(analyses.c.id_analisis.in_(by_analysis), analyses.c.estado == "completado")
            .order_by(analyses.c.id_analisis)
        ):
            identifier = str(row.id_analisis)
            payload = row.resultado_estructurado or {}
            if finding := session_finding(identifier, payload, by_analysis[identifier]):
                session_findings.append(finding)
            stored = payload.get("rag") or {}
            if isinstance(stored, dict) and stored.get("version_pipeline"):
                admitted = {
                    code for event, code, _ in mitre if str(event) in by_analysis[identifier]
                }
                candidates = stored.get("candidatos")
                retrieved = (
                    sorted(
                        {
                            item["codigo_tecnica"]
                            for item in candidates
                            if isinstance(item, dict)
                            and isinstance(item.get("codigo_tecnica"), str)
                            and item["codigo_tecnica"] in admitted
                        }
                    )
                    if isinstance(candidates, list)
                    else []
                )
                rag.append(
                    {
                        "analisis": identifier,
                        "pipeline": stored["version_pipeline"],
                        "tecnicas_recuperadas_citadas": retrieved,
                    }
                )
            for position, item, refs in recommendation_references(payload):
                key = registered.get((identifier, position))
                if key and refs and set(refs) <= by_analysis[identifier] and len(historical) < 15:
                    historical.append(
                        {
                            "id": key,
                            "eventos": refs,
                            "medida": str(item.get("salvaguarda", ""))[:160],
                        }
                    )
    context = safe_payload(
        conn,
        tables,
        view,
        {
            "decision": view["decision"],
            "clasificacion": view["clasificacion"],
            "severidad": view["severidad"],
            "prioridad": view["prioridad"],
            "resumen": view["resumen"][:650],
            "alcance_confirmado": view["alcance"]["recursos_confirmados"][:8],
            "impacto_corroborado": view["detalle"].get("impacto_confirmado"),
            "impacto": [
                {
                    key: (item.get("impacto_tecnico") or {}).get(key)
                    for key in ("impacto_observado", "impacto_potencial")
                }
                for item in view["detalle"].get("analisis", [])[:5]
            ],
            "evidencia": [
                {
                    "evento": r["id_evento"],
                    "sesion": r["id_sesion"],
                    "grado": r["grado"],
                    "modalidad": r["procedencia"].get("modalidad"),
                    "sensor": r["procedencia"].get("sensor"),
                    "tipo": telemetry.get(int(r["id_evento"])),
                }
                for r in evidence
            ],
            "comportamientos": [(str(e), label[:100]) for e, label in behavior],
            "observables": [{"evento": str(e), "tipo": kind, "revision": status} for e, kind, status in observed],
            "mitre": [(str(e), code, state) for e, code, state in mitre],
            "analisis_sesion": session_findings[:8],
            "rag": rag[:8],
            "antecedentes": historical,
            "sigma": context_for(conn, tables, view, event_ids=ids, limit=8),
        },
    )
    for key in (
        "observables",
        "comportamientos",
        "antecedentes",
        "rag",
        "analisis_sesion",
        "impacto",
        "mitre",
        "sigma",
    ):
        if len(json.dumps(context, ensure_ascii=False).encode()) <= MAX_INPUT_BYTES:
            break
        context[key] = []
    return context


def view_for_job(conn, tables, incident_id, *, lock=False):
    from backend.api import sensor_ids

    incident = lock_incident(conn, tables, sensor_ids(), incident_id, lock)
    if incident:
        return evaluation_view(conn, tables, incident, None)


def valid_view(view, evidence_hash):
    return bool(
        view
        and view["decision"] in ELIGIBLE
        and view["evidencia_verificable"]
        and view["evidencia_sha256"] == evidence_hash
    )


def job_changed(conn, tables, row, state):
    sensors = incident_sensors(conn, tables, row.id_incidente)
    notify_change(conn, sensors, "incidentes", "respuesta_incidentes")
    for kind in {
        "disponible": ("plan_generado",),
        "fallido": ("generacion_fallida",),
    }.get(state, ()):
        issue(conn, tables, row.id_incidente, sensors, kind, str(row.id_borrador), admins=True)


def claim(conn, tables):
    from backend.api import sensor_ids

    jobs = tables["incidente_borrador"]
    if not conn.scalar(text("SELECT pg_try_advisory_xact_lock(2601128, 18)")):
        return None
    now = clock(conn)
    for row in recover_expired(conn, tables, now):
        job_changed(conn, tables, row, "fallido")
    running = conn.scalar(
        select(func.count()).select_from(jobs).where(jobs.c.estado == "en_proceso")
    )
    if running >= bounded_setting("INCIDENT_RESPONSE_DRAFT_CONCURRENCY", 2, 1, 4):
        return None
    cases = tables["incidente"]
    visible = select(cases.c.id_incidente).where(scoped(cases, tables, sensor_ids()))
    row = (
        conn.execute(
            select(jobs)
            .where(
                jobs.c.estado == "pendiente",
                jobs.c.disponible_en <= now,
                jobs.c.id_incidente.in_(visible),
            )
            .order_by(jobs.c.disponible_en, jobs.c.creado_en, jobs.c.id_borrador)
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        .mappings()
        .first()
    )
    if row is None:
        return None
    view = view_for_job(conn, tables, row.id_incidente)
    if not valid_view(view, row.evidencia_sha256):
        conn.execute(
            jobs.update()
            .where(jobs.c.id_borrador == row.id_borrador)
            .values(estado="sustituido", terminado_en=now, error_codigo="evidencia_modificada")
        )
        job_changed(conn, tables, row, "sustituido")
        return None
    try:
        config = configuration()
    except HTTPException:
        conn.execute(
            jobs.update()
            .where(jobs.c.id_borrador == row.id_borrador)
            .values(estado="fallido", terminado_en=now, error_codigo="proveedor_sin_configurar")
        )
        job_changed(conn, tables, row, "fallido")
        return None
    try:
        inputs = evidence_context(conn, tables, view)
    except (AttributeError, KeyError, TypeError, ValueError):
        conn.execute(
            jobs.update()
            .where(jobs.c.id_borrador == row.id_borrador)
            .values(estado="fallido", terminado_en=now, error_codigo="contexto_incompatible")
        )
        job_changed(conn, tables, row, "fallido")
        return None
    token = uuid4()
    conn.execute(
        jobs.update()
        .where(jobs.c.id_borrador == row.id_borrador)
        .values(
            estado="en_proceso",
            intentos=row.intentos + 1,
            token_ejecucion=token,
            vence_en=now + timedelta(seconds=config[-1] + 15),
            modelo=config[1],
        )
    )
    return row, token, config, inputs


def store_version(
    conn,
    tables,
    job_id,
    version,
    proposal,
    *,
    actor=None,
    reason="Propuesta generada por IA",
    decisions=None,
):
    conn.execute(
        tables["incidente_borrador_version"]
        .insert()
        .values(
            id_borrador=job_id,
            version=version,
            propuesta=proposal,
            id_actor=actor,
            motivo=reason,
            decisiones=decisions or {},
        )
    )


def finish(conn, tables, row, token, generated):
    result, usage, error, retryable = generated
    jobs = tables["incidente_borrador"]
    now = clock(conn)
    # Same row-lock order as human writes. The execution token fences off late
    # responses after lease expiry, including after a worker restart.
    view = view_for_job(conn, tables, row.id_incidente, lock=True)
    job = (
        conn.execute(
            select(jobs)
            .where(
                jobs.c.id_borrador == row.id_borrador,
                jobs.c.estado == "en_proceso",
                jobs.c.token_ejecucion == token,
            )
            .with_for_update()
        )
        .mappings()
        .first()
    )
    if job is None:
        return
    values = {
        "token_ejecucion": None,
        "vence_en": None,
        "consumo": total_usage(job.consumo, usage),
    }
    if not valid_view(view, job.evidencia_sha256):
        state, error = "sustituido", "evidencia_modificada"
    elif now >= job.vence_en:
        state, error = "fallido", "plazo_agotado"
    elif retryable and job.intentos < bounded_setting("INCIDENT_RESPONSE_DRAFT_ATTEMPTS", 2, 1, 3):
        state = "pendiente"
        values["disponible_en"] = now + timedelta(seconds=20 * job.intentos)
    elif error:
        state = "fallido"
    else:
        try:
            clean = DraftResult.model_validate(
                safe_payload(conn, tables, view, result.model_dump(mode="json"))
            )
        except ValidationError as exc:
            log_validation_failure(exc, stage="persistencia")
            state, error = "fallido", "estructura_invalida"
        except (ValueError, AttributeError):
            state, error = "fallido", "estructura_invalida"
        else:
            try:
                if clean.plan:
                    verify_plan(clean.plan, evidence_context(conn, tables, view))
            except ValueError:
                state, error = "fallido", "citas_invalidas"
            else:
                store_version(conn, tables, job.id_borrador, 1, clean.model_dump(mode="json"))
                state = "disponible" if clean.plan else "abstencion"
    conn.execute(
        jobs.update()
        .where(jobs.c.id_borrador == job.id_borrador)
        .values(
            **values,
            estado=state,
            error_codigo=error,
            terminado_en=None if state == "pendiente" else now,
        )
    )
    job_changed(conn, tables, job, state)
    if (
        state == "sustituido"
        and view
        and view["decision"] in ELIGIBLE
        and view["evidencia_verificable"]
    ):
        enqueue_draft(
            conn,
            tables,
            row.id_incidente,
            view["revision_evaluacion"],
            view["evidencia_sha256"],
            historical=job.historico,
        )


def work_once(app, *, send: Transport | None = None):
    if not enabled():
        return
    tables, engine = app.state.tables, app.state.engine
    with engine.begin() as conn:
        work = claim(conn, tables)
    if work is not None:
        row, token, config, inputs = work
        transport = BudgetedTransport(engine, tables, row.id_borrador, token, send or post_provider)
        try:
            previous_error = (row.consumo or {}).get("error_previo_presupuesto", row.error_codigo)
            result = generate(config, redact_nonpublic_addresses(inputs), previous_error=previous_error,
                              previous_usage=row.consumo, send=transport)
        except BudgetBlocked as block:
            with engine.begin() as conn:
                defer(conn, tables, row, token, clock(conn), block)
            return
        with engine.begin() as conn:
            finish(conn, tables, row, token, result)


def deadline_tick(app):
    request = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/tareas/avisos-incidentes",
            "headers": [],
            "app": app,
        }
    )
    with app.state.engine.begin() as conn:
        reminders(conn, request, datetime.now(ZoneInfo("America/Guayaquil")).date())


async def drain(app):
    loop = asyncio.get_running_loop()
    next_reminder = 0.0
    while True:
        try:
            if loop.time() >= next_reminder:
                next_reminder = loop.time() + bounded_setting(
                    "INCIDENT_RESPONSE_REMINDER_SECONDS", 60, 15, 3600
                )
                await run_in_threadpool(deadline_tick, app)
            await run_in_threadpool(work_once, app)
        except Exception as exc:
            LOG.warning("Error interno en el trabajo de respuesta (%s)", type(exc).__name__)
        await asyncio.sleep(bounded_setting("INCIDENT_RESPONSE_DRAFT_POLL_SECONDS", 4, 1, 60))
