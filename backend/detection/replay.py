"""Progress of a bounded event selection, without duplicating the Sigma queues."""

from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import insert

PAGE = 500


def selection(events, session, since, until=None):
    query = select(events.c.id_evento).where(events.c.id_sesion == session, events.c.id_evento > since)
    if until is not None:
        query = query.where(events.c.id_evento <= until)
    return query.order_by(events.c.id_evento).limit(PAGE + 1)


def states(conn, tables, version, ids):
    jobs = tables["sigma_trabajo"]
    return dict(conn.execute(select(jobs.c.estado, func.count()).where(jobs.c.version == version,
        jobs.c.id_evento.in_(ids)).group_by(jobs.c.estado)).all())


def enqueue(conn, tables, version, ids):
    if not ids:
        return 0
    jobs = tables["sigma_trabajo"]
    statement = insert(jobs).values([{"version": version, "id_evento": eid, "estado": "pendiente"} for eid in ids])
    statement = statement.on_conflict_do_update(index_elements=[jobs.c.version, jobs.c.id_evento],
        set_={"estado": "pendiente", "intentos": 0, "error_codigo": None, "actualizado_en": func.clock_timestamp()},
        where=jobs.c.estado.in_(("omitido", "error"))).returning(jobs.c.id_evento)
    return len(conn.scalars(statement).all())


def outcomes(conn, tables, version, ids, started=None):
    detections, evidence, alerts, links, incidents = (tables[name] for name in (
        "sigma_deteccion", "sigma_evidencia", "sigma_alerta", "sigma_incidente", "incidente"))
    matched = (select(detections.c.id_deteccion, detections.c.creado_en, detections.c.resultado["alert_group_id"].astext.label("grupo"))
               .join(evidence, evidence.c.id_deteccion == detections.c.id_deteccion)
               .where(detections.c.version == version, evidence.c.id_evento.in_(ids)).distinct().subquery())
    alert_rows = matched.join(alerts, or_(alerts.c.id_deteccion == matched.c.id_deteccion, alerts.c.id_alerta == matched.c.grupo))
    candidates = matched.join(links, links.c.id_deteccion == matched.c.id_deteccion).join(incidents, incidents.c.id_incidente == links.c.id_incidente)
    queries = {
        "detecciones": (select(func.count()).select_from(matched), matched.c.creado_en),
        "alertas": (select(func.count(func.distinct(alerts.c.id_alerta))).select_from(alert_rows), alerts.c.creado_en),
        "candidatos": (select(func.count(func.distinct(links.c.id_incidente))).select_from(candidates), incidents.c.creado_en),
    }
    return {name: conn.scalar(query.where(created >= started) if started else query)
            for name, (query, created) in queries.items()}


def batch(conn, tables, version, session, since, until=None, *, write=False, started=None):
    ids = list(conn.scalars(selection(tables["evento"], session, since, until)))
    selected = ids[:PAGE]
    before = states(conn, tables, version, selected)
    if write:
        started = conn.scalar(select(func.clock_timestamp()))
    enqueued = enqueue(conn, tables, version, selected) if write else 0
    current = states(conn, tables, version, selected) if enqueued else before
    eligible = len(selected) - before.get("completado", 0) - before.get("pendiente", 0)
    return {
        "version": version,
        "seleccionados": len(selected),
        "elegibles": eligible,
        "encolados": enqueued,
        "procesados": current.get("completado", 0),
        "omitidos": current.get("omitido", 0),
        "pendientes": current.get("pendiente", 0),
        "fallidos": current.get("error", 0),
        "sin_trabajo": len(selected) - sum(current.values()),
        "no_reencolados": len(selected) - enqueued if write else None,
        "resultados_vinculados": outcomes(conn, tables, version, selected),
        "generados_desde_inicio": outcomes(conn, tables, version, selected, started) if started else None,
        "iniciado_en": started,
        "hasta_id": str(selected[-1]) if selected else str(since),
        "siguiente_desde_id": str(selected[-1]) if len(ids) > PAGE else None,
    }
