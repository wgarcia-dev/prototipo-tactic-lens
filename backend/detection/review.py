"""Explicit incorporation of new evidence; never silently overwrite a verdict."""

from uuid import UUID
from datetime import datetime
from fastapi import HTTPException
from sqlalchemy import select
from backend.incidents.incidents import MAX_EVIDENCE, seal_events, publish
from backend.detection.incident_policy import Policy, assess


def pending(conn, tables, view):
    d, link = tables["sigma_deteccion"], tables["sigma_incidente"]
    acknowledged = view["detalle"].get("sigma_detecciones")
    query = (
        select(d.c.resultado)
        .join(link, link.c.id_deteccion == d.c.id_deteccion)
        .where(link.c.id_incidente == view["id_incidente"])
    )
    if acknowledged is not None:
        query = query.where(d.c.id_deteccion.not_in(acknowledged))
    else:
        moment = view["evaluado_en"]
        query = query.where(
            d.c.creado_en > (datetime.fromisoformat(moment) if isinstance(moment, str) else moment)
        )
    return list(conn.scalars(query.order_by(d.c.fecha_hora, d.c.id_deteccion).limit(101)))


def incorporate(
    conn, tables, sensors, modes, view, actor, reason, classification=None, policy=None
):
    detections = pending(conn, tables, view)
    if not detections:
        return False
    if len(detections) > 100:
        raise HTTPException(
            409,
            "Más de 100 detecciones pendientes; delimite la investigación antes de ampliar el expediente",
        )
    refs = {
        int(c["id_evento"]): UUID(c["id_analisis"]) if c["id_analisis"] else None
        for c in view["evidencias"]
    }
    for d in detections:
        for event in d["event_ids"] + d.get("related_event_ids", []):
            refs.setdefault(int(event), None)
    if len(refs) > MAX_EVIDENCE:
        raise HTTPException(409, "La incorporación supera el límite de evidencia del expediente")
    e, s, links = tables["evento"], tables["sesion"], tables["incidente_sesion"]
    scope = conn.execute(
        select(e.c.id_evento, s.c.id_sesion, s.c.id_honeypot)
        .join(s, s.c.id_sesion == e.c.id_sesion)
        .where(e.c.id_evento.in_(refs))
    ).all()
    if len(scope) != len(refs) or any(r.id_honeypot not in sensors for r in scope):
        raise HTTPException(404, "Evidencia fuera del alcance autorizado")
    sids = set(UUID(s) for s in view["alcance"]["sesiones"]) | {r.id_sesion for r in scope}
    linked = dict(
        conn.execute(
            select(links.c.id_sesion, links.c.id_incidente).where(links.c.id_sesion.in_(sids))
        ).all()
    )
    iid = UUID(str(view["id_incidente"]))
    if any(value != iid for value in linked.values()):
        raise HTTPException(
            409,
            "Hay sesiones asociadas a otro expediente; revise su relación antes de incorporar evidencia",
        )
    revision = view["revision_actual"] + 1
    for sid in sids - linked.keys():
        conn.execute(
            links.insert().values(
                id_incidente=iid,
                id_sesion=sid,
                revision_ingreso=revision,
                correlacion={"metodo": "incorporacion_sigma_revisada", "motivo": reason},
            )
        )
    citations = seal_events(conn, tables, modes, list(sids), refs)
    from backend.detection.context import context_for

    accepted = context_for(conn, tables, view)["detecciones"]
    assessment = assess(accepted + detections, policy or Policy())
    acknowledged = {d["detection_id"] for d in accepted}
    detail = {
        **view["detalle"],
        "origen": "incorporacion_sigma",
        "motivo": reason,
        "sigma": assessment,
        "sigma_detecciones": sorted(
            acknowledged
            | set(view["detalle"].get("sigma_detecciones", []))
            | {d["detection_id"] for d in detections}
        ),
        "modalidades": sorted({c["procedencia"]["modalidad"] for c in citations}),
        "evidencias_incluidas": len(citations),
        "evidencias_disponibles": len(citations),
        "decision_anterior": view["decision"],
    }
    fields = {k: view[k] for k in ("titulo", "resumen", "clasificacion")}
    fields.update(
        decision="actividad_sospechosa",
        severidad=None,
        prioridad="inmediata" if assessment["prioridad"] == 1 else "alta",
        id_actor=actor,
        detalle=detail,
    )
    if classification:
        fields["clasificacion"] = classification
    from backend.sensitive import session_redactors

    for redactor in session_redactors(conn, tables["evento"], sids).values():
        fields = redactor.payload(fields)
    publish(conn, tables, iid, revision, fields, citations, list(sids))
    return True
