"""Bounded, sealed Sigma evidence shared by D1, D2 and report exports."""

from sqlalchemy import select
from datetime import datetime


def context_for(conn, tables, view, *, event_ids=None, limit=100):
    if "sigma_incidente" not in tables:
        return {"detecciones": [], "evaluacion": view.get("detalle", {}).get("sigma")}
    d, link = tables["sigma_deteccion"], tables["sigma_incidente"]
    admitted = {str(c["id_evento"]) for c in view["evidencias"]}
    if event_ids is not None:
        admitted &= {str(e) for e in event_ids}
    query = (
        select(d.c.resultado)
        .join(link, link.c.id_deteccion == d.c.id_deteccion)
        .where(link.c.id_incidente == view["id_incidente"])
    )
    ids = view.get("detalle", {}).get("sigma_detecciones")
    if ids is not None:
        query = query.where(d.c.id_deteccion.in_(ids))
    elif view.get("evaluado_en"):
        moment = view["evaluado_en"]
        query = query.where(
            d.c.creado_en <= (datetime.fromisoformat(moment) if isinstance(moment, str) else moment)
        )
    rows = conn.scalars(query.order_by(d.c.fecha_hora.desc(), d.c.id_deteccion).limit(101)).all()
    findings = [
        {
            k: r.get(k)
            for k in (
                "detection_id",
                "rule_id",
                "title",
                "severity",
                "kind",
                "event_ids",
                "mitre",
                "modalities",
                "correlation",
                "verified_ioc",
            )
        }
        for r in rows
        if set(r["event_ids"]) <= admitted
    ]
    return {
        "detecciones": findings[:limit],
        "limite": limit,
        "hay_mas": len(findings) > limit or len(rows) > 100,
        "evaluacion": view.get("detalle", {}).get("sigma"),
        "limitacion": "Solo evidencia citada en esta evaluación; una regla no acredita ejecución ni compromiso.",
    }
