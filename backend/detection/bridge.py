"""Attach Sigma to the versioned D1 aggregate without replacing human decisions."""

from uuid import UUID
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from backend.incidents.incidents import (
    lock_registration,
    lock_incident,
    evaluation_view,
    seal_events,
    publish,
    MAX_EVIDENCE,
)
from backend.detection.incident_policy import assess


def register(conn, tables, sensors, modes, detections, policy):
    lock_registration(conn)
    links, incident, attached = (
        tables[k] for k in ("incidente_sesion", "incidente", "sigma_incidente")
    )
    sids = sorted({UUID(s) for d in detections for s in d["session_ids"]}, key=str)
    existing = set(conn.scalars(select(links.c.id_incidente).where(links.c.id_sesion.in_(sids))))
    # Do not silently merge existing aggregates, approvals or response plans.
    if len(existing) > 1:
        if any(lock_incident(conn, tables, sensors, iid) is None for iid in existing):
            return None
        if "incidente_relacion" in tables:
            from itertools import combinations
            from backend.detection.incident_policy import digest

            relation = tables["incidente_relacion"]
            evidence = {
                "metodo": "sigma_correlacion_temporal",
                "detecciones": sorted(d["detection_id"] for d in detections),
                "eventos": sorted(
                    {
                        eid
                        for d in detections
                        for eid in d["event_ids"] + d.get("related_event_ids", [])
                    }
                ),
                "limitacion": "Relación de evidencia; no atribuye identidad ni fusiona planes o decisiones.",
            }
            for origin, destination in combinations(sorted(existing, key=str), 2):
                conn.execute(
                    insert(relation)
                    .values(
                        id_relacion=digest([str(origin), str(destination), evidence]),
                        id_origen=origin,
                        id_destino=destination,
                        evidencia=evidence,
                    )
                    .on_conflict_do_nothing()
                )
            from backend.live.realtime import notify_change

            notify_change(conn, sensors, "incidentes")
        return None
    row = lock_incident(conn, tables, sensors, next(iter(existing)), True) if existing else None
    if existing and row is None:
        return None
    prior = evaluation_view(conn, tables, row, None, supports_check=False) if row else None
    incident_id = (
        row.id_incidente
        if row
        else conn.scalar(incident.insert().returning(incident.c.id_incidente))
    )
    added = []
    for d in detections:
        if conn.scalar(
            insert(attached)
            .values(id_incidente=incident_id, id_deteccion=d["detection_id"])
            .on_conflict_do_nothing()
            .returning(attached.c.id_deteccion)
        ):
            added.append(d)
    if not added:
        return incident_id
    # Supplemental Sigma findings remain visible separately after human review.
    # Never invalidate an approved response plan or change the analyst's verdict.
    if prior and (prior["id_actor"] is not None or prior["decision"] != "actividad_sospechosa"):
        return incident_id
    revision = row.revision_actual + 1 if row else 1
    previous_sids = {UUID(s) for s in prior["alcance"]["sesiones"]} if prior else set()
    for sid in set(sids) - previous_sids:
        conn.execute(
            links.insert().values(
                id_incidente=incident_id,
                id_sesion=sid,
                revision_ingreso=revision,
                correlacion={
                    "metodo": "sigma_evidencia_temporal_v1",
                    "limitacion": "Evidencia relacionada; no atribuye identidad ni acredita ejecución.",
                },
            )
        )
    sids = sorted(set(sids) | previous_sids, key=str)
    refs = {int(eid): None for d in detections for eid in d["event_ids"]}
    refs.update({int(eid): None for d in detections for eid in d.get("related_event_ids", [])})
    if prior:
        refs.update(
            {
                int(c["id_evento"]): UUID(c["id_analisis"]) if c["id_analisis"] else None
                for c in prior["evidencias"]
            }
        )
    if len(refs) > MAX_EVIDENCE:
        # The caller's savepoint rolls back all partial links and results.
        raise ValueError("sigma_incident_evidence_limit")
    citations = seal_events(conn, tables, modes, sids, refs)
    assessment = assess(detections, policy)
    priorities = ("por_determinar", "baja", "media", "alta", "inmediata")
    proposed_priority = {1: "inmediata", 2: "alta", 3: "media", 4: "baja"}[assessment["prioridad"]]
    detail = (
        dict(prior["detalle"])
        if prior
        else {"analisis": [], "impacto_confirmado": None, "recursos_confirmados": []}
    )
    detail.update(
        origen="sigma",
        sigma=assessment,
        modalidades=sorted({c["procedencia"]["modalidad"] for c in citations}),
        sigma_detecciones=sorted(
            set(detail.get("sigma_detecciones", [])) | {d["detection_id"] for d in detections}
        ),
        evidencias_disponibles=len(refs),
        evidencias_incluidas=len(citations),
    )
    fields = (
        {
            key: prior[key]
            for key in ("decision", "severidad", "prioridad", "clasificacion", "titulo", "resumen")
        }
        if prior
        else {
            "decision": "actividad_sospechosa",
            "severidad": None,
            "prioridad": proposed_priority,
            "clasificacion": ", ".join(assessment["clasificaciones"]),
            "titulo": "Actividad Cowrie identificada por Sigma",
            "resumen": "Evidencias correlacionadas requieren evaluación humana; no acreditan compromiso organizacional.",
        }
    )
    fields["prioridad"] = max((fields["prioridad"], proposed_priority), key=priorities.index)
    fields.update(id_actor=None, detalle=detail)
    publish(conn, tables, incident_id, revision, fields, citations, sids)
    return incident_id
