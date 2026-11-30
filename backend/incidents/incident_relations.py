from typing import Literal
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, or_, func
from backend.api import local_only, sensor_ids
from backend.auth.store import require_admin, audit
from backend.incidents.incidents import lock_incident
from backend.incidents.incident_routes import Reason
from backend.live.realtime import notify_change

router = APIRouter(
    prefix="/api/incidentes", tags=["Relaciones de incidentes"], dependencies=[Depends(local_only)]
)


@router.get("/{id_incidente}/relaciones")
def related(id_incidente: UUID, request: Request):
    tables = request.app.state.tables
    if "incidente_relacion" not in tables:
        return {"items": []}
    with request.app.state.engine.connect() as conn:
        if not lock_incident(conn, tables, sensor_ids(), id_incidente):
            raise HTTPException(404, "Incidente no encontrado")
        table = tables["incidente_relacion"]
        rows = (
            conn.execute(
                select(table)
                .where(or_(table.c.id_origen == id_incidente, table.c.id_destino == id_incidente))
                .order_by(table.c.actualizado_en.desc())
                .limit(50)
            )
            .mappings()
            .all()
        )
        return {
            "items": [
                dict(r, otro_incidente=r.id_destino if r.id_origen == id_incidente else r.id_origen)
                for r in rows
                if lock_incident(conn, tables, sensor_ids(), r.id_origen)
                and lock_incident(conn, tables, sensor_ids(), r.id_destino)
            ]
        }


class Decision(BaseModel):
    estado: Literal["aceptada", "rechazada"]
    revision_esperada: int = Field(ge=1, strict=True)
    motivo: Reason


@router.post("/{id_incidente}/relaciones/{id_relacion}")
def review(id_incidente: UUID, id_relacion: str, body: Decision, request: Request):
    tables = request.app.state.tables
    if "incidente_relacion" not in tables:
        raise HTTPException(503, "Instale la migración 020")
    with request.app.state.engine.begin() as conn:
        _, actor = require_admin(conn, request)
        table = tables["incidente_relacion"]
        row = (
            conn.execute(select(table).where(table.c.id_relacion == id_relacion).with_for_update())
            .mappings()
            .first()
        )
        if (
            not row
            or id_incidente not in (row.id_origen, row.id_destino)
            or any(
                not lock_incident(conn, tables, sensor_ids(), iid)
                for iid in (row.id_origen, row.id_destino)
            )
        ):
            raise HTTPException(404, "Relación no encontrada")
        if row.revision != body.revision_esperada:
            raise HTTPException(409, "La relación cambió; recargue antes de revisar")
        from backend.sensitive import session_redactors

        links = tables["incidente_sesion"]
        sids = list(
            conn.scalars(
                select(links.c.id_sesion).where(
                    links.c.id_incidente.in_((row.id_origen, row.id_destino))
                )
            )
        )
        reason = body.motivo
        for redactor in session_redactors(conn, tables["evento"], sids).values():
            reason = redactor.payload(reason)
        conn.execute(
            table.update()
            .where(table.c.id_relacion == id_relacion)
            .values(
                estado=body.estado,
                motivo=reason,
                revision=row.revision + 1,
                id_actor=actor.id_usuario,
                actualizado_en=func.clock_timestamp(),
            )
        )
        audit(
            conn,
            request,
            "incidente_relacion_revisada",
            actor=actor.id_usuario,
            referencia_hash=id_relacion,
            revision=row.revision + 1,
            resultado=body.estado,
            reason=reason,
        )
        notify_change(conn, sensor_ids(), "incidentes")
    return {"estado": body.estado, "revision": row.revision + 1}
