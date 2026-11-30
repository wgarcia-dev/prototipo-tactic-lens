"""Authenticated Sigma queries and bounded, audited historical replay."""

import os
from typing import Annotated, Literal
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import select, exists, func, or_
from sqlalchemy.dialects.postgresql import insert

from backend.api import local_only, sensor_ids
from backend.auth.store import audit, require_admin
from backend.incidents.incidents import lock_incident
from backend.detection.incident_policy import digest

router = APIRouter(prefix="/api/sigma", tags=["Sigma"], dependencies=[Depends(local_only)])
Level = Literal["informational", "low", "medium", "high", "critical"]


def tables_from(request):
    tables = request.app.state.tables
    if "sigma_deteccion" not in tables:
        raise HTTPException(503, "Instale la migración 019 para consultar Sigma")
    return tables


def visible(tables):
    d, e, v, s = (tables[k] for k in ("sigma_deteccion", "sigma_evidencia", "evento", "sesion"))
    source = e.join(v, v.c.id_evento == e.c.id_evento).join(s, s.c.id_sesion == v.c.id_sesion)
    return ~exists(
        select(1)
        .select_from(source)
        .where(e.c.id_deteccion == d.c.id_deteccion, s.c.id_honeypot.not_in(sensor_ids()))
    )


@router.get("/detecciones")
def browse(
    request: Request,
    pagina: Annotated[int, Query(ge=1, le=10000)] = 1,
    severidad: Level | None = None,
    solo_alertas: bool = False,
    id_incidente: UUID | None = None,
    id_sesion: UUID | None = None,
) -> dict:
    tables = tables_from(request)
    d, a = tables["sigma_deteccion"], tables["sigma_alerta"]
    query = (
        select(d.c.resultado, a.c.id_alerta)
        .outerjoin(
            a,
            or_(
                a.c.id_alerta == d.c.resultado["alert_group_id"].astext,
                a.c.id_deteccion == d.c.id_deteccion,
            ),
        )
        .where(visible(tables))
    )
    if severidad:
        query = query.where(d.c.severidad == severidad)
    if solo_alertas:
        query = query.where(a.c.id_alerta.is_not(None))
    if id_sesion:
        e, v = tables["sigma_evidencia"], tables["evento"]
        query = query.where(
            exists(
                select(1)
                .select_from(e.join(v, v.c.id_evento == e.c.id_evento))
                .where(e.c.id_deteccion == d.c.id_deteccion, v.c.id_sesion == id_sesion)
            )
        )
    with request.app.state.engine.connect() as conn:
        if id_incidente:
            if not lock_incident(conn, tables, sensor_ids(), id_incidente):
                raise HTTPException(404, "Incidente no encontrado")
            link = tables["sigma_incidente"]
            query = query.where(
                exists(
                    select(1).where(
                        link.c.id_incidente == id_incidente, link.c.id_deteccion == d.c.id_deteccion
                    )
                )
            )
        rows = conn.execute(
            query.order_by(d.c.fecha_hora.desc(), d.c.id_deteccion)
            .offset((pagina - 1) * 50)
            .limit(51)
        ).all()
    return {
        "items": [{**r.resultado, "id_alerta": r.id_alerta} for r in rows[:50]],
        "hay_mas": len(rows) > 50,
    }


@router.get("/estado")
def status(request: Request) -> dict:
    tables = tables_from(request)
    j, v, s, d, a = (
        tables[k] for k in ("sigma_trabajo", "evento", "sesion", "sigma_deteccion", "sigma_alerta")
    )
    with request.app.state.engine.connect() as conn:
        jobs = conn.execute(
            select(j.c.estado, func.count().label("total"))
            .join(v, v.c.id_evento == j.c.id_evento)
            .join(s, s.c.id_sesion == v.c.id_sesion)
            .where(s.c.id_honeypot.in_(sensor_ids()))
            .group_by(j.c.estado)
        ).all()
        levels = conn.execute(
            select(d.c.severidad, func.count().label("total"))
            .where(visible(tables))
            .group_by(d.c.severidad)
        ).all()
        alerts = conn.scalar(
            select(func.count())
            .select_from(a.join(d, d.c.id_deteccion == a.c.id_deteccion))
            .where(visible(tables))
        )
    return {
        "habilitado": os.getenv("SIGMA_ENABLED", "false").lower() == "true",
        "error": getattr(request.app.state, "sigma_error", None),
        "version": getattr(getattr(request.app.state, "sigma_rules", None), "version", None),
        "trabajos": {r.estado: r.total for r in jobs},
        "severidades": {r.severidad: r.total for r in levels},
        "alertas": alerts,
    }


class Replay(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id_sesion: UUID
    motivo: Annotated[str, StringConstraints(strip_whitespace=True, min_length=12, max_length=1000)]
    desde_id: Annotated[int, Field(ge=0, le=9223372036854775807)] = 0


@router.post("/reprocesar", status_code=202)
def replay(request: Request, payload: Replay) -> dict:
    tables = tables_from(request)
    compiled = getattr(request.app.state, "sigma_rules", None)
    if not compiled or os.getenv("SIGMA_ENABLED", "false").lower() != "true":
        raise HTTPException(409, "Active Sigma y reinicie el servicio antes de reprocesar")
    j, v, s = (tables[k] for k in ("sigma_trabajo", "evento", "sesion"))
    with request.app.state.engine.begin() as conn:
        _, user = require_admin(conn, request)
        if not conn.scalar(
            select(s.c.id_sesion).where(
                s.c.id_sesion == payload.id_sesion, s.c.id_honeypot.in_(sensor_ids())
            )
        ):
            raise HTTPException(404, "Sesión no encontrada")
        ids = list(
            conn.scalars(
                select(v.c.id_evento)
                .where(v.c.id_sesion == payload.id_sesion, v.c.id_evento > payload.desde_id)
                .order_by(v.c.id_evento)
                .limit(501)
            )
        )
        for eid in ids[:500]:
            conn.execute(
                insert(j)
                .values(version=compiled.version, id_evento=eid, estado="pendiente")
                .on_conflict_do_update(
                    index_elements=[j.c.version, j.c.id_evento],
                    set_={"estado": "pendiente", "intentos": 0, "error_codigo": None},
                    where=j.c.estado.in_(("omitido", "error")),
                )
            )
        audit(
            conn,
            request,
            "sigma_reprocesamiento",
            actor=user.id_usuario,
            referencia_hash=digest(
                [str(payload.id_sesion), compiled.version, ids[:500], payload.motivo]
            ),
            resultado="encolado",
        )
    return {
        "seleccionados": min(len(ids), 500),
        "siguiente_desde_id": str(ids[499]) if len(ids) > 500 else None,
        "version": compiled.version,
    }
