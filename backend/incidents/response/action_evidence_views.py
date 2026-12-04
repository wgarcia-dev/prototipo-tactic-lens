"""Read-only metadata for the response evidence picker and timeline."""

from sqlalchemy import select

from backend.incidents.response.incident_response_models import MAX_ACTION_EVENTS


def event_rows(ctx, identifiers, *, preview=False):
    if not identifiers:
        return []
    event = ctx.tables["evento"]
    columns = [event.c.id_evento, event.c.id_sesion, event.c.tipo_evento, event.c.fecha_hora]
    if preview:
        columns.append(event.c.datos_originales)
    return ctx.conn.execute(select(*columns).where(
        event.c.id_evento.in_(identifiers), event.c.id_sesion.in_(ctx.session_ids),
    ).order_by(event.c.fecha_hora.desc(), event.c.id_evento.desc())).mappings().all()


def public_event(row):
    return {"id_evento": str(row.id_evento), "id_sesion": row.id_sesion,
            "tipo_evento": row.tipo_evento, "fecha_hora": row.fecha_hora}


def description(ctx, data):
    for key in ("descripcion", "input", "message"):
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            cleaned = " ".join(ctx.safe(value).split())
            return cleaned if len(cleaned) <= 160 else cleaned[:157] + "…"
    return None


def selectable_events(ctx, action):
    existing = ctx.tables["incidente_accion_evidencia"]
    proposed = set(ctx.conn.scalars(select(existing.c.id_evento).where(
        existing.c.id_accion == action.id_accion, existing.c.tipo == "propuesta",
        existing.c.id_evento.is_not(None),
    )))
    candidates = ctx.eligible_citations([citation.id_evento for citation in ctx.evaluation.evidencias])
    items = [dict(public_event(row), propuesta_inicial=row.id_evento in proposed,
                  descripcion=description(ctx, row.datos_originales))
             for row in event_rows(ctx, [int(key) for key in candidates], preview=True)]
    return {"items": ctx.safe(items), "maximo": MAX_ACTION_EVENTS}


def history_event_ids(detail):
    items = detail.get("eventos")
    if not isinstance(items, list):
        return ()
    keys = map(str, items)
    return tuple(dict.fromkeys(int(key) for key in keys if key.isascii() and key.isdecimal()
                              and len(key) <= 19 and 0 < int(key) <= 9223372036854775807))


def history_events(ctx, rows):
    keys = {row.id_cambio: history_event_ids(row.detalle) for row in rows}
    events = {row.id_evento: public_event(row) for row in event_rows(
        ctx, {identifier for identifiers in keys.values() for identifier in identifiers},
    )}
    return {change: [events[key] for key in identifiers if key in events]
            for change, identifiers in keys.items()}
