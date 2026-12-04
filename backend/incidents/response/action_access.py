"""Visibility and invalidation audiences for incident response actions."""

from uuid import UUID

from sqlalchemy import select

from backend.live.realtime import notify_change


def action_visibility(actions, actor):
    if actor["rol"] == "administrador":
        return ()
    return (actions.c.id_responsable == UUID(str(actor["id_usuario"])),)


def action_provenance(row, actor):
    provenance = row.procedencia or {}
    return provenance if actor["rol"] == "administrador" else {
        key: value for key, value in provenance.items() if key != "dependencias"
    }


def action_notice_visibility(tables, actor):
    actions, notices = tables["incidente_accion"], tables["incidente_aviso"]
    visibility = action_visibility(actions, actor)
    if not visibility:
        return ()
    assigned = select(actions.c.id_accion).where(*visibility)
    return (notices.c.id_accion.is_(None) | notices.c.id_accion.in_(assigned),)


def notify_response(conn, tables, sensors, incident_id, *, action_id=None, former=None):
    recipients = {str(former)} if former else set()
    action = tables.get("incidente_accion")
    if action is not None:
        query = select(action.c.id_responsable).where(
            action.c.id_incidente == incident_id, action.c.id_responsable.is_not(None)
        )
        if action_id is not None:
            query = query.where(action.c.id_accion == action_id)
        recipients.update(map(str, conn.scalars(query.distinct())))
    users = sorted(recipients)
    for start in range(0, max(1, len(users)), 100):
        notify_change(conn, sensors, "respuesta_incidentes", recipients=users[start:start + 100],
                      include_admins=start == 0)
