"""Project assignments across current drafts without assigning anyone implicitly."""

from collections import Counter

from sqlalchemy import and_, func, select

from backend.incidents.incident_notices import workload
from backend.incidents.incidents import scoped


def suggested(people, role, projected=None):
    projected = projected or {}
    return min((person for person in people if role in ("indistinto", person["rol"])),
               key=lambda person: (person["carga"] + projected.get(str(person["id_usuario"]), 0),
                                   person["en_curso"], person["nombre_usuario"].casefold(), str(person["id_usuario"])),
               default=None)


def pending_versions(conn, tables, sensors):
    jobs, versions, incidents, evaluations = (tables[key] for key in (
        "incidente_borrador", "incidente_borrador_version", "incidente", "incidente_evaluacion"))
    by_version = func.row_number().over(partition_by=versions.c.id_borrador, order_by=versions.c.version.desc())
    versioned = select(versions.c.id_borrador, versions.c.propuesta, versions.c.decisiones, by_version.label("orden")).subquery()
    latest = select(versioned).where(versioned.c.orden == 1).subquery()
    # Only the most recent usable draft per incident contributes projected work.
    by_incident = func.row_number().over(partition_by=jobs.c.id_incidente,
        order_by=(jobs.c.creado_en.desc(), jobs.c.id_borrador.desc()))
    current = select(jobs.c.id_borrador, jobs.c.creado_en, latest.c.propuesta, latest.c.decisiones, by_incident.label("orden"))
    current = current.select_from(jobs.join(latest, latest.c.id_borrador == jobs.c.id_borrador)
        .join(incidents, incidents.c.id_incidente == jobs.c.id_incidente)
        .join(evaluations, and_(evaluations.c.id_incidente == incidents.c.id_incidente,
                               evaluations.c.revision_evaluacion == incidents.c.revision_actual)))
    current = current.where(jobs.c.estado == "disponible", evaluations.c.decision.in_(("actividad_sospechosa", "incidente_confirmado")),
        jobs.c.evidencia_sha256 == evaluations.c.evidencia_sha256, scoped(incidents, tables, sensors))
    active = current.subquery()
    return conn.execute(select(active).where(active.c.orden == 1).order_by(active.c.creado_en, active.c.id_borrador)).all()


def allocate(people, rows, target, requested_actions=(), requested_decisions=None):
    available = {str(person["id_usuario"]): person for person in people}
    projected = Counter()
    plans = {row.id_borrador: ((row.propuesta.get("plan") or {}).get("acciones", []), row.decisiones) for row in rows}
    plans.setdefault(target, (requested_actions, requested_decisions or {}))
    for actions, decisions in plans.values():
        for action in actions:
            choice = decisions.get(action["clave"], {})
            key = choice.get("id_responsable")
            if key in available and not choice.get("id_accion") and choice.get("estado") != "rechazada":
                projected[key] += 1
    result = {}
    for identifier, (actions, decisions) in plans.items():
        for action in actions:
            choice = decisions.get(action["clave"], {})
            if choice.get("id_accion") or choice.get("estado") == "rechazada":
                continue
            person = available.get(choice.get("id_responsable"))
            if not person:
                person = suggested(people, action["rol_sugerido"], projected)
                if person:
                    projected[str(person["id_usuario"])] += 1
            if identifier == target:
                result[action["clave"]] = person
    return result


def draft_suggestions(conn, tables, sensors, target, actions, decisions):
    people = workload(conn, tables, sensors)
    choices = allocate(people, pending_versions(conn, tables, sensors), target, actions, decisions)
    return people, choices
