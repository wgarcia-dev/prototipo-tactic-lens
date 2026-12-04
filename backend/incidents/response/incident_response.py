"""Transactional response operations. The incident aggregate belongs to D1."""

from importlib import import_module
from datetime import datetime
from uuid import UUID
from zoneinfo import ZoneInfo

from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import func, null, select

from backend.auth.store import approved, audit, identity, session
from backend.incidents.response.action_access import action_provenance, action_visibility, notify_response
from backend.incidents.response.action_execution import verification_evidence
from backend.incidents.response.incident_response_models import Evaluation
from backend.incidents.incident_notices import response_notice
from backend.sensitive import session_redactors

TERMINAL = ("verificada", "rechazada", "cancelada")
PRELIMINARY_PHASES = ("investigacion", "verificacion")
TRANSITIONS = {
    "aprobar": (("propuesta",), "aprobada"),
    "rechazar": (("propuesta",), "rechazada"),
    "iniciar": (("aprobada",), "en_curso"),
    "ejecutar": (("en_curso",), "ejecutada"),
    "verificar": (("ejecutada",), "verificada"),
    "devolver": (("ejecutada",), "aprobada"),
    "cancelar": (("propuesta", "aprobada", "en_curso", "ejecutada"), "cancelada"),
}


def evaluation_for_response(conn, actor, id_incidente, revision=None, *, lock=False):
    module = "backend.incidents.incidents"
    try:
        service = import_module(module)
    except ModuleNotFoundError as exc:
        if exc.name != module:
            raise
        service = None
    lookup = getattr(service, "get_incident_for_response", None)
    if lookup is None:
        raise HTTPException(
            503, "La integración con la evaluación de incidentes aún no está disponible"
        )
    value = lookup(conn, actor, id_incidente, revision=revision, lock=lock)
    if value is None:
        raise HTTPException(404, "Incidente no encontrado")
    return value


def require_admin(actor):
    if actor["rol"] != "administrador":
        raise HTTPException(403, "Esta operación requiere un administrador de seguridad")


def eligible_actor(conn, request):
    _, actor = session(conn, request, {"completa"}, lock=False)
    return {"id_usuario": str(actor.id_usuario), "rol": actor.rol}


def eligible_assignee(conn, request, id_usuario):
    user = identity(conn, request, id_usuario, lock=True) if id_usuario else None
    if not approved(user):
        raise HTTPException(422, "Seleccione un responsable activo y aprobado")


class ResponseContext:
    def __init__(self, conn, request, actor, id_incidente, *, lock=False):
        from backend.api import sensor_ids

        self.conn, self.request, self.actor = conn, request, actor
        self.actor_id = UUID(str(actor["id_usuario"]))
        self.tables = request.app.state.tables
        self.id_incidente = id_incidente
        self.evaluation = self.read_evaluation(lock=lock)
        self.session_ids = set(self.evaluation.alcance.sesiones)
        plan = self.tables["incidente_respuesta"]
        query = select(plan).where(plan.c.id_incidente == id_incidente)
        self.plan = conn.execute(query.with_for_update() if lock else query).mappings().first()
        if self.plan:
            history = self.tables["incidente_respuesta_historial"]
            revisions = set(
                conn.scalars(
                    select(history.c.revision_evaluacion)
                    .where(history.c.id_respuesta == self.plan.id_respuesta)
                    .distinct()
                )
            )
            for revision in (revisions | {self.plan.revision_plan}) - {self.revision}:
                self.session_ids.update(self.read_evaluation(revision).alcance.sesiones)
        sessions = self.tables["sesion"]
        scope = dict(
            conn.execute(
                select(sessions.c.id_sesion, sessions.c.id_honeypot).where(
                    sessions.c.id_sesion.in_(self.session_ids)
                )
            ).all()
        )
        if scope.keys() != self.session_ids or not set(scope.values()) <= set(sensor_ids()):
            raise HTTPException(404, "Incidente no encontrado")
        self.sensors = set(scope.values())
        self._redactors = None

    def read_evaluation(self, revision=None, *, lock=False):
        try:
            value = Evaluation.model_validate(
                evaluation_for_response(
                    self.conn, self.actor, self.id_incidente, revision=revision, lock=lock
                )
            )
        except ValidationError:
            raise HTTPException(503, "Contrato de evaluación de incidentes incompatible") from None
        if value.id_incidente != self.id_incidente or (
            revision is not None and value.revision_evaluacion != revision
        ):
            raise HTTPException(503, "Revisión de incidente incompatible")
        return value

    def safe(self, value):
        if self._redactors is None:
            self._redactors = session_redactors(self.conn, self.tables["evento"], self.session_ids)
        for redactor in self._redactors.values():
            value = redactor.payload(value)
        return value

    @property
    def revision(self):
        return self.evaluation.revision_evaluacion

    @property
    def eligible(self):
        return (
            self.evaluation.decision == "incidente_confirmado"
            and self.evaluation.evidencia_verificable
            and bool(self.evaluation.evidencias)
        )

    @property
    def preliminary_plan(self):
        return bool(self.plan and (self.plan.get("detalle_plan") or {}).get("investigacion_preliminar"))

    @property
    def preliminary_eligible(self):
        return (
            self.evaluation.decision == "actividad_sospechosa"
            and self.evaluation.evidencia_verificable
            and bool(self.evaluation.evidencias)
            and (self.plan is None or self.preliminary_plan)
        )

    def phase_allowed(self, phase):
        return self.eligible or (self.preliminary_eligible and phase in PRELIMINARY_PHASES)

    def restricted_action(self, phase):
        return (
            self.preliminary_plan or self.evaluation.decision == "actividad_sospechosa"
        ) and not (self.preliminary_plan and self.preliminary_eligible and phase in PRELIMINARY_PHASES)

    def header(self):
        current_scope = self.preliminary_eligible if self.preliminary_plan else self.eligible
        return {
            "id_incidente": self.id_incidente,
            "id_respuesta": self.plan.id_respuesta if self.plan else None,
            "estado": self.plan.estado if self.plan else "sin_respuesta",
            "revision_respuesta": self.plan.revision_respuesta if self.plan else None,
            "revision_plan": self.plan.revision_plan if self.plan else None,
            "revision_evaluacion_actual": self.revision,
            "desactualizada": bool(
                self.plan and (self.plan.revision_plan != self.revision or not current_scope)
            ),
        }

    def view(self):
        draft = None
        if self.eligible and self.plan is None:
            scope = self.evaluation.alcance
            resources = ", ".join(scope.recursos_confirmados)[:1400]
            draft = {
                "objetivo": "Verificar el alcance de la actividad documentada y sus consecuencias.",
                "alcance": (
                    "Recursos corroborados en la evaluación: " + resources
                    if resources
                    else f"Evidencia de {len(set(scope.sesiones))} sesiones. Impacto externo por corroborar."
                ),
                "criterio_cierre": "Documentar los resultados verificados, las actuaciones y los riesgos pendientes.",
                "eventos": [item.id_evento for item in self.evaluation.evidencias[:20]],
            }
        return self.safe(
            {
                **(dict(self.plan) if self.plan else {}),
                **self.header(),
                "borrador": draft,
                "automatizacion_disponible": "incidente_borrador" in self.tables,
                "progreso": response_progress(self),
                "elegible": self.eligible,
                "investigacion_preliminar": self.preliminary_plan or (
                    self.plan is None and self.preliminary_eligible
                ),
                "fases_preliminares_aprobables": PRELIMINARY_PHASES if self.preliminary_eligible else (),
                "evaluacion": self.evaluation.model_dump(mode="json"),
            }
        )

    def has_plan(self):
        if self.plan is None:
            raise HTTPException(404, "Respuesta no iniciada")

    def conflict(self, message, action=None):
        detail = {"mensaje": message, **self.header(), "id_incidente": str(self.id_incidente)}
        if self.plan:
            detail["id_respuesta"] = str(self.plan.id_respuesta)
        if action:
            detail["revision_accion"] = action.revision_accion
        raise HTTPException(409, detail)

    def check(self, body, action=None, *, current=True, allow_stale_plan=False, allow_preliminary=False):
        self.has_plan()
        revision = action.revision_accion if action else self.plan.revision_respuesta
        if body.revision_evaluacion != self.revision or body.revision_esperada != revision:
            self.conflict("La revisión cambió. Actualice antes de guardar.", action)
        eligible = self.eligible or (allow_preliminary and self.preliminary_eligible)
        if current and (not eligible or (not allow_stale_plan and self.plan.revision_plan != self.revision)):
            self.conflict("Se requiere una evaluación que autorice la operación y un plan actualizado.", action)

    def eligible_citations(self, event_ids, evaluation=None):
        evaluation = evaluation or self.evaluation
        wanted = set(event_ids)
        candidates = {c.id_evento: c for c in evaluation.evidencias if c.id_evento in wanted}
        if not candidates:
            return {}
        event, analysis = (self.tables[name] for name in ("evento", "analisis_llm"))
        stored = dict(
            self.conn.execute(
                select(event.c.id_evento, event.c.id_sesion).where(
                    event.c.id_evento.in_([int(i) for i in candidates])
                )
            ).all()
        )
        bindings = {c.id_analisis for c in candidates.values() if c.id_analisis}
        histories = (
            dict(
                self.conn.execute(
                    select(analysis.c.id_analisis, analysis.c.id_sesion).where(
                        analysis.c.id_analisis.in_(bindings)
                    )
                ).all()
            )
            if bindings
            else {}
        )
        scope = self.session_ids.intersection(evaluation.alcance.sesiones)
        return {key: citation for key, citation in candidates.items()
                if citation.id_sesion in scope and stored.get(int(key)) == citation.id_sesion
                and (citation.id_analisis is None or histories.get(citation.id_analisis) == citation.id_sesion)}

    def citations(self, event_ids, evaluation=None):
        if not event_ids:
            return []
        candidates = self.eligible_citations(event_ids, evaluation)
        if candidates.keys() != set(event_ids):
            raise HTTPException(422, "Las citas deben pertenecer a la evaluación y a su sesión")
        return [candidates[key] for key in dict.fromkeys(event_ids)]

    def change_plan(self, **values):
        plan = self.tables["incidente_respuesta"]
        self.plan = (
            self.conn.execute(
                plan.update()
                .where(plan.c.id_respuesta == self.plan.id_respuesta)
                .values(
                    **values,
                    revision_respuesta=plan.c.revision_respuesta + 1,
                    actualizado_en=func.clock_timestamp(),
                )
                .returning(plan)
            )
            .mappings()
            .one()
        )

    def record(self, operation, reason, detail=None, action_id=None, *, advance=True, former=None):
        if advance:
            self.change_plan()
        history = self.tables["incidente_respuesta_historial"]
        self.conn.execute(
            history.insert().values(
                id_respuesta=self.plan.id_respuesta,
                id_incidente=self.id_incidente,
                id_accion=action_id,
                revision_evaluacion=self.revision,
                revision_respuesta=self.plan.revision_respuesta,
                id_actor=self.actor_id,
                operacion=operation,
                motivo=self.safe(reason),
                detalle=self.safe(detail or {}),
            )
        )
        audit(
            self.conn,
            self.request,
            "respuesta_incidente_" + operation,
            actor=self.actor_id,
            reason=str(action_id or self.id_incidente),
            revision=self.plan.revision_respuesta,
        )
        notify_response(self.conn, self.tables, self.sensors, self.id_incidente,
                        action_id=action_id, former=former)

    def visible_action_ids(self):
        actions = self.tables["incidente_accion"]
        return select(actions.c.id_accion).where(
            actions.c.id_respuesta == self.plan.id_respuesta,
            *action_visibility(actions, self.actor),
        )

    def action(self, action_id):
        self.has_plan()
        actions = self.tables["incidente_accion"]
        row = (
            self.conn.execute(
                select(actions).where(
                    actions.c.id_respuesta == self.plan.id_respuesta,
                    actions.c.id_accion == action_id,
                    *action_visibility(actions, self.actor),
                )
            )
            .mappings()
            .first()
        )
        if row is None:
            raise HTTPException(404, "Acción no encontrada")
        return row

    def dependencies_verified(self, row):
        predecessors = {UUID(value) for value in (row.procedencia or {}).get("dependencias", [])}
        if not predecessors:
            return True
        actions = self.tables["incidente_accion"]
        verified = self.conn.scalars(select(actions.c.id_accion).where(
            actions.c.id_respuesta == self.plan.id_respuesta,
            actions.c.id_accion.in_(predecessors), actions.c.estado == "verificada",
        ))
        return set(verified) == predecessors

    def add_evidence(self, action_id, kind, citations, reference=None):
        evidence = self.tables["incidente_accion_evidencia"]
        values = [
            {
                "id_evento": int(c.id_evento),
                "id_sesion": c.id_sesion,
                "id_analisis": c.id_analisis,
                "referencia": None,
            }
            for c in citations
        ]
        if reference:
            values.append(
                {
                    "id_evento": None,
                    "id_sesion": None,
                    "id_analisis": None,
                    "referencia": self.safe(reference),
                }
            )
        if values:
            common = dict(
                id_accion=action_id,
                id_incidente=self.id_incidente,
                id_respuesta=self.plan.id_respuesta,
                revision_evaluacion=self.revision,
                tipo=kind,
                id_actor=self.actor_id,
            )
            self.conn.execute(evidence.insert(), [{**row, **common} for row in values])


def plan_fields(ctx, body):
    if body.id_responsable:
        eligible_assignee(ctx.conn, ctx.request, body.id_responsable)
    fields = body.model_dump(
        include={"objetivo", "alcance", "criterio_cierre", "fases_no_aplicables"}
    )
    return {
        **ctx.safe(fields),
        "id_responsable": body.id_responsable,
        "revision_plan": ctx.revision,
    }


def open_plan(ctx, body, *, preliminary=False):
    require_admin(ctx.actor)
    eligible = ctx.preliminary_eligible if preliminary else ctx.eligible
    if ctx.plan or not eligible or body.revision_evaluacion != ctx.revision:
        ctx.conflict("La respuesta ya existe o la evaluación no es elegible.")
    plan = ctx.tables["incidente_respuesta"]
    fields = plan_fields(ctx, body)
    if preliminary:
        fields["detalle_plan"] = {"investigacion_preliminar": True}
    ctx.plan = (
        ctx.conn.execute(
            plan.insert()
            .values(id_incidente=ctx.id_incidente, **fields)
            .returning(plan)
        )
        .mappings()
        .one()
    )
    reason = "Apertura de la investigación preliminar" if preliminary else "Apertura del plan de respuesta"
    ctx.record("apertura", reason, advance=False)
    return ctx.view()


def today_local():
    return datetime.now(ZoneInfo("America/Guayaquil")).date()


def response_progress(ctx):
    incident = ctx.tables.get("incidente")
    created = (
        ctx.conn.scalar(
            select(incident.c.creado_en).where(incident.c.id_incidente == ctx.id_incidente)
        )
        if incident is not None
        else None
    )
    age = max(0, int((datetime.now(created.tzinfo) - created).total_seconds())) if created else None
    if not ctx.plan:
        return {"segundos_desde_identificacion": age}
    action = ctx.tables["incidente_accion"]
    due = (action.c.vence_en < today_local()) & action.c.estado.in_(("aprobada", "en_curso"))
    rows = ctx.conn.execute(
        select(action.c.estado, func.count(), func.count().filter(due))
        .where(action.c.id_respuesta == ctx.plan.id_respuesta, *action_visibility(action, ctx.actor))
        .group_by(action.c.estado)
    ).all()
    counts = {state: count for state, count, _ in rows}
    total = sum(counts.values())
    finished = sum(counts.get(state, 0) for state in TERMINAL)
    current = (ctx.actor["rol"] == "administrador" and ctx.eligible and not ctx.preliminary_plan
               and not ctx.header()["desactualizada"])
    return {
        "total": total,
        "estados": counts,
        "vencidas": sum(n for _, _, n in rows),
        "porcentaje_finalizado": round(100 * finished / total) if total else 0,
        "segundos_desde_identificacion": age,
        "listo_resolver": current and ctx.plan.estado == "en_respuesta" and finished == total,
        "listo_cerrar": current and ctx.plan.estado == "resuelto" and bool(ctx.plan.resolucion),
    }


def legacy_provenance(conn, tables, identifier: UUID) -> dict:
    safeguards = tables["salvaguarda"]
    source = conn.execute(
        select(safeguards.c.estado, safeguards.c.id_responsable)
        .where(safeguards.c.id_salvaguarda == identifier)
    ).one_or_none()
    if source is None:
        raise HTTPException(422, "La salvaguarda histórica ya no está disponible")
    return {
        "estado_anterior": source.estado,
        "responsable_anterior": str(source.id_responsable) if source.id_responsable else None,
    }


def add_action(
    ctx, proposal, reason, *, origin="manual", key=None, provenance=None, reference=None
):
    if ctx.preliminary_plan and not (ctx.preliminary_eligible and proposal.fase in PRELIMINARY_PHASES):
        ctx.conflict("La investigación preliminar solo admite actuaciones de investigación y verificación")
    citations = ctx.citations(proposal.eventos)
    if not citations and not reference:
        raise HTTPException(422, "Documente al menos una cita o una referencia verificable")
    if proposal.fase in ctx.plan.fases_no_aplicables:
        raise HTTPException(422, "La fase está marcada como no aplicable en el plan")
    actions = ctx.tables["incidente_accion"]
    if "prioridad" not in actions.c and proposal.fase in {"investigacion", "mitigacion"}:
        raise HTTPException(422, "Esta fase requiere la migración 018")
    if key:
        previous = (
            ctx.conn.execute(
                select(actions).where(
                    actions.c.id_respuesta == ctx.plan.id_respuesta, actions.c.clave_origen == key
                )
            )
            .mappings()
            .first()
        )
        if previous:
            return previous
    fields = proposal.model_dump(
        include={"fase", "medida", "objetivo", "justificacion", "criterio_verificacion"}
    )
    if "prioridad" in actions.c:
        fields["prioridad"] = getattr(proposal, "prioridad", "media")
    action = (
        ctx.conn.execute(
            actions.insert()
            .values(
                **ctx.safe(fields),
                origen=origin,
                clave_origen=key,
                procedencia=ctx.safe(provenance or {}),
                id_respuesta=ctx.plan.id_respuesta,
                id_incidente=ctx.id_incidente,
                revision_origen=ctx.revision,
                revision_validada=ctx.revision,
                creado_por=ctx.actor_id,
            )
            .returning(actions)
        )
        .mappings()
        .one()
    )
    ctx.add_evidence(action.id_accion, "propuesta", citations, reference)
    ctx.record(
        "propuesta", reason, {"origen": origin, "eventos": proposal.eventos}, action.id_accion
    )
    return action


def active_plan(ctx):
    if ctx.plan.estado != "en_respuesta":
        ctx.conflict("La respuesta debe estar en curso para modificar sus acciones")


def update_action(ctx, row, **values):
    actions = ctx.tables["incidente_accion"]
    return (
        ctx.conn.execute(
            actions.update()
            .where(actions.c.id_accion == row.id_accion)
            .values(
                **values,
                revision_accion=actions.c.revision_accion + 1,
                actualizado_en=func.clock_timestamp(),
            )
            .returning(actions)
        )
        .mappings()
        .one()
    )


def wip_available(conn, tables, *, lock=True):
    config, actions = (tables[name] for name in ("tablero", "incidente_accion"))
    query = select(config).where(config.c.codigo == "respuesta")
    wip = conn.execute(query.with_for_update() if lock else query).mappings().one()
    return (
        not wip.wip_activo
        or conn.scalar(
            select(func.count()).select_from(actions).where(actions.c.estado == "en_curso")
        )
        < wip.limite_wip
    )


def action_transition(ctx, row, body):
    operation = body.operacion
    if operation not in {"iniciar", "avanzar", "ejecutar"}:
        require_admin(ctx.actor)
    elif ctx.actor["rol"] != "administrador" and row.id_responsable != ctx.actor_id:
        raise HTTPException(403, "Solo el responsable puede documentar la ejecución")
    if operation != "cancelar" and ctx.restricted_action(row.fase):
        ctx.conflict("La evaluación vigente no autoriza esta fase de actuación", row)
    require_current = operation != "cancelar" and (
        ctx.preliminary_plan or operation not in {"avanzar", "ejecutar"}
    )
    ctx.check(body, row, current=require_current, allow_preliminary=ctx.preliminary_plan)
    active_plan(ctx)
    if row.estado in TERMINAL:
        ctx.conflict("La acción ya está finalizada", row)
    if (
        require_current
        and row.revision_validada != ctx.revision
    ):
        ctx.conflict("Ratifica la acción en el plan actualizado", row)
    prior = row.estado
    values = {}
    if operation in TRANSITIONS:
        permitted, state = TRANSITIONS[operation]
        if prior not in permitted:
            ctx.conflict("Transición de acción no permitida", row)
        values["estado"] = state
    if operation == "asignar":
        if prior == "ejecutada":
            ctx.conflict("La acción está pendiente de verificación", row)
        eligible_assignee(ctx.conn, ctx.request, body.id_responsable)
        if row.id_responsable and row.id_responsable != body.id_responsable and not body.motivo:
            raise HTTPException(422, "Indique la justificación de la reasignación")
        values.update(id_responsable=body.id_responsable, vence_en=body.vence_en)
    if operation == "avanzar" and prior != "en_curso":
        ctx.conflict("La acción debe estar en curso", row)
    if operation == "iniciar":
        eligible_assignee(ctx.conn, ctx.request, row.id_responsable)
        if not ctx.dependencies_verified(row):
            ctx.conflict("Verifique las acciones predecesoras antes de iniciar", row)
        if not wip_available(ctx.conn, ctx.tables):
            ctx.conflict("Se alcanzó el límite WIP", row)
    citations = ctx.citations(body.eventos)
    reference = body.referencia
    verification = {}
    if operation == "verificar":
        citations, reference, trace = verification_evidence(ctx, row.id_accion, citations, reference)
        verification["ejecucion_verificada"] = trace
    kind = {
        "ejecutar": "ejecucion",
        "verificar": "verificacion",
        "devolver": "verificacion",
        "cancelar": "cancelacion",
    }.get(operation, "avance")
    ctx.add_evidence(row.id_accion, kind, citations, reference)
    updated = update_action(ctx, row, **values)
    ctx.record(
        operation,
        body.motivo or {
            "iniciar": "Inicio de actuación", "avanzar": "Avance registrado",
            "ejecutar": "Ejecución documentada", "verificar": "Verificación registrada",
            "aprobar": "Actuación aprobada",
            "asignar": "Asignación actualizada",
        }.get(operation),
        {
            "estado_anterior": prior,
            "estado": updated.estado,
            "resultado": body.resultado,
            "eventos": [citation.id_evento for citation in citations] if verification else body.eventos,
            "referencia": reference,
            "responsable_anterior": str(row.id_responsable) if row.id_responsable else None,
            "responsable": str(updated.id_responsable) if updated.id_responsable else None,
            **verification,
        },
        updated.id_accion,
        former=row.id_responsable if operation == "asignar" else None,
    )
    response_notice(ctx, operation, updated, row)
    return ctx.safe({**updated, "procedencia": action_provenance(updated, ctx.actor)})


def review_plan(ctx, body):
    require_admin(ctx.actor)
    ctx.check(body, allow_stale_plan=True, allow_preliminary=ctx.preliminary_plan)
    active_plan(ctx)
    actions, evidence = (
        ctx.tables[name] for name in ("incidente_accion", "incidente_accion_evidencia")
    )
    pending = {
        row.id_accion: row
        for row in ctx.conn.execute(
            select(actions).where(
                actions.c.id_respuesta == ctx.plan.id_respuesta, actions.c.estado.not_in(TERMINAL)
            )
        ).mappings()
    }
    carry, cancel = set(body.ratificar), set(body.cancelar)
    if carry & cancel or carry | cancel != pending.keys():
        raise HTTPException(422, "Decida la ratificación o cancelación de cada acción pendiente")
    previous = ctx.plan
    fields = plan_fields(ctx, body)
    if ctx.preliminary_plan and ctx.eligible:
        detail = dict(previous.detalle_plan)
        detail.pop("investigacion_preliminar", None)
        fields["detalle_plan"] = detail
    ctx.change_plan(**fields)
    for action_id, row in pending.items():
        if action_id in cancel:
            if row.estado in {"en_curso", "ejecutada"}:
                raise HTTPException(422, "Cancele las acciones iniciadas documentando su resultado")
            updated = update_action(ctx, row, estado="cancelada")
        else:
            if not ctx.phase_allowed(row.fase):
                ctx.conflict("La evaluación vigente no autoriza ratificar esta fase", row)
            if row.fase in ctx.plan.fases_no_aplicables:
                raise HTTPException(422, "Una acción ratificada pertenece a una fase no aplicable")
            original = list(
                ctx.conn.scalars(
                    select(evidence.c.id_evento).where(
                        evidence.c.id_accion == action_id,
                        evidence.c.tipo == "propuesta",
                        evidence.c.id_evento.is_not(None),
                    )
                )
            )
            ctx.add_evidence(action_id, "ratificacion", ctx.citations([str(i) for i in original]))
            updated = update_action(ctx, row, revision_validada=ctx.revision)
        ctx.record(
            "ratificacion" if action_id in carry else "cancelar",
            body.motivo,
            {"estado_anterior": row.estado, "estado": updated.estado},
            action_id,
            advance=False,
        )
    before = {
        name: previous[name]
        for name in (
            "revision_plan",
            "objetivo",
            "alcance",
            "criterio_cierre",
            "fases_no_aplicables",
        )
    }
    ctx.record("revision_plan", body.motivo, {"anterior": before}, advance=False)
    return ctx.view()


def transition_plan(ctx, body):
    require_admin(ctx.actor)
    op = body.operacion
    if ctx.preliminary_plan and op != "cancelar":
        ctx.conflict("Reevalúe el expediente antes de resolver, cerrar o reabrir una investigación preliminar")
    ctx.check(body, current=op != "cancelar", allow_stale_plan=op == "reabrir")
    prior = ctx.plan.estado
    allowed, target = {
        "resolver": (("en_respuesta",), "resuelto"),
        "cerrar": (("resuelto",), "cerrado"),
        "cancelar": (("en_respuesta", "resuelto"), "cancelado"),
        "reabrir": (("resuelto", "cerrado", "cancelado"), "en_respuesta"),
    }[op]
    if prior not in allowed:
        ctx.conflict("Transición de respuesta no permitida")
    actions = ctx.tables["incidente_accion"]
    states = set(
        ctx.conn.scalars(
            select(actions.c.estado).where(actions.c.id_respuesta == ctx.plan.id_respuesta)
        )
    )
    if op in {"resolver", "cancelar"} and states.difference(TERMINAL):
        ctx.conflict("Verifique, rechace o cancele todas las acciones pendientes")
    values = {"estado": target}
    prior_resolution = ctx.plan.resolucion
    if op == "resolver":
        verified = ctx.conn.scalar(
            select(actions.c.id_accion)
            .where(
                actions.c.id_respuesta == ctx.plan.id_respuesta,
                actions.c.estado == "verificada",
                actions.c.revision_validada == ctx.revision,
            )
            .limit(1)
        )
        if not (body.resultado and body.riesgos_pendientes and body.referencia) or (
            not verified and not body.sin_acciones
        ):
            raise HTTPException(
                422,
                "Registre la comprobación, referencia, riesgos y justificación si no hubo acciones verificadas",
            )
        values["resolucion"] = ctx.safe(
            body.model_dump(
                include={"resultado", "riesgos_pendientes", "referencia", "sin_acciones"}
            )
        )
    elif op == "cerrar" and not (prior_resolution and body.resultado and body.referencia):
        raise HTTPException(422, "Documente el cumplimiento del criterio de cierre y su evidencia")
    elif op == "cancelar" and (ctx.eligible or ctx.preliminary_eligible):
        ctx.conflict("La cancelación requiere pérdida de elegibilidad")
    elif op == "reabrir":
        if states.difference(TERMINAL):
            ctx.conflict("Regularice las acciones pendientes antes de reabrir")
        values.update(revision_plan=ctx.revision, resolucion=null())
    ctx.change_plan(**values)
    ctx.record(
        op,
        body.motivo,
        {
            "estado_anterior": prior,
            "estado": target,
            "resolucion_anterior": prior_resolution,
            "resultado": body.resultado,
            "referencia": body.referencia,
        },
        advance=False,
    )
    response_notice(ctx, op)
    return ctx.view()
