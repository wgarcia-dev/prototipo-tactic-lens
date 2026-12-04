"""Locate the exact execution and the evidence recorded in its transaction."""

from dataclasses import dataclass
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.engine import RowMapping


@dataclass(frozen=True)
class Execution:
    change: RowMapping
    evidence: list[RowMapping]

    @property
    def responsible(self):
        identifier = self.change.detalle.get("responsable")
        try:
            return UUID(identifier) if isinstance(identifier, str) else None
        except ValueError:
            return None

    @property
    def result(self):
        result = self.change.detalle.get("resultado")
        return result if isinstance(result, str) and result.strip() else None

    @property
    def trace(self):
        return {"id_cambio": str(self.change.id_cambio),
                "ids_evidencia": [str(row.id_evidencia) for row in self.evidence]}


def latest_execution(ctx, action_id):
    history = ctx.tables["incidente_respuesta_historial"]
    change = ctx.conn.execute(select(history).where(
        history.c.id_respuesta == ctx.plan.id_respuesta,
        history.c.id_accion == action_id, history.c.operacion == "ejecutar",
    ).order_by(history.c.id_cambio.desc()).limit(1)).mappings().first()
    if change is None:
        return None
    evidence = ctx.tables["incidente_accion_evidencia"]
    # Both rows use PostgreSQL now(), which is fixed for their transaction.
    rows = ctx.conn.execute(select(evidence).where(
        evidence.c.id_accion == action_id, evidence.c.tipo == "ejecucion",
        evidence.c.id_actor == change.id_actor, evidence.c.creado_en == change.creado_en,
        evidence.c.revision_evaluacion == change.revision_evaluacion,
    ).order_by(evidence.c.id_evidencia)).mappings().all()
    return Execution(change, list(rows))


def verification_evidence(ctx, action_id, citations, reference):
    execution = latest_execution(ctx, action_id)
    if execution is None or not execution.result or not execution.evidence:
        raise HTTPException(409, "La actuación necesita una ejecución documentada con evidencias para verificarse")
    original = {str(row.id_evento) for row in execution.evidence if row.id_evento is not None}
    additional = [citation for citation in citations if citation.id_evento not in original]
    clean_reference = ctx.safe(reference) if reference else None
    if clean_reference and any(row.referencia == clean_reference for row in execution.evidence):
        clean_reference = None
    return additional, clean_reference, execution.trace
