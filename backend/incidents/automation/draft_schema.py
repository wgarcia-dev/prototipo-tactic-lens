"""Validated draft contracts and evidence scope for incident response."""

from typing import Annotated, Literal

from pydantic import Field, StringConstraints, model_validator
from pydantic_core import PydanticCustomError

from backend.incidents.response.incident_response_models import (
    Description, EventId, Model, Priority, Proposal, ShortText,
)


ActionKey = Annotated[str, StringConstraints(pattern=r"^A[1-9][0-9]?$")]
MitreCode = Annotated[str, StringConstraints(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")]
ACTION_EVENT_OUTSIDE_PLAN = "evento_fuera_del_plan"


class DraftAction(Proposal):
    clave: ActionKey
    descripcion: Description
    prioridad: Priority
    rol_sugerido: Literal["analista", "administrador", "indistinto"]
    plazo_dias: int = Field(strict=True, ge=0, le=30)
    eventos: list[EventId] = Field(min_length=1, max_length=20)
    dependencias: list[ActionKey] = Field(default_factory=list, max_length=7)
    mitre: list[MitreCode] = Field(default_factory=list, max_length=15)
    resultado_esperado: Description
    antecedente: Annotated[str, StringConstraints(max_length=36)] | None = None


class DraftPlan(Model):
    titulo: ShortText
    objetivo: Description
    resumen: Description
    alcance: Description
    estrategia: Description
    prioridad: Priority
    resultado_esperado: Description
    criterio_resolucion: Description
    criterio_cierre: Description
    eventos: list[EventId] = Field(min_length=1, max_length=40)
    acciones: list[DraftAction] = Field(min_length=1, max_length=8)

    @model_validator(mode="after")
    def validate_dependencies(self):
        preceding = set()
        descriptions = set()
        antecedents = set()
        cited_events = set(self.eventos)
        for action in self.acciones:
            signature = (action.fase, " ".join(action.medida.casefold().split()))
            if action.clave in preceding:
                raise PydanticCustomError("clave_accion_duplicada", "La clave de acción ya existe")
            if signature in descriptions:
                raise PydanticCustomError("medida_accion_duplicada", "La medida ya existe en esta fase")
            if not set(action.dependencias) <= preceding:
                raise PydanticCustomError("dependencia_no_previa", "Las dependencias deben preceder a la acción")
            if not set(action.eventos) <= cited_events:
                raise PydanticCustomError(ACTION_EVENT_OUTSIDE_PLAN, "La acción cita un evento ajeno al plan")
            if action.antecedente and action.antecedente in antecedents:
                raise PydanticCustomError("antecedente_duplicado", "El antecedente ya se usó en otra acción")
            preceding.add(action.clave)
            descriptions.add(signature)
            if action.antecedente:
                antecedents.add(action.antecedente)
        return self


class DraftResult(Model):
    plan: DraftPlan | None = None
    abstencion: (
        Annotated[str, StringConstraints(strip_whitespace=True, min_length=8, max_length=800)]
        | None
    ) = None

    @model_validator(mode="after")
    def exclusive(self):
        if bool(self.plan) == bool(self.abstencion):
            raise PydanticCustomError("resultado_no_exclusivo", "Devuelva un plan o un motivo de abstención")
        return self


def verify_plan(plan: DraftPlan, context: dict) -> None:
    admitted = {item["evento"] for item in context["evidencia"]}
    mitre = {(event, technique) for event, technique, _ in context["mitre"]}
    sigma = context.get("sigma") or {}
    for finding in sigma.get("detecciones", []):
        for tag in finding.get("mitre") or []:
            code = tag.removeprefix("attack.").upper()
            if code.startswith("T") and code[1:2].isdigit():
                mitre.update(
                    (str(event), code) for event in finding["event_ids"] if str(event) in admitted
                )
    antecedents = {item["id"]: set(item["eventos"]) for item in context["antecedentes"]}
    if not set(plan.eventos) <= admitted or any(
        any(not any((event, code) in mitre for event in item.eventos) for code in item.mitre)
        or (
            item.antecedente
            and (
                item.antecedente not in antecedents
                or not antecedents[item.antecedente] <= set(item.eventos)
            )
        )
        for item in plan.acciones
    ):
        raise ValueError(
            "Las citas, MITRE o los antecedentes no pertenecen a la evidencia verificada"
        )
