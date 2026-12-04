"""Summarize changes next to the immutable proposal versions."""


def edit_changes(previous, proposal, decisions):
    before, after = previous.propuesta["plan"], proposal["plan"]
    old = {item["clave"]: item for item in before["acciones"]}
    new = {item["clave"]: item for item in after["acciones"]}
    prior_decisions = previous.decisiones
    common = old.keys() & new.keys()
    return {
        "campos_plan": sorted(key for key in after if key != "acciones" and before.get(key) != after[key]),
        "acciones_agregadas": sorted(new.keys() - old.keys()),
        "acciones_retiradas": sorted(old.keys() - new.keys()),
        "acciones_editadas": sorted(key for key in common if old[key] != new[key]),
        "decisiones": sorted(key for key in common if _choice(prior_decisions, key, "estado", "pendiente")
                             != _choice(decisions, key, "estado", "pendiente")),
        "responsables": sorted(key for key in new if _choice(prior_decisions, key, "id_responsable")
                               != _choice(decisions, key, "id_responsable")),
    }


def _choice(values, key, field, default=None):
    return values.get(key, {}).get(field, default)
