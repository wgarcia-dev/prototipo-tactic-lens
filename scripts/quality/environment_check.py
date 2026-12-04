"""Check the frozen Windows environment and the local Sigma installation."""

from importlib.metadata import PackageNotFoundError, distribution, version
import json
from pathlib import Path

from packaging.requirements import Requirement


ROOT = Path(__file__).resolve().parents[2]
LOCK = ROOT / "requirements-portable.lock.txt"


def active_pins(path: Path):
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        requirement = Requirement(entry)
        pins = list(requirement.specifier)
        if (
            requirement.url
            or requirement.extras
            or len(pins) != 1
            or pins[0].operator != "=="
            or "*" in pins[0].version
        ):
            raise ValueError(f"Se requiere una versión exacta para {requirement.name}")
        if requirement.marker is None or requirement.marker.evaluate():
            yield requirement.name, pins[0].version


def differences(path: Path) -> list[dict[str, str | None]]:
    missing = []
    for name, expected in active_pins(path):
        try:
            actual = version(name)
        except PackageNotFoundError:
            actual = None
        if actual != expected:
            missing.append({"paquete": name, "requerida": expected, "instalada": actual})
    return missing


def sigma_is_editable_from(root: Path) -> bool:
    try:
        metadata = distribution("tacticlens-sigma").read_text("direct_url.json")
    except PackageNotFoundError:
        return False
    if not metadata:
        return False
    record = json.loads(metadata)
    expected = (root / "tacticlens-sigma-lab").resolve().as_uri()
    return record.get("dir_info", {}).get("editable") is True and record.get("url") == expected


if __name__ == "__main__":
    result = differences(LOCK)
    editable = sigma_is_editable_from(ROOT)
    print(json.dumps({"diferencias": result, "sigma_local_editable": editable}))
    raise SystemExit(bool(result) or not editable)
