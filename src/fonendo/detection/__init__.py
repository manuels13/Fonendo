"""Hallazgos a partir de la captura y el inventario, con reglas fijas."""

import json
from pathlib import Path

from fonendo.detection.audit import Audit
from fonendo.detection.errors import DetectionError
from fonendo.detection.findings import number
from fonendo.detection.rules import RULES
from fonendo.detection.writes import build_writes
from fonendo.inventory import CAPTURE_SCHEMA_VERSION
from fonendo.inventory import SCHEMA_VERSION as INVENTORY_SCHEMA_VERSION

SCHEMA_VERSION = 1

__all__ = ["DetectionError", "build", "detect"]


def build(capture: dict, inventory: dict) -> dict:
    audit = Audit(capture, inventory)
    coverage = [rule.coverage(audit) for rule in RULES]
    findings = [
        finding
        for rule, result in zip(RULES, coverage, strict=True)
        if result["state"] != "not_checked"
        for finding in rule.check(audit)
    ]
    meta = inventory["meta"]
    return {
        "meta": {
            "schema_version": SCHEMA_VERSION,
            "capture_file_name": meta["capture_file_name"],
            "capture_sha256": meta["capture_sha256"],
            # El inventario ya incluye los avisos de la captura.
            "warnings": list(meta["warnings"]),
        },
        "findings": number(findings),
        "writes": build_writes(audit),
        "coverage": coverage,
    }


def _read(source: Path, command: str, version: int, blocks: set[str]) -> dict:
    if not source.is_file():
        raise DetectionError(f"no existe el fichero '{source}'")
    invalid = f"'{source}' no es una salida válida de 'fonendo {command}'"
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
        found = document["meta"]["schema_version"]
        complete = blocks <= document.keys()
    except (ValueError, KeyError, TypeError) as error:
        raise DetectionError(invalid) from error
    if not complete:
        raise DetectionError(invalid)
    if found != version:
        raise DetectionError(
            f"'{source}' usa la versión {found} del esquema y hace falta la {version}: "
            f"vuelve a ejecutar 'fonendo {command}'"
        )
    return document


def detect(capture_path: Path, inventory_path: Path) -> dict:
    """Lee las salidas de `ingest` e `inventory`, y devuelve los hallazgos."""
    capture = _read(capture_path, "ingest", CAPTURE_SCHEMA_VERSION, {"conversations", "modbus"})
    inventory = _read(inventory_path, "inventory", INVENTORY_SCHEMA_VERSION, {"hosts", "links"})
    try:
        if capture["meta"]["sha256"] != inventory["meta"]["capture_sha256"]:
            raise DetectionError(
                f"'{capture_path}' y '{inventory_path}' vienen de capturas distintas"
            )
        return build(capture, inventory)
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise DetectionError(
            f"faltan datos en '{capture_path}' o en '{inventory_path}': vuelve a generarlos"
        ) from error
