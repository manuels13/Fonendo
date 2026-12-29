"""Qué significa cada hallazgo y qué medidas lo frenan."""

from collections.abc import Callable
from pathlib import Path

from fonendo.detection import SCHEMA_VERSION as DETECTION_SCHEMA_VERSION
from fonendo.documents import DocumentError, read
from fonendo.inventory import SCHEMA_VERSION as INVENTORY_SCHEMA_VERSION
from fonendo.knowledge import cve
from fonendo.knowledge.request import SERVER, build_request
from fonendo.knowledge.tables import attack, measures_for

SCHEMA_VERSION = 1

__all__ = ["build", "explain", "prepare"]


def _technique(number: str) -> dict:
    found = attack()["techniques"][number]
    return {"id": number, "name": found["name"], "url": found["url"]}


def build(detection: dict, inventory: dict, found: dict | None = None) -> dict:
    """`found` es lo que devuelve la búsqueda de CVE, o None si no se pidió."""
    findings, used = [], {}
    for item in detection["findings"]:
        measures = measures_for(item["rule"], item["techniques"])
        used |= {measure["id"]: measure for measure in measures}
        findings.append(
            item
            | {
                "techniques": [_technique(number) for number in item["techniques"]],
                "measures": [
                    {key: measure[key] for key in ("id", "name", "source", "advice")}
                    for measure in measures
                ],
            }
        )
    meta = detection["meta"]
    return {
        "meta": {
            "schema_version": SCHEMA_VERSION,
            "capture_file_name": meta["capture_file_name"],
            "capture_sha256": meta["capture_sha256"],
            "attack_version": attack()["version"],
            "attack_notice": attack()["notice"],
            **(found["meta"] if found else cve.NOT_SEARCHED),
            "warnings": meta["warnings"] + (found["warnings"] if found else []),
        },
        "findings": findings,
        # Aquí se describe una sola vez cada medida, aunque valga para varios hallazgos.
        "measures": [
            {key: value for key, value in used[number].items() if key not in ("source", "advice")}
            for number in sorted(used)
        ],
        "vulnerabilities": found["vulnerabilities"] if found else None,
        "coverage": detection["coverage"],
    }


def _from_files(detection_path: Path, inventory_path: Path, make: Callable) -> dict:
    """Lee las salidas de `detect` e `inventory`, y las pasa a `make`."""
    detection = read(detection_path, "detect", DETECTION_SCHEMA_VERSION, {"findings", "coverage"})
    inventory = read(inventory_path, "inventory", INVENTORY_SCHEMA_VERSION, {"hosts"})
    try:
        if detection["meta"]["capture_sha256"] != inventory["meta"]["capture_sha256"]:
            raise DocumentError(
                f"'{detection_path}' y '{inventory_path}' vienen de capturas distintas"
            )
        return make(detection, inventory)
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise DocumentError(
            f"faltan datos en '{detection_path}' o en '{inventory_path}': vuelve a generarlos"
        ) from error


def explain(detection_path: Path, inventory_path: Path, search_cves: bool = False) -> dict:
    """Explica los hallazgos. Solo se conecta a Internet con `search_cves`."""

    def make(detection: dict, inventory: dict) -> dict:
        found = cve.search(inventory) if search_cves else None
        return build(detection, inventory, found)

    return _from_files(detection_path, inventory_path, make)


def prepare(detection_path: Path, inventory_path: Path, model: str) -> dict:
    """Las peticiones que se harían al modelo, una por hallazgo. No envía nada."""

    def make(detection: dict, inventory: dict) -> dict:
        return {
            "meta": {"schema_version": SCHEMA_VERSION, "server": SERVER, "warnings": []},
            "requests": [
                {"finding": item["id"], "request": build_request(item, inventory, model)}
                for item in detection["findings"]
            ],
        }

    return _from_files(detection_path, inventory_path, make)
