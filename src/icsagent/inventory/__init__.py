"""Inventario de equipos a partir del JSON de la ingesta."""

import json
from pathlib import Path

from icsagent.inventory.hosts import build_hosts
from icsagent.inventory.links import build_links
from icsagent.inventory.services import orient
from icsagent.inventory.tls import build_tls

SCHEMA_VERSION = 1
CAPTURE_SCHEMA_VERSION = 3


class InventoryError(Exception):
    """Error esperado, con un mensaje apto para el usuario."""


def build(capture: dict) -> dict:
    services = list(orient(capture))
    hosts = build_hosts(capture, services)
    seen = {host["ip"] for host in hosts}
    meta = capture["meta"]
    return {
        "meta": {
            "schema_version": SCHEMA_VERSION,
            "capture_file_name": meta["file_name"],
            "capture_sha256": meta["sha256"],
            "assumed_subnets": True,
            "warnings": list(meta["warnings"]),
        },
        "hosts": hosts,
        # Se anuncian, pero no se les ha visto conversar: suelen ser switches.
        "other_systems": [item for item in capture["systems"] if item["ip"] not in seen],
        "links": build_links(services),
        "tls": build_tls(capture, services),
    }


def inventory(source: Path) -> dict:
    """Lee la salida de `ingest` y devuelve el inventario."""
    if not source.is_file():
        raise InventoryError(f"no existe el fichero '{source}'")
    invalid = f"'{source}' no es una salida válida de 'icsagent ingest'"
    try:
        capture = json.loads(source.read_text(encoding="utf-8"))
        version = capture["meta"]["schema_version"]
    except (ValueError, KeyError, TypeError) as error:
        raise InventoryError(invalid) from error
    if version != CAPTURE_SCHEMA_VERSION:
        raise InventoryError(
            f"'{source}' usa la versión {version} del esquema y hace falta la "
            f"{CAPTURE_SCHEMA_VERSION}: vuelve a ejecutar 'icsagent ingest'"
        )
    try:
        return build(capture)
    except (ValueError, KeyError, TypeError) as error:
        raise InventoryError(invalid) from error
