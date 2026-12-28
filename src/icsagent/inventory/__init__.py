"""Inventario de equipos a partir del JSON de la ingesta."""

import json
from pathlib import Path

from icsagent.inventory.assets import Assets, draft, load
from icsagent.inventory.errors import InventoryError
from icsagent.inventory.forged import find_forged, forged_ips
from icsagent.inventory.hosts import build_hosts, build_shared_macs
from icsagent.inventory.links import build_links
from icsagent.inventory.observations import build_observations
from icsagent.inventory.services import orient
from icsagent.inventory.tls import build_tls

SCHEMA_VERSION = 2
CAPTURE_SCHEMA_VERSION = 6


__all__ = ["InventoryError", "build", "draft_assets", "inventory"]


def _zone_warnings(assets: Assets, hosts: list[dict], observations: list[dict]) -> list[str]:
    if not assets.zones:
        return []
    warnings = []
    without_zone = sum(host["zone"] is None and host["seen_sending"] for host in hosts)
    if without_zone:
        warnings.append(f"equipos sin zona declarada: {without_zone}")
    direct = any(item["type"] == "it_ot_direct" for item in observations)
    if {"IT", "OT"} <= set(assets.zones.values()) and not direct:
        warnings.append(
            "no se ve tráfico directo entre IT y OT, pero eso no demuestra que estén "
            "separadas: depende de dónde se capturó"
        )
    return warnings


def _forged_warnings(ips: set[str]) -> list[str]:
    return [f"IP que parecen inventadas, fuera del inventario: {len(ips)}"] if ips else []


def build(capture: dict, assets: Assets | None = None) -> dict:
    declared = assets.as_dict() if assets else None
    assets = assets or Assets()
    services = list(orient(capture))
    forged = find_forged(capture["senders"])
    fake = forged_ips(capture, forged, assets)
    hosts = [host for host in build_hosts(capture, services, assets) if host["ip"] not in fake]
    services = [use for use in services if not {use.client_ip, use.server_ip} & fake]
    links = build_links(services, assets)
    observations = build_observations(hosts, links, assets)
    seen = {host["ip"] for host in hosts}
    meta = capture["meta"]
    return {
        "meta": {
            "schema_version": SCHEMA_VERSION,
            "capture_file_name": meta["file_name"],
            "capture_sha256": meta["sha256"],
            # Sin subred declarada se supone /24, o /64 en IPv6.
            "assumed_subnets": declared is None
            or any(assets.declared_subnet(ip) is None for ip in seen),
            "warnings": [
                *meta["warnings"],
                *_forged_warnings(fake),
                *_zone_warnings(assets, hosts, observations),
            ],
        },
        "declared": declared,
        "hosts": hosts,
        "shared_macs": build_shared_macs(hosts),
        "forged_addresses": forged,
        # Se anuncian, pero no se les ha visto conversar: suelen ser switches.
        "other_systems": [item for item in capture["systems"] if item["ip"] not in seen],
        "links": links,
        "tls": build_tls(capture, services),
        "observations": observations,
    }


def inventory(source: Path, assets: Path | None = None) -> dict:
    """Lee la salida de `ingest` y devuelve el inventario."""
    declared = load(assets) if assets else None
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
        return build(capture, declared)
    except (ValueError, KeyError, TypeError) as error:
        raise InventoryError(invalid) from error


def draft_assets(source: Path, target: Path) -> None:
    """Escribe un borrador de `activos.toml`. Nunca sobrescribe un fichero."""
    text = draft(inventory(source))
    try:
        with target.open("x", encoding="utf-8") as handle:
            handle.write(text)
    except FileExistsError:
        raise InventoryError(f"'{target}' ya existe: no se sobrescribe") from None
