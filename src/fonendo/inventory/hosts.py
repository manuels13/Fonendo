"""Equipos de la captura, con sus direcciones y los papeles que se les ha visto hacer."""

from collections import defaultdict
from collections.abc import Iterable
from ipaddress import ip_address

from fonendo.inventory.addresses import is_host, sort_key
from fonendo.inventory.assets import Assets
from fonendo.inventory.labels import build_labels
from fonendo.inventory.services import Service


def _addresses(conversations: list[dict]) -> dict[str, list[str]]:
    """MAC vistas para cada IP, sin direcciones de difusión."""
    macs: dict[str, list[str]] = {}
    for item in conversations:
        for side in ("src", "dst"):
            if not is_host(item[f"{side}_ip"], item[f"{side}_macs"]):
                continue
            known = macs.setdefault(item[f"{side}_ip"], [])
            known += [mac for mac in item[f"{side}_macs"] if mac not in known]
    return macs


def build_shared_macs(hosts: list[dict]) -> list[dict]:
    """MAC que comparten varias IP.

    Entre subredes suele ser un router. En la misma, un equipo con varias IP o una suplantación.
    No se comparan IPv4 con IPv6 ni direcciones locales de enlace: es normal que coincidan.
    """
    groups: dict[tuple[str, int], list[str]] = defaultdict(list)
    for host in hosts:
        address = ip_address(host["ip"])
        if not address.is_link_local:
            for mac in host["macs"]:
                groups[mac, address.version].append(host["ip"])
    return [{"mac": mac, "ips": ips} for (mac, _), ips in groups.items() if len(ips) > 1]


def _roles(services: Iterable[Service], modbus: list[dict]) -> dict[str, list[dict]]:
    found: dict[tuple, dict] = {}

    def add(ip: str, role: str, protocol, port: int, frame: int, recognized_by) -> None:
        entry = found.setdefault(
            (ip, role, protocol, port),
            {
                "role": role,
                "protocol": protocol,
                "port": port,
                "frame": frame,
                "recognized_by": recognized_by,
            },
        )
        # Vale la prueba más temprana entre las más sólidas.
        if recognized_by == "protocol" and entry["recognized_by"] != "protocol":
            entry.update(frame=frame, recognized_by=recognized_by)
        elif recognized_by == entry["recognized_by"]:
            entry["frame"] = min(entry["frame"], frame)

    for record in modbus:
        role, side = ("master", "dst") if record["is_request"] else ("slave", "src")
        port = record[f"{side}_port"]
        add(record["src_ip"], role, "modbus", port, record["frame"], "protocol")
    for use in services:
        # Modbus ya consta en sus registros. Y sin respuesta no hay papel: un escaneo no
        # convierte a nadie en servidor.
        if not use.oriented or use.service == "modbus" or not use.server_answered:
            continue
        frame = use.conversation["first_frame"]
        add(use.server_ip, "server", use.service, use.port, frame, use.recognized_by)
        if use.client_sent_data:
            add(use.client_ip, "client", use.service, use.port, frame, use.recognized_by)

    roles: dict[str, list[dict]] = defaultdict(list)
    for (ip, *_), entry in found.items():
        roles[ip].append(entry)
    for entries in roles.values():
        entries.sort(key=lambda r: (r["frame"], r["role"], r["port"]))
    return roles


def build_hosts(capture: dict, services: Iterable[Service], assets: Assets) -> list[dict]:
    macs = _addresses(capture["conversations"])
    roles = _roles(services, capture["modbus"])

    unit_ids: dict[str, set[int]] = defaultdict(set)
    # Por unit id: detrás de una pasarela hay varios equipos con la misma IP.
    identities: dict[str, dict[int, dict[str, str]]] = defaultdict(dict)
    for record in capture["modbus"]:
        if not record["is_request"]:
            unit_ids[record["src_ip"]].add(record["unit_id"])
            if record["identity"]:
                known = identities[record["src_ip"]].setdefault(record["unit_id"], {})
                known.update(record["identity"])

    senders = {
        item[f"{side}_ip"]
        for item in capture["conversations"]
        for side in ("src", "dst")
        if item[f"{side}_packets"]
    }

    systems: dict[str, list[dict]] = defaultdict(list)
    for item in capture["systems"]:
        entry = {name: item[name] for name in ("source", "declared", "product", "frame")}
        systems[item["ip"]].append(entry)

    hosts = []
    for ip in sorted(macs, key=sort_key):
        details = assets.details.get(ip, {})
        hosts.append(
            {
                "ip": ip,
                # Falso si solo se le ha visto como destino, por ejemplo en un escaneo.
                "seen_sending": ip in senders,
                "macs": macs[ip],
                "subnet": assets.subnet(ip),
                "zone": assets.zone(ip),
                "name": details.get("name"),
                "system": details.get("system"),
                "cpe": details.get("cpe"),
                "roles": roles.get(ip, []),
                "labels": build_labels(roles.get(ip, [])),
                "unit_ids": sorted(unit_ids[ip]),
                "identities": [
                    {"unit_id": unit_id, "declared": declared}
                    for unit_id, declared in sorted(identities[ip].items())
                ],
                "systems": systems.get(ip, []),
            }
        )
    return hosts
