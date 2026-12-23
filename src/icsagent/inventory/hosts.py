"""Equipos de la captura, con sus direcciones y los papeles que se les ha visto hacer."""

from collections import defaultdict
from collections.abc import Iterable
from ipaddress import ip_address, ip_interface

from icsagent.inventory.services import Service

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
ASSUMED_PREFIX = {4: 24, 6: 64}


def _is_host(ip: str, macs: Iterable[str]) -> bool:
    address = ip_address(ip)
    return not (
        address.is_multicast
        or address.is_unspecified
        or ip == "255.255.255.255"
        or BROADCAST_MAC in macs
    )


def _addresses(conversations: list[dict]) -> dict[str, list[str]]:
    """MAC vistas para cada IP, sin direcciones de difusión."""
    macs: dict[str, list[str]] = {}
    for item in conversations:
        for side in ("src", "dst"):
            if not _is_host(item[f"{side}_ip"], item[f"{side}_macs"]):
                continue
            known = macs.setdefault(item[f"{side}_ip"], [])
            known += [mac for mac in item[f"{side}_macs"] if mac not in known]
    return macs


def _describe_macs(ip: str, macs: dict[str, list[str]]) -> list[dict]:
    """MAC de un equipo y qué otras IP la comparten.

    Entre subredes suele ser un router. En la misma, un equipo con varias IP o una suplantación.
    No se comparan IPv4 con IPv6 ni direcciones locales de enlace: es normal que coincidan.
    """
    address = ip_address(ip)

    def comparable(other: str) -> bool:
        candidate = ip_address(other)
        return (
            other != ip
            and candidate.version == address.version
            and not candidate.is_link_local
            and not address.is_link_local
        )

    return [
        {
            "mac": mac,
            "shared_with": sorted(
                (other for other, known in macs.items() if mac in known and comparable(other)),
                key=ip_address,
            ),
        }
        for mac in macs[ip]
    ]


def _roles(services: Iterable[Service], modbus: list[dict]) -> dict[str, list[dict]]:
    first_frame: dict[tuple, int] = {}

    def add(ip: str, role: str, protocol: str | None, port: int, frame: int) -> None:
        key = (ip, role, protocol, port)
        first_frame[key] = min(frame, first_frame.get(key, frame))

    for record in modbus:
        if record["is_request"]:
            add(record["src_ip"], "master", "modbus", record["dst_port"], record["frame"])
        else:
            add(record["src_ip"], "slave", "modbus", record["src_port"], record["frame"])
    for use in services:
        if use.service == "modbus":  # ya consta en los registros Modbus
            continue
        frame = use.conversation["first_frame"]
        # Sin datos enviados no hay papel: un escaneo no convierte a nadie en servidor.
        if use.client_sent_data and use.server_answered:
            add(use.client_ip, "client", use.service, use.port, frame)
        if use.server_answered:
            add(use.server_ip, "server", use.service, use.port, frame)

    roles: dict[str, list[dict]] = defaultdict(list)
    for (ip, role, protocol, port), frame in first_frame.items():
        roles[ip].append({"role": role, "protocol": protocol, "port": port, "frame": frame})
    for found in roles.values():
        found.sort(key=lambda r: (r["frame"], r["role"], r["port"]))
    return roles


def build_hosts(capture: dict, services: Iterable[Service]) -> list[dict]:
    macs = _addresses(capture["conversations"])
    roles = _roles(services, capture["modbus"])

    unit_ids: dict[str, set[int]] = defaultdict(set)
    identities: dict[str, dict[str, str]] = defaultdict(dict)
    for record in capture["modbus"]:
        if not record["is_request"]:
            unit_ids[record["src_ip"]].add(record["unit_id"])
            identities[record["src_ip"]].update(record["identity"] or {})

    hosts = []
    for ip in sorted(macs, key=lambda ip: (ip_address(ip).version, ip_address(ip))):
        prefix = ASSUMED_PREFIX[ip_address(ip).version]
        hosts.append(
            {
                "ip": ip,
                "macs": _describe_macs(ip, macs),
                "subnet": str(ip_interface(f"{ip}/{prefix}").network),
                "roles": roles.get(ip, []),
                "unit_ids": sorted(unit_ids[ip]),
                "identity": identities[ip] or None,
            }
        )
    return hosts
