"""Quién habla con quién, por qué servicio y si va cifrado."""

from collections.abc import Iterable

from icsagent.inventory.addresses import is_host, sort_key
from icsagent.inventory.assets import Assets
from icsagent.inventory.services import Service

# Servicios cuyo contenido va en claro si no viajan dentro de TLS. No están los que pueden
# cifrar por su cuenta (SMB, LDAP, VNC…): de esos no se sabe.
CLEARTEXT = frozenset(
    {
        "bacnet",
        "dnp3",
        "dns",
        "enip",
        "ftp",
        "hart-ip",
        "http",
        "iec104",
        "mms",
        "modbus",
        "mqtt",
        "omron-fins",
        "rtsp",
        "s7comm",
        "sick-cola",
        "sip",
        "telnet",
    }
)


def _encrypted(use: Service) -> bool | None:
    # En SQL Server, TLS puede proteger solo el inicio de sesión.
    if use.service == "mssql":
        return None
    if "tls" in use.conversation["protocols"]:
        return True
    if use.recognized_by != "protocol":
        return None
    if use.service == "ssh":
        return True
    return False if use.service in CLEARTEXT else None


def _merge(states: set[bool | None]) -> bool | None:
    """Basta una conversación en claro para que la conexión no esté protegida."""
    if False in states:
        return False
    return None if None in states else True


def build_links(services: Iterable[Service], assets: Assets) -> list[dict]:
    groups: dict[tuple, list[Service]] = {}
    for use in services:
        item = use.conversation
        if not all(is_host(item[f"{side}_ip"], item[f"{side}_macs"]) for side in ("src", "dst")):
            continue
        key = (use.client_ip, use.server_ip, item["transport"], use.port, use.service, use.oriented)
        groups.setdefault(key, []).append(use)

    links = []
    for (source, target, transport, port, service, oriented), uses in groups.items():
        zones = assets.zone(source), assets.zone(target)
        by_protocol = any(use.recognized_by == "protocol" for use in uses)
        links.append(
            {
                "source_ip": source,
                "target_ip": target,
                "oriented": oriented,
                "transport": transport,
                "port": port,
                "service": service,
                "recognized_by": "protocol" if by_protocol else uses[0].recognized_by,
                "conversations": len(uses),
                "answered": any(use.server_answered for use in uses),
                "encrypted": _merge({_encrypted(use) for use in uses}),
                "crosses_subnet": assets.subnet(source) != assets.subnet(target),
                "crosses_zone": None if None in zones else zones[0] != zones[1],
                "first_frame": min(use.conversation["first_frame"] for use in uses),
            }
        )
    links.sort(
        key=lambda link: (
            sort_key(link["source_ip"]),
            sort_key(link["target_ip"]),
            link["first_frame"],
            link["transport"],
        )
    )
    return links
