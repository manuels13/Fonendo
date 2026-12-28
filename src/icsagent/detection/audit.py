"""Lo que reciben las reglas y lo que cada una necesita para poder comprobarse."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import cached_property
from ipaddress import ip_address, ip_network

from icsagent.detection.findings import Finding
from icsagent.inventory.assets import Assets
from icsagent.inventory.labels import CONTROL

# Excepciones que no rechazan la orden. La 5 dice que se aceptó y sigue en curso. La 11 la
# envía una pasarela cuando el equipo calla: tras "Force Listen Only Mode" es lo esperado.
ACKNOWLEDGE = 5
GATEWAY_TIMEOUT = 11


def _exchange(message: dict, frame: int | None) -> tuple:
    """Identifica una petición: en un mismo frame puede haber varias."""
    return (
        message["tcp_stream"],
        frame,
        message["transaction_id"],
        message["unit_id"],
        message["function_code"],
    )


def group(records: Iterable[dict], *names: str) -> dict[tuple, list[dict]]:
    groups: dict[tuple, list[dict]] = {}
    for record in records:
        groups.setdefault(tuple(record[name] for name in names), []).append(record)
    return groups


@dataclass(frozen=True)
class Audit:
    capture: dict
    inventory: dict

    @cached_property
    def requests(self) -> list[dict]:
        return [message for message in self.capture["modbus"] if message["is_request"]]

    @cached_property
    def _exceptions(self) -> dict[tuple, int]:
        return {
            _exchange(message, message["request_frame"]): message["exception_code"]
            for message in self.capture["modbus"]
            if message["exception_code"] is not None
        }

    def exception(self, request: dict) -> int | None:
        return self._exceptions.get(_exchange(request, request["frame"]))

    def rejected(self, request: dict) -> bool:
        """Una excepción dice que la orden no tuvo efecto."""
        return self.exception(request) not in (None, ACKNOWLEDGE, GATEWAY_TIMEOUT)

    def gateway_timeout(self, request: dict) -> bool:
        """No se sabe si la orden tuvo efecto."""
        return self.exception(request) == GATEWAY_TIMEOUT

    @cached_property
    def undissected_streams(self) -> set[int]:
        """Conexiones TCP con tráfico Modbus que no se pudo interpretar."""
        return {
            item["stream"]
            for item in self.capture["conversations"]
            if item["transport"] == "tcp" and item["undissected"]
        }

    @cached_property
    def unanswered(self) -> list[dict]:
        """Conexiones TCP que se abren y no reciben ningún dato."""
        return [
            item
            for item in self.capture["conversations"]
            if item["transport"] == "tcp" and item["syn_seen"] and not item["dst_payload_bytes"]
        ]

    @cached_property
    def subnets(self) -> dict[str, str]:
        return {host["ip"]: host["subnet"] for host in self.inventory["hosts"]}

    @cached_property
    def active(self) -> set[str]:
        """IP que envían algo, sea lo que sea."""
        talking = {
            item[f"{side}_ip"]
            for item in self.capture["conversations"]
            for side in ("src", "dst")
            if item[f"{side}_packets"]
        }
        return talking | {item["src_ip"] for item in [*self.capture["arp"], *self.capture["icmp"]]}

    @cached_property
    def _zones(self) -> Assets:
        zones = self._declared.get("zones") or {}
        return Assets(zones={ip_network(n): name for name, nets in zones.items() for n in nets})

    def same_subnet(self, one: str, other: str) -> bool:
        """Vale también para IP que no están en el inventario."""
        return ip_address(other) in ip_network(self._zones.subnet(one))

    @cached_property
    def _declared(self) -> dict:
        return self.inventory["declared"] or {}

    @property
    def masters_declared(self) -> bool:
        return self._declared.get("authorized_masters") is not None

    @cached_property
    def zones(self) -> set[str]:
        return set(self._declared.get("zones") or {})

    def is_engineering_station(self, ip: str) -> bool:
        return ip in (self._declared.get("engineering_stations") or [])

    def authorized(self, ip: str) -> bool | None:
        """None si no se declararon los maestros: no se puede acusar a nadie."""
        masters = self._declared.get("authorized_masters")
        if ip in (masters or []) or self.is_engineering_station(ip):
            return True
        return None if masters is None else False


# Devuelven el motivo por el que falta el dato, o None si está.
Need = Callable[[Audit], str | None]


def modbus(audit: Audit) -> str | None:
    if audit.capture["modbus"]:
        return None
    if audit.undissected_streams:
        return "hay tráfico Modbus, pero no se pudo interpretar"
    return "no hay tráfico Modbus"


def tcp(audit: Audit) -> str | None:
    if any(item["transport"] == "tcp" for item in audit.capture["conversations"]):
        return None
    return "no hay conexiones TCP"


def arp_or_ping(audit: Audit) -> str | None:
    if audit.capture["arp"] or audit.capture["icmp"]:
        return None
    return "la captura no recoge ARP ni pings"


def senders(audit: Audit) -> str | None:
    # No vale mirar los equipos: si todas las IP son inventadas, no queda ninguno.
    return None if audit.capture["senders"] else "no hay paquetes IPv4 con dirección MAC"


def mac_addresses(audit: Audit) -> str | None:
    if any(host["macs"] for host in audit.inventory["hosts"]):
        return None
    return "la captura no guarda direcciones MAC"


def control(audit: Audit) -> str | None:
    for link in audit.inventory["links"]:
        if link["service"] in CONTROL and link["recognized_by"] == "protocol":
            return None
    return "no se reconoce ningún protocolo industrial"


def tls_versions(audit: Audit) -> str | None:
    if any(session["version"] for session in audit.inventory["tls"]):
        return None
    return "no se ve negociar ninguna versión de TLS"


def modbus_connections(audit: Audit) -> str | None:
    # `undissected` solo tiene valor en los puertos Modbus.
    if any(item["undissected"] is not None for item in audit.capture["conversations"]):
        return None
    return "no hay conexiones Modbus"


def declared_zones(audit: Audit) -> str | None:
    return None if len(audit.zones) > 1 else "no se declararon dos zonas"


def it_and_ot(audit: Audit) -> str | None:
    return None if {"IT", "OT"} <= audit.zones else "no se declararon las zonas IT y OT"


def declared_masters(audit: Audit) -> str | None:
    return None if audit.masters_declared else "no se declararon los maestros autorizados"


@dataclass(frozen=True)
class Rule:
    name: str
    needs: tuple[Need, ...]
    check: Callable[[Audit], Iterable[Finding]]

    def coverage(self, audit: Audit) -> dict:
        reasons = [reason for need in self.needs if (reason := need(audit))]
        if reasons:
            state, reason = "not_checked", "; ".join(reasons)
        elif modbus in self.needs and audit.undissected_streams:
            state, reason = "partial", "hay conexiones con tráfico Modbus sin interpretar"
        else:
            state, reason = "checked", None
        return {"rule": self.name, "state": state, "reason": reason}
