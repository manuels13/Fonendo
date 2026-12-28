"""Lo que reciben las reglas y lo que cada una necesita para poder comprobarse."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import cached_property

from icsagent.detection.findings import Finding


@dataclass(frozen=True)
class Audit:
    capture: dict
    inventory: dict

    @cached_property
    def requests(self) -> list[dict]:
        return [message for message in self.capture["modbus"] if message["is_request"]]

    @cached_property
    def undissected(self) -> bool:
        return any(item["undissected"] for item in self.capture["conversations"])

    @cached_property
    def _declared(self) -> dict:
        return self.inventory["declared"] or {}

    @property
    def masters_declared(self) -> bool:
        return self._declared.get("authorized_masters") is not None

    def authorized(self, ip: str) -> bool | None:
        """None si no se declararon los maestros: no se puede acusar a nadie."""
        masters = self._declared.get("authorized_masters")
        stations = self._declared.get("engineering_stations")
        if ip in (masters or []) or ip in (stations or []):
            return True
        return None if masters is None else False


# Devuelven el motivo por el que falta el dato, o None si está.
Need = Callable[[Audit], str | None]


def modbus(audit: Audit) -> str | None:
    if audit.capture["modbus"]:
        return None
    if audit.undissected:
        return "hay tráfico Modbus, pero no se pudo interpretar"
    return "no hay tráfico Modbus"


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
        elif modbus in self.needs and audit.undissected:
            state, reason = "partial", "hay conexiones con tráfico Modbus sin interpretar"
        else:
            state, reason = "checked", None
        return {"rule": self.name, "state": state, "reason": reason}
