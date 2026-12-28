"""Quién manda: maestros que no están en la lista del usuario."""

from collections.abc import Iterator

from icsagent.detection.audit import Audit, Rule, declared_masters, modbus
from icsagent.detection.findings import Finding
from icsagent.inventory.addresses import sort_key


def _requests_by_master(audit: Audit, authorized: bool | None) -> dict[str, list[dict]]:
    """Peticiones de los maestros que tienen esa autorización, ordenados por IP."""
    masters: dict[str, list[dict]] = {}
    for request in audit.requests:
        masters.setdefault(request["src_ip"], []).append(request)
    return {
        ip: masters[ip]
        for ip in sorted(masters, key=sort_key)
        if audit.authorized(ip) is authorized
    }


def rogue_master(audit: Audit) -> Iterator[Finding]:
    for ip, requests in _requests_by_master(audit, False).items():
        yield Finding(
            rule="rogue_master",
            severity="high",
            status="confirmed",
            techniques=("T0848",),
            source_ip=ip,
            target_ips=[request["dst_ip"] for request in requests],
            count=len(requests),
            frames=[request["frame"] for request in requests],
        )


def masters_not_declared(audit: Audit) -> Iterator[Finding]:
    masters = _requests_by_master(audit, None)
    if masters:
        yield Finding(
            rule="masters_not_declared",
            severity="info",
            status="unconfirmed",
            details={
                "masters": [{"ip": ip, "requests": len(sent)} for ip, sent in masters.items()]
            },
            count=len(masters),
            frames=[min(request["frame"] for request in sent) for sent in masters.values()],
        )


RULES = (
    Rule("rogue_master", (modbus, declared_masters), rogue_master),
    Rule("masters_not_declared", (modbus,), masters_not_declared),
)
