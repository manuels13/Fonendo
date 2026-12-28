"""Quién manda: maestros que no están en la lista del usuario."""

from collections.abc import Iterator

from icsagent.detection.audit import Audit, Rule, declared_masters, modbus
from icsagent.detection.findings import Finding
from icsagent.detection.writes import REGISTER_WRITES, write_requests
from icsagent.inventory.addresses import sort_key


def _by_master(
    audit: Audit, requests: list[dict], authorized: bool | None
) -> dict[str, list[dict]]:
    """Peticiones de los maestros que tienen esa autorización, ordenados por IP."""
    masters: dict[str, list[dict]] = {}
    for request in requests:
        masters.setdefault(request["src_ip"], []).append(request)
    return {
        ip: masters[ip]
        for ip in sorted(masters, key=sort_key)
        if audit.authorized(ip) is authorized
    }


def rogue_master(audit: Audit) -> Iterator[Finding]:
    for ip, requests in _by_master(audit, audit.requests, False).items():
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
    masters = _by_master(audit, audit.requests, None)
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


def unauthorized_write(audit: Audit) -> Iterator[Finding]:
    for ip, requests in _by_master(audit, write_requests(audit), False).items():
        functions = {request["function_code"] for request in requests}
        yield Finding(
            rule="unauthorized_write",
            severity="high",
            status="confirmed",
            techniques=("T1692.001", "T0836") if functions & REGISTER_WRITES else ("T1692.001",),
            source_ip=ip,
            target_ips=[request["dst_ip"] for request in requests],
            details={
                "functions": sorted(functions),
                "rejected": sum(map(audit.rejected, requests)),
            },
            count=len(requests),
            frames=[request["frame"] for request in requests],
        )


def multiple_writers(audit: Audit) -> Iterator[Finding]:
    # (esclavo, unit id) -> primer frame de cada equipo que le escribe
    targets: dict[tuple[str, int], dict[str, int]] = {}
    for request in write_requests(audit):
        writers = targets.setdefault((request["dst_ip"], request["unit_id"]), {})
        source, frame = request["src_ip"], request["frame"]
        writers[source] = min(frame, writers.get(source, frame))
    for (target, unit_id), writers in targets.items():
        if len(writers) < 2:
            continue
        yield Finding(
            rule="multiple_writers",
            severity="low" if all(map(audit.authorized, writers)) else "medium",
            status="confirmed" if audit.masters_declared else "unconfirmed",
            target_ips=[target],
            details={"unit_id": unit_id, "writers": sorted(writers, key=sort_key)},
            count=len(writers),
            frames=writers.values(),
        )


RULES = (
    Rule("rogue_master", (modbus, declared_masters), rogue_master),
    Rule("masters_not_declared", (modbus,), masters_not_declared),
    Rule("unauthorized_write", (modbus, declared_masters), unauthorized_write),
    Rule("multiple_writers", (modbus,), multiple_writers),
)
