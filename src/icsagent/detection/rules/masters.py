"""Quién manda: maestros que no están en la lista del usuario."""

from collections.abc import Iterator

from icsagent.detection.audit import Audit, Rule, declared_masters, group, modbus
from icsagent.detection.findings import Finding
from icsagent.detection.writes import REGISTER_WRITES, WRITES, write_requests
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


def _describe(ip: str, requests: list[dict]) -> dict:
    """Lo que ayuda al auditor a reconocer a un maestro que no debería estar."""
    times = [request["timestamp"] for request in requests if request["timestamp"]]
    return {
        "ip": ip,
        "requests": len(requests),
        "writes": sum(request["function_code"] in WRITES for request in requests),
        "first_time": min(times, default=None),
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
            details={"masters": [_describe(ip, sent) for ip, sent in masters.items()]},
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

    # Un maestro de respaldo coincide con el principal en todos los equipos: es un solo hecho.
    groups: dict[frozenset[str], list[tuple[str, int]]] = {}
    for target, writers in targets.items():
        if len(writers) > 1:
            groups.setdefault(frozenset(writers), []).append(target)
    for writers, shared in groups.items():
        outsider = any(audit.authorized(ip) is False for ip in writers)
        yield Finding(
            rule="multiple_writers",
            severity="medium" if outsider else "low",
            status="confirmed" if audit.masters_declared else "unconfirmed",
            target_ips=[ip for ip, _ in shared],
            details={
                "writers": sorted(writers, key=sort_key),
                "unit_ids": sorted({unit_id for _, unit_id in shared}),
            },
            count=len(shared),
            frames=[min(targets[target][ip] for target in shared) for ip in writers],
        )


def slave_as_master(audit: Audit) -> Iterator[Finding]:
    """Un equipo que obedece y además manda. Puede ser legítimo, como un concentrador."""
    answers: dict[str, int] = {}
    for message in audit.capture["modbus"]:
        if not message["is_request"]:
            source, frame = message["src_ip"], message["frame"]
            answers[source] = min(frame, answers.get(source, frame))
    for (source,), requests in group(audit.requests, "src_ip").items():
        if source not in answers or audit.authorized(source):
            continue
        yield Finding(
            rule="slave_as_master",
            severity="medium",
            status="unconfirmed",
            techniques=("T0848",),
            source_ip=source,
            target_ips=[request["dst_ip"] for request in requests],
            details={"first_answer_frame": answers[source]},
            count=len(requests),
            frames=[request["frame"] for request in requests],
        )


RULES = (
    Rule("rogue_master", (modbus, declared_masters), rogue_master),
    Rule("masters_not_declared", (modbus,), masters_not_declared),
    Rule("unauthorized_write", (modbus, declared_masters), unauthorized_write),
    Rule("multiple_writers", (modbus,), multiple_writers),
    Rule("slave_as_master", (modbus,), slave_as_master),
)
