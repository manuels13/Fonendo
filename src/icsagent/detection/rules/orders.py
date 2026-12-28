"""Qué se ordena: órdenes que paran un equipo o lo saturan."""

from collections import Counter
from collections.abc import Callable, Iterator

from icsagent.detection.audit import Audit, Rule, group, modbus, tcp
from icsagent.detection.findings import SEVERITIES, Finding
from icsagent.detection.thresholds import REPEATED_WRITES, REQUEST_FLOOD, SYN_FLOOD
from icsagent.detection.windows import busiest, window_details
from icsagent.detection.writes import write_requests
from icsagent.inventory.addresses import sort_key

DIAGNOSTICS = 8
RESTART = 1
LISTEN_ONLY = 4


def _severity(severity: str, rejected: int, requests: list[dict]) -> str:
    """Baja un nivel si el equipo rechazó todas: hubo intento, pero no efecto."""
    if rejected < len(requests):
        return severity
    return SEVERITIES[SEVERITIES.index(severity) + 1]


def _diagnostic(
    audit: Audit, rule: str, subfunction: int, technique: str, severity: Callable[[str], str]
) -> Iterator[Finding]:
    orders = [
        request
        for request in audit.requests
        if (request["function_code"], request["subfunction"]) == (DIAGNOSTICS, subfunction)
    ]
    for (source, target, unit_id), requests in group(orders, "src_ip", "dst_ip", "unit_id").items():
        rejected = sum(map(audit.rejected, requests))
        yield Finding(
            rule=rule,
            severity=_severity(severity(source), rejected, requests),
            status="confirmed",
            techniques=(technique,),
            source_ip=source,
            target_ips=[target],
            details={
                "unit_id": unit_id,
                "rejected": rejected,
                "gateway_timeouts": sum(map(audit.gateway_timeout, requests)),
            },
            count=len(requests),
            frames=[request["frame"] for request in requests],
        )


def device_restart(audit: Audit) -> Iterator[Finding]:
    def severity(source: str) -> str:
        return "medium" if audit.is_engineering_station(source) else "high"

    return _diagnostic(audit, "device_restart", RESTART, "T0816", severity)


def listen_only(audit: Audit) -> Iterator[Finding]:
    return _diagnostic(audit, "listen_only", LISTEN_ONLY, "T0814", lambda source: "high")


def repeated_writes(audit: Audit) -> Iterator[Finding]:
    points = group(write_requests(audit), "src_ip", "dst_ip", "unit_id", "function_code", "address")
    for (source, target, unit_id, function, address), requests in points.items():
        peak = busiest(requests, REPEATED_WRITES)
        if not peak:
            continue
        rejected = sum(map(audit.rejected, requests))
        yield Finding(
            rule="repeated_writes",
            severity=_severity("medium", rejected, requests),
            status="confirmed",
            techniques=("T0806",),
            source_ip=source,
            target_ips=[target],
            details={
                "unit_id": unit_id,
                "function_code": function,
                "address": address,
                "rejected": rejected,
                **window_details(peak, REPEATED_WRITES),
            },
            count=len(requests),
            frames=[request["frame"] for request in peak],
        )


def request_flood(audit: Audit) -> Iterator[Finding]:
    for (target,), requests in group(audit.requests, "dst_ip").items():
        peak = busiest(requests, REQUEST_FLOOD)
        if not peak:
            continue
        # De más a menos: puede haber equipos legítimos junto a quien satura.
        requests_by_source = dict(Counter(request["src_ip"] for request in peak).most_common())
        sources = sorted(requests_by_source, key=sort_key)
        yield Finding(
            rule="request_flood",
            severity="medium",
            status="confirmed",
            techniques=("T0814",),
            source_ip=sources[0] if len(sources) == 1 else None,
            target_ips=[target],
            details={
                "sources": sources,
                "requests_by_source": requests_by_source,
                **window_details(peak, REQUEST_FLOOD),
            },
            count=len(requests),
            frames=[request["frame"] for request in peak],
        )


def syn_flood(audit: Audit) -> Iterator[Finding]:
    for (target, port), attempts in group(audit.unanswered, "dst_ip", "dst_port").items():
        peak = busiest(attempts, SYN_FLOOD, time="first_time")
        if not peak:
            continue
        # Las direcciones de origen suelen ser falsas: se cuentan, no se enumeran.
        sources = {item["src_ip"] for item in peak}
        yield Finding(
            rule="syn_flood",
            severity="medium",
            status="confirmed",
            techniques=("T0814",),
            source_ip=min(sources) if len(sources) == 1 else None,
            target_ips=[target],
            details={
                "port": port,
                "source_count": len(sources),
                **window_details(peak, SYN_FLOOD),
            },
            count=len(attempts),
            frames=[item["first_frame"] for item in peak],
        )


RULES = (
    Rule("device_restart", (modbus,), device_restart),
    Rule("listen_only", (modbus,), listen_only),
    Rule("repeated_writes", (modbus,), repeated_writes),
    Rule("request_flood", (modbus,), request_flood),
    Rule("syn_flood", (tcp,), syn_flood),
)
