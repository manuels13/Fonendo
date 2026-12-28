"""Quién explora: equipos que averiguan qué hay en la red."""

from collections import Counter
from collections.abc import Iterator

from icsagent.detection.audit import Audit, Rule, group, modbus, tcp
from icsagent.detection.findings import Finding
from icsagent.detection.thresholds import (
    ADDRESS_SWEEP,
    ILLEGAL_ADDRESSES,
    ILLEGAL_FUNCTIONS,
    PORT_SCAN,
    UNIT_ID_SWEEP,
)
from icsagent.detection.windows import busiest, window_details
from icsagent.inventory.addresses import goes_to_internet

READS = frozenset({1, 2, 3, 4})
ILLEGAL_FUNCTION = 1
ILLEGAL_ADDRESS = 2


def _judgement(audit: Audit, source: str) -> dict:
    """Un maestro que llama a equipos apagados o una estación que lee un equipo entero se
    parecen a quien explora."""
    if audit.authorized(source):
        return {"severity": "low", "status": "unconfirmed"}
    return {"severity": "medium", "status": "confirmed"}


def _identifies(request: dict) -> bool:
    function = request["function_code"]
    return function == 17 or (function, request["subfunction"]) == (43, 14)


def device_identification(audit: Audit) -> Iterator[Finding]:
    questions = filter(_identifies, audit.requests)
    for (source,), requests in group(questions, "src_ip").items():
        if audit.is_engineering_station(source):
            continue
        yield Finding(
            rule="device_identification",
            severity="low",
            status="confirmed",
            techniques=("T0888",),
            source_ip=source,
            target_ips=[request["dst_ip"] for request in requests],
            details={"functions": sorted({request["function_code"] for request in requests})},
            count=len(requests),
            frames=[request["frame"] for request in requests],
        )


def _range(request: dict) -> tuple:
    return request["function_code"], request["address"], request["quantity"]


def address_sweep(audit: Audit) -> Iterator[Finding]:
    reads = [request for request in audit.requests if request["function_code"] in READS]
    for (source, target, unit_id), requests in group(reads, "src_ip", "dst_ip", "unit_id").items():
        # Un maestro repite siempre las mismas lecturas; quien explora pide cada una una vez.
        times = Counter(map(_range, requests))
        peak = busiest(
            (request for request in requests if times[_range(request)] == 1), ADDRESS_SWEEP
        )
        illegal = [r for r in requests if audit.exception(r) == ILLEGAL_ADDRESS]
        addresses = {request["address"] for request in illegal}
        if len(addresses) < ILLEGAL_ADDRESSES:
            illegal = []
        if not peak and not illegal:
            continue
        details = {
            "unit_id": unit_id,
            "illegal_addresses": len(addresses),
            "illegal_addresses_threshold": ILLEGAL_ADDRESSES,
        }
        if peak:
            details |= window_details(peak, ADDRESS_SWEEP)
        # Una petición puede contar por los dos motivos.
        proof = {id(request): request for request in [*peak, *illegal]}.values()
        yield Finding(
            rule="address_sweep",
            techniques=("T0861",),
            source_ip=source,
            **_judgement(audit, source),
            target_ips=[target],
            details=details,
            count=len(proof),
            frames=[request["frame"] for request in proof],
        )


def function_scan(audit: Audit) -> Iterator[Finding]:
    refused = [r for r in audit.requests if audit.exception(r) == ILLEGAL_FUNCTION]
    for (source, target, unit_id), requests in group(
        refused, "src_ip", "dst_ip", "unit_id"
    ).items():
        functions = sorted({request["function_code"] for request in requests})
        if len(functions) < ILLEGAL_FUNCTIONS:
            continue
        yield Finding(
            rule="function_scan",
            techniques=("T0888",),
            source_ip=source,
            **_judgement(audit, source),
            target_ips=[target],
            details={
                "unit_id": unit_id,
                "illegal_functions": functions,
                "illegal_functions_threshold": ILLEGAL_FUNCTIONS,
            },
            count=len(requests),
            frames=[request["frame"] for request in requests],
        )


def unit_id_sweep(audit: Audit) -> Iterator[Finding]:
    for (source, target), requests in group(audit.requests, "src_ip", "dst_ip").items():
        times = Counter(request["unit_id"] for request in requests)
        peak = busiest(
            (request for request in requests if times[request["unit_id"]] == 1), UNIT_ID_SWEEP
        )
        if not peak:
            continue
        yield Finding(
            rule="unit_id_sweep",
            techniques=("T0846",),
            source_ip=source,
            **_judgement(audit, source),
            target_ips=[target],
            details=window_details(peak, UNIT_ID_SWEEP),
            count=len(peak),
            frames=[request["frame"] for request in peak],
        )


def port_scan(audit: Audit) -> Iterator[Finding]:
    # Un PC que navega deja muchas conexiones sin respuesta.
    inside = [
        item for item in audit.unanswered if not goes_to_internet(item["src_ip"], item["dst_ip"])
    ]
    for (source,), attempts in group(inside, "src_ip").items():
        # Insistir en un destino caído no es explorar: cada uno cuenta una vez.
        first = [tries[0] for tries in group(attempts, "dst_ip", "dst_port").values()]
        peak = busiest(first, PORT_SCAN, time="first_time")
        if not peak:
            continue
        yield Finding(
            rule="port_scan",
            techniques=("T0846.001",),
            source_ip=source,
            **_judgement(audit, source),
            target_ips=[item["dst_ip"] for item in peak],
            details={
                "hosts": len({item["dst_ip"] for item in peak}),
                "ports": len({item["dst_port"] for item in peak}),
                **window_details(peak, PORT_SCAN),
            },
            count=len(peak),
            frames=[item["first_frame"] for item in peak],
        )


RULES = (
    Rule("device_identification", (modbus,), device_identification),
    Rule("address_sweep", (modbus,), address_sweep),
    Rule("function_scan", (modbus,), function_scan),
    Rule("unit_id_sweep", (modbus,), unit_id_sweep),
    Rule("port_scan", (tcp,), port_scan),
)
