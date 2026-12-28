"""Quién se hace pasar por otro: direcciones y secuencias que no encajan."""

from collections.abc import Iterator
from ipaddress import ip_address
from itertools import pairwise

from icsagent.detection.audit import Audit, Rule, group, mac_addresses, modbus, senders
from icsagent.detection.findings import MAX_EVIDENCE, Finding
from icsagent.detection.thresholds import SEQUENCE_REGULARITY, SEQUENCE_REQUESTS
from icsagent.ingest.network import WINDOW
from icsagent.inventory.addresses import is_host, sort_key
from icsagent.inventory.forged import SILENT_PEAK

IDENTIFIERS = 2**16


def _own_macs(audit: Audit) -> dict[str, dict[str, int]]:
    """Para cada IP, sus MAC y el frame inicial de la primera conversación en que aparecen.

    Solo cuentan las conversaciones dentro de una subred: entre subredes, la MAC es la de un
    router, y es normal que varíe o que la compartan muchos equipos.
    """
    subnets = audit.subnets
    seen: dict[str, dict[str, int]] = {}
    for item in audit.capture["conversations"]:
        ends = item["src_ip"], item["dst_ip"]
        # El inventario no incluye las IP inventadas.
        if not subnets.keys() >= set(ends) or subnets[ends[0]] != subnets[ends[1]]:
            continue
        for ip, macs in zip(ends, (item["src_macs"], item["dst_macs"]), strict=True):
            if not is_host(ip, macs):
                continue
            known = seen.setdefault(ip, {})
            for mac in macs:
                known[mac] = min(item["first_frame"], known.get(mac, item["first_frame"]))
    return seen


def mac_change(audit: Audit) -> Iterator[Finding]:
    for ip, macs in _own_macs(audit).items():
        if len(macs) > 1:
            yield Finding(
                rule="mac_change",
                severity="medium",
                status="unconfirmed",
                techniques=("T0830",),
                source_ip=ip,
                details={"macs": sorted(macs)},
                count=len(macs),
                frames=macs.values(),
            )


def shared_mac(audit: Audit) -> Iterator[Finding]:
    owners: dict[tuple[str, str], dict[str, int]] = {}
    for ip, macs in _own_macs(audit).items():
        # Un equipo suele tener varias direcciones IPv6.
        if ip_address(ip).version == 4:
            for mac, frame in macs.items():
                owners.setdefault((mac, audit.subnets[ip]), {})[ip] = frame
    for (mac, subnet), ips in owners.items():
        if len(ips) > 1:
            yield Finding(
                rule="shared_mac",
                severity="low",
                status="unconfirmed",
                techniques=("T0830",),
                target_ips=ips,
                details={"mac": mac, "subnet": subnet},
                count=len(ips),
                frames=ips.values(),
            )


def forged_addresses(audit: Audit) -> Iterator[Finding]:
    for item in audit.inventory["forged_addresses"]:
        yield Finding(
            rule="forged_addresses",
            severity="medium",
            status="unconfirmed",
            # Sin `source_ip`: quien inventa las IP también puede copiar la MAC de otro equipo.
            details={
                "mac": item["mac"],
                "ips": sorted(item["ips"], key=sort_key),
                "peak": item["silent_peak"],
                "threshold": SILENT_PEAK,
                "window_seconds": WINDOW,
            },
            count=item["silent_ips"],
            frames=item["frames"],
        )


def _complete(audit: Audit, messages: list[dict]) -> list[dict]:
    """Sin las conexiones donde falta tráfico: ahí un hueco no significa nada."""
    return [item for item in messages if item["tcp_stream"] not in audit.undissected_streams]


def unsolicited_response(audit: Audit) -> Iterator[Finding]:
    answers = [item for item in audit.capture["modbus"] if not item["is_request"]]
    # Antes de la primera pareja, la petición pudo ser anterior a la captura.
    started: dict[int, int] = {}
    for item in answers:
        if item["request_frame"] is not None:
            started.setdefault(item["tcp_stream"], item["frame"])
    orphans = [
        item
        for item in _complete(audit, answers)
        if item["request_frame"] is None
        and item["frame"] > started.get(item["tcp_stream"], item["frame"])
    ]
    for (source, target), found in group(orphans, "src_ip", "dst_ip").items():
        yield Finding(
            rule="unsolicited_response",
            severity="low",
            status="unconfirmed",
            source_ip=source,
            target_ips=[target],
            count=len(found),
            frames=[item["frame"] for item in found],
        )


def _step(before: dict, after: dict) -> int:
    return (after["transaction_id"] - before["transaction_id"]) % IDENTIFIERS


def transaction_id_jump(audit: Audit) -> Iterator[Finding]:
    for (stream,), requests in group(_complete(audit, audit.requests), "tcp_stream").items():
        if len(requests) < SEQUENCE_REQUESTS:
            continue
        steps = [(before, after, _step(before, after)) for before, after in pairwise(requests)]
        # Un contador compartido entre conexiones avanza a saltos, pero nunca retrocede.
        jumps = [(before, after) for before, after, step in steps if step >= IDENTIFIERS // 2]
        regular = sum(step == 1 for *_, step in steps)
        if not jumps or regular * 100 < len(steps) * SEQUENCE_REGULARITY:
            continue
        yield Finding(
            rule="transaction_id_jump",
            severity="low",
            status="unconfirmed",
            source_ip=requests[0]["src_ip"],
            target_ips=[requests[0]["dst_ip"]],
            details={
                "tcp_stream": stream,
                "jumps": [
                    {"from": before["transaction_id"], "to": after["transaction_id"]}
                    for before, after in jumps[:MAX_EVIDENCE]
                ],
            },
            count=len(jumps),
            # El mensaje extraño puede ser cualquiera de los dos.
            frames=[message["frame"] for pair in jumps for message in pair],
        )


RULES = (
    Rule("mac_change", (mac_addresses,), mac_change),
    Rule("shared_mac", (mac_addresses,), shared_mac),
    Rule("forged_addresses", (senders,), forged_addresses),
    Rule("unsolicited_response", (modbus,), unsolicited_response),
    Rule("transaction_id_jump", (modbus,), transaction_id_jump),
)
