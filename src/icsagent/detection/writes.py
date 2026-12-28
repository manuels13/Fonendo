"""Resumen de todas las escrituras Modbus, sean o no un hallazgo."""

from icsagent.detection.audit import Audit
from icsagent.inventory.addresses import sort_key

REGISTER_WRITES = frozenset({6, 16, 22, 23})
WRITES = REGISTER_WRITES | {5, 15, 21}


def write_requests(audit: Audit) -> list[dict]:
    return [request for request in audit.requests if request["function_code"] in WRITES]


def _row_key(request: dict) -> tuple:
    address = request["address"]
    return (
        sort_key(request["src_ip"]),
        sort_key(request["dst_ip"]),
        request["unit_id"],
        request["function_code"],
        # Sin dirección conocida, va delante.
        -1 if address is None else address,
    )


def build_writes(audit: Audit) -> list[dict]:
    groups: dict[tuple, list[dict]] = {}
    for request in write_requests(audit):
        groups.setdefault(_row_key(request), []).append(request)
    rows = []
    for _, requests in sorted(groups.items()):
        first = requests[0]
        frames = [request["frame"] for request in requests]
        values = {tuple(item["values"]) for item in requests if item["values"]}
        rows.append(
            {
                "source_ip": first["src_ip"],
                "target_ip": first["dst_ip"],
                "unit_id": first["unit_id"],
                "function_code": first["function_code"],
                "function_name": first["function_name"],
                "address": first["address"],
                "authorized": audit.authorized(first["src_ip"]),
                "count": len(requests),
                "rejected": sum(map(audit.rejected, requests)),
                "distinct_values": len(values) or None,
                "first_frame": min(frames),
                "last_frame": max(frames),
            }
        )
    return rows
