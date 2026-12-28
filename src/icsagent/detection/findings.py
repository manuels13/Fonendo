"""Forma de un hallazgo y orden en que se presentan."""

from collections.abc import Iterable
from dataclasses import dataclass, field

from icsagent.inventory.addresses import sort_key

SEVERITIES = ("high", "medium", "low", "info")
MAX_EVIDENCE = 10


@dataclass(frozen=True)
class Finding:
    """`frames` son todos los que lo prueban; en la salida quedan los primeros.

    `confirmed` dice que el hecho es seguro, no que haya habido un ataque. `unconfirmed`, que
    falta información para saber si es indebido.
    """

    rule: str
    severity: str
    status: str
    frames: Iterable[int]
    count: int
    source_ip: str | None = None
    target_ips: Iterable[str] = ()
    techniques: tuple[str, ...] = ()
    details: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "status": self.status,
            "techniques": list(self.techniques),
            "source_ip": self.source_ip,
            "target_ips": sorted(set(self.target_ips), key=sort_key),
            "details": self.details,
            "count": self.count,
            "evidence": sorted(set(self.frames))[:MAX_EVIDENCE],
        }


def _order(item: dict) -> tuple:
    source = sort_key(item["source_ip"]) if item["source_ip"] else ()
    targets = [sort_key(ip) for ip in item["target_ips"]]
    return SEVERITIES.index(item["severity"]), item["rule"], source, targets, item["evidence"]


def number(findings: Iterable[Finding]) -> list[dict]:
    """De mayor a menor gravedad, con un identificador para citarlos."""
    ordered = sorted((finding.as_dict() for finding in findings), key=_order)
    return [{"id": f"H{index:03}", **item} for index, item in enumerate(ordered, 1)]
