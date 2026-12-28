"""Quién entra y desde dónde. Parte de las conexiones y observaciones del inventario."""

from collections.abc import Iterable, Iterator

from icsagent.detection.audit import Audit, Rule, control, declared_zones, it_and_ot, tcp
from icsagent.detection.findings import Finding
from icsagent.inventory.addresses import sort_key
from icsagent.inventory.labels import CONTROL
from icsagent.inventory.observations import REMOTE_ACCESS


def _origins(item: dict) -> tuple[str, ...]:
    """Quien inicia la conexión, o los dos extremos si no se sabe."""
    if item["oriented"]:
        return (item["source_ip"],)
    return item["source_ip"], item["target_ip"]


def _uses(items: list[dict]) -> dict:
    return {
        name: sorted({item[key] for item in items if item[key]})
        for name, key in (("services", "service"), ("ports", "port"))
    }


def _by_origin(items: Iterable[dict]) -> Iterator[tuple[list[dict], dict]]:
    """Agrupa por origen y servicio, y da lo que estos hallazgos tienen en común."""
    groups: dict[tuple, list[dict]] = {}
    for item in items:
        groups.setdefault((_origins(item), item["service"]), []).append(item)
    for (origins, _), found in groups.items():
        known = len(origins) == 1
        yield (
            found,
            {
                "source_ip": origins[0] if known else None,
                "target_ips": [item["target_ip"] for item in found] if known else origins,
                "details": _uses(found),
                "count": len(found),
            },
        )


def _observed(audit: Audit, kind: str) -> list[dict]:
    """Observaciones de un tipo, con el frame de la conexión a mano."""
    return [
        {**item, "first_frame": proof["frame"]}
        for item in audit.inventory["observations"]
        if item["type"] == kind
        for proof in item["evidence"]
        if proof["fact"] == "connection"
    ]


def _frames(items: list[dict]) -> list[int]:
    return [item["first_frame"] for item in items]


def remote_access_to_supervisory(audit: Audit) -> Iterator[Finding]:
    rule = "remote_access_to_supervisory"
    for items, common in _by_origin(_observed(audit, rule)):
        yield Finding(
            rule=rule,
            severity="medium",
            status="unconfirmed",
            techniques=("T0886",),
            frames=_frames(items),
            **common,
        )


def remote_access_to_control_device(audit: Audit) -> Iterator[Finding]:
    labels = {
        host["ip"]: {entry["label"] for entry in host["labels"]}
        for host in audit.inventory["hosts"]
    }
    links = [
        link
        for link in audit.inventory["links"]
        if link["service"] in REMOTE_ACCESS
        and link["recognized_by"] == "protocol"
        and link["oriented"]
        and link["answered"]
        and "control_device" in labels[link["target_ip"]]
        # Si además supervisa, ya lo señala la otra regla.
        and "supervisory" not in labels[link["target_ip"]]
    ]
    for items, common in _by_origin(links):
        yield Finding(
            rule="remote_access_to_control_device",
            severity="medium",
            status="unconfirmed",
            techniques=("T0886",),
            frames=_frames(items),
            **common,
        )


def unexpected_control_client(audit: Audit) -> Iterator[Finding]:
    rule = "unexpected_control_client"
    for items, common in _by_origin(_observed(audit, rule)):
        yield Finding(
            rule=rule, severity="high", status="confirmed", frames=_frames(items), **common
        )


def cross_zone_control(audit: Audit) -> Iterator[Finding]:
    rule = "cross_zone_control"
    for items, common in _by_origin(_observed(audit, rule)):
        first = items[0]
        zones = {first["source_zone"]} if first["oriented"] else _zones(first)
        yield Finding(
            rule=rule,
            severity="high" if "IT" in zones else "medium",
            status="confirmed",
            frames=_frames(items),
            **common,
        )


def _zones(item: dict) -> set[str]:
    return {item["source_zone"], item["target_zone"]}


def it_ot_direct(audit: Audit) -> Iterator[Finding]:
    """Un solo hallazgo: el problema es que las redes no están separadas."""
    items = _observed(audit, "it_ot_direct")
    if not items:
        return
    sources = sorted({item["source_ip"] for item in items if item["oriented"]}, key=sort_key)
    unknown = [item["source_ip"] for item in items if not item["oriented"]]
    yield Finding(
        rule="it_ot_direct",
        severity="high",
        status="confirmed",
        source_ip=sources[0] if len(sources) == 1 and not unknown else None,
        target_ips=[item["target_ip"] for item in items] + unknown,
        details={"sources": sources, **_uses(items)},
        count=len(items),
        frames=_frames(items),
    )


def control_from_other_subnet(audit: Audit) -> Iterator[Finding]:
    links = [
        link
        for link in audit.inventory["links"]
        if link["service"] in CONTROL
        and link["recognized_by"] == "protocol"
        and link["crosses_subnet"]
        # Entre zonas ya lo señala `cross_zone_control`.
        and not link["crosses_zone"]
        and not any(map(audit.authorized, _origins(link)))
    ]
    assumed = audit.inventory["meta"]["assumed_subnets"]
    for items, common in _by_origin(links):
        common["details"]["assumed_subnets"] = assumed
        yield Finding(
            rule="control_from_other_subnet",
            severity="low" if assumed else "medium",
            status="unconfirmed" if assumed or not audit.masters_declared else "confirmed",
            frames=_frames(items),
            **common,
        )


RULES = (
    Rule("remote_access_to_supervisory", (tcp,), remote_access_to_supervisory),
    Rule("remote_access_to_control_device", (tcp,), remote_access_to_control_device),
    Rule("unexpected_control_client", (control,), unexpected_control_client),
    Rule("control_from_other_subnet", (control,), control_from_other_subnet),
    Rule("cross_zone_control", (control, declared_zones), cross_zone_control),
    Rule("it_ot_direct", (it_and_ot,), it_ot_direct),
)
