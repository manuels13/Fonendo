"""Combinaciones llamativas. Describen lo que se ve: no dicen si es indebido ni su gravedad."""

from collections.abc import Iterator

from icsagent.inventory.assets import Assets
from icsagent.inventory.labels import CONTROL

REMOTE_ACCESS = frozenset({"rdp", "ssh", "telnet", "vnc"})
NOT_CONTROLLERS = ("camera", "printer", "voip")


def _link_observations(
    link: dict, zones: tuple[str | None, str | None], label_frames: dict[tuple[str, str], int]
) -> Iterator[tuple[str, str | None, str | None]]:
    """Tipo de cada observación y, si depende de una etiqueta, el equipo y la etiqueta."""
    source, target = link["source_ip"], link["target_ip"]
    recognized = link["recognized_by"] == "protocol"
    control = recognized and link["service"] in CONTROL

    if (
        recognized
        and link["service"] in REMOTE_ACCESS
        and link["oriented"]
        and link["answered"]
        and (target, "supervisory") in label_frames
    ):
        yield "remote_access_to_supervisory", target, "supervisory"
    # Una orden cuenta aunque no se vea la respuesta: ya se ha reconocido su contenido.
    if control and link["oriented"]:
        for label in NOT_CONTROLLERS:
            if (source, label) in label_frames:
                yield "unexpected_control_client", source, label
    if control and link["crosses_zone"]:
        yield "cross_zone_control", None, None
    if link["answered"] and set(zones) == {"IT", "OT"}:
        yield "it_ot_direct", None, None


def build_observations(hosts: list[dict], links: list[dict], assets: Assets) -> list[dict]:
    label_frames = {
        (host["ip"], entry["label"]): min(item["frame"] for item in entry["evidence"])
        for host in hosts
        for entry in host["labels"]
    }
    observations = []
    for link in links:
        zones = assets.zone(link["source_ip"]), assets.zone(link["target_ip"])
        for kind, ip, label in _link_observations(link, zones, label_frames):
            evidence = [
                {"fact": "connection", "ip": link["source_ip"], "frame": link["first_frame"]}
            ]
            if label:
                evidence.append({"fact": label, "ip": ip, "frame": label_frames[ip, label]})
            observations.append(
                {
                    "type": kind,
                    "source_ip": link["source_ip"],
                    "target_ip": link["target_ip"],
                    "oriented": link["oriented"],
                    "service": link["service"],
                    "transport": link["transport"],
                    "port": link["port"],
                    "source_zone": zones[0],
                    "target_zone": zones[1],
                    "answered": link["answered"],
                    "evidence": evidence,
                }
            )
    return observations
