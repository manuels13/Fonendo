"""IP inventadas: las que envían paquetes, pero no pertenecen a ningún equipo."""

from collections import Counter
from collections.abc import Iterable
from ipaddress import ip_address

from icsagent.inventory.assets import Assets

# IP mudas nuevas tras una sola MAC en 10 s. En las capturas medidas, 1 como máximo sin ataque
# y 2000 o más con él.
SILENT_PEAK = 100


def find_forged(senders: Iterable[dict]) -> list[dict]:
    """Las MAC tras las que aparecen IP inventadas. La MAC también puede ser copiada."""
    return [
        {
            "mac": item["mac"],
            "silent_ips": item["silent_ips"],
            "silent_peak": item["silent_peak"],
            "ips": item["ips"],
            "frames": item["silent_frames"],
        }
        for item in senders
        if item["silent_peak"] >= SILENT_PEAK
    ]


def forged_ips(capture: dict, forged: Iterable[dict], assets: Assets) -> set[str]:
    """Las IP que no son de ningún equipo, ni como origen ni como destino."""
    suspects = {item["mac"] for item in forged}
    if not suspects:
        return set()
    sources = _forged_sources(capture, suspects, assets)
    return sources | _forged_targets(capture["conversations"], sources, assets)


def _can_be_forged(ip: str, assets: Assets) -> bool:
    # `senders` solo cuenta IPv4.
    return ip_address(ip).version == 4 and not assets.declares(ip)


def _forged_sources(capture: dict, suspects: set[str], assets: Assets) -> set[str]:
    """Ante la duda se conserva: basta con que dialogue, que use otra MAC o que envíe más de un
    paquete en una conversación. Esto último salva a los equipos reales si la captura solo
    recoge un sentido del tráfico."""
    real = {ip for item in capture["senders"] for ip in item["ips"]}
    sent: set[str] = set()
    for item in capture["conversations"]:
        for side in ("src", "dst"):
            ip, packets = item[f"{side}_ip"], item[f"{side}_packets"]
            if packets:
                sent.add(ip)
            if packets > 1 or not set(item[f"{side}_macs"]) <= suspects:
                real.add(ip)
    return {ip for ip in sent - real if _can_be_forged(ip, assets)}


def _forged_targets(conversations: list[dict], sources: set[str], assets: Assets) -> set[str]:
    """Destinos que nunca envían nada y a los que solo llama una vez una IP inventada."""
    calls = Counter(item["dst_ip"] for item in conversations)
    calls.update(item["src_ip"] for item in conversations)
    return {
        item["dst_ip"]
        for item in conversations
        if item["src_ip"] in sources
        and not item["dst_packets"]
        and calls[item["dst_ip"]] == 1
        and _can_be_forged(item["dst_ip"], assets)
    }
