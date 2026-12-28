"""Qué hay por debajo de las conversaciones: ARP, ICMP y las IP que usa cada MAC."""

from dataclasses import dataclass, field

from icsagent.ingest import ek
from icsagent.models import ArpExchange, IcmpExchange, Sender

WINDOW = 10  # segundos
MAX_FRAMES = 10
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
ARP_REQUEST, ARP_REPLY = "1", "2"


class ExchangeTable:
    """Agrupa los mensajes ARP e ICMP iguales entre los mismos equipos."""

    def __init__(self) -> None:
        self._table: dict[tuple, ArpExchange | IcmpExchange] = {}

    def add(self, layers: dict) -> None:
        names = ek.protocols(layers)
        if "arp" in names:
            kind, key = ArpExchange, _arp(layers)
        elif "icmp" in names:
            kind, key = IcmpExchange, _icmp(layers)
        else:
            return
        if key is None:
            return
        time = layers["frame"]["frame_frame_time_epoch"]
        item = self._table.get((kind, key))
        if item is None:
            self._table[kind, key] = kind(*key, 1, ek.frame_number(layers), time, time)
        else:
            item.packets += 1
            item.last_time = time

    def records(self, kind: type) -> list:
        return [item for item in self._table.values() if isinstance(item, kind)]


def _arp(layers: dict) -> tuple | None:
    header = layers.get("arp", {})
    operation = header.get("arp_arp_opcode")
    target = header.get("arp_arp_dst_proto_ipv4")
    if operation not in (ARP_REQUEST, ARP_REPLY) or target is None:
        return None
    source_mac, _ = ek.macs(layers)
    return source_mac, header["arp_arp_src_proto_ipv4"], target, operation == ARP_REQUEST


def _icmp(layers: dict) -> tuple | None:
    header = (ek.as_list(layers.get("icmp")) or [{}])[0]
    addresses = ek.icmp_ipv4(layers)
    if addresses is None or "icmp_icmp_code" not in header:
        return None
    return *addresses, int(header["icmp_icmp_type"]), int(header["icmp_icmp_code"])


def _to_a_group(ip: str, mac: str | None) -> bool:
    """Difusión o multidifusión. No se mira el bit de grupo de la MAC, que puede ser inventada."""
    return mac == BROADCAST_MAC or 224 <= int(ip.partition(".")[0]) < 240


def _peak(times: list[float]) -> int:
    """Cuántos caben, como máximo, en la ventana."""
    times = sorted(times)
    start = best = 0
    for end, time in enumerate(times):
        while time - times[start] >= WINDOW:
            start += 1
        best = max(best, end - start + 1)
    return best


@dataclass
class _Card:
    first_frame: int
    packets: int = 0
    # Hora y frame en que esta MAC usa cada IP por primera vez.
    seen: dict[str, tuple[float, int]] = field(default_factory=dict)


class SenderTable:
    """Separa las IP que dialogan de las mudas.

    Quien inventa una IP no recibe lo que le envían, así que no puede contestarlo: una IP es
    muda si nunca envía nada después de recibir algo.
    """

    def __init__(self) -> None:
        self._cards: dict[str, _Card] = {}
        self._reached: set[str] = set()
        self._talking: set[str] = set()

    def add(self, layers: dict) -> None:
        source_mac, target_mac = ek.macs(layers)
        addresses = ek.outer_ipv4(layers)
        if source_mac is None or addresses is None:
            return
        source, target = addresses
        frame = ek.frame_number(layers)
        card = self._cards.setdefault(source_mac, _Card(frame))
        card.packets += 1
        if _to_a_group(target, target_mac):
            return
        if source not in card.seen:
            card.seen[source] = float(layers["frame"]["frame_frame_time_relative"]), frame
        if source in self._reached:
            self._talking.add(source)
        self._reached.add(target)

    def records(self) -> list[Sender]:
        found = []
        for mac, card in self._cards.items():
            silent = [first for ip, first in card.seen.items() if ip not in self._talking]
            found.append(
                Sender(
                    mac=mac,
                    first_frame=card.first_frame,
                    packets=card.packets,
                    ips=[ip for ip in card.seen if ip in self._talking],
                    silent_ips=len(silent),
                    silent_peak=_peak([time for time, _ in silent]),
                    silent_frames=[frame for _, frame in silent[:MAX_FRAMES]],
                )
            )
        return found
