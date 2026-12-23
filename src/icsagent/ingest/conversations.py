"""Agrupa los paquetes TCP y UDP en conversaciones."""

from icsagent.ingest import ek
from icsagent.models import Conversation

NAMES = {"mbtcp": "modbus"}


def _protocol(layers: dict, transport: str) -> str | None:
    """Protocolo situado justo encima del transporte, o None si tshark no lo reconoce."""
    names = ek.protocols(layers)
    above = names[len(names) - names[::-1].index(transport) :]
    if not above or above[0] == "data" or above[0].startswith("_ws"):
        return None
    return NAMES.get(above[0], above[0])


class ConversationTable:
    def __init__(self) -> None:
        self._table: dict[tuple[str, int], Conversation] = {}

    def add(self, layers: dict) -> None:
        transport = ek.transport(layers)
        if transport is None:
            return
        syn = syn_ack = False
        if transport == "tcp":
            tcp = ek.as_list(layers["tcp"])[-1]
            syn = tcp["tcp_tcp_flags_syn"] and not tcp["tcp_tcp_flags_ack"]
            syn_ack = tcp["tcp_tcp_flags_syn"] and tcp["tcp_tcp_flags_ack"]

        number = ek.frame_number(layers)
        key = (transport, ek.stream(layers, transport))
        item = self._table.get(key)
        if item is None:
            ends = ek.endpoints(layers, transport)
            if syn_ack:  # quien responde al SYN es el servidor
                ends = {
                    "src_ip": ends["dst_ip"],
                    "src_port": ends["dst_port"],
                    "dst_ip": ends["src_ip"],
                    "dst_port": ends["src_port"],
                }
            seen = False if transport == "tcp" else None
            item = Conversation(
                transport, key[1], **ends, first_frame=number, syn_seen=seen, syn_ack_seen=seen
            )
            self._table[key] = item

        item.protocol = item.protocol or _protocol(layers, transport)
        item.last_frame = number
        item.packets += 1
        item.bytes += int(layers["frame"]["frame_frame_len"])
        item.syn_seen = item.syn_seen or syn if transport == "tcp" else None
        item.syn_ack_seen = item.syn_ack_seen or syn_ack if transport == "tcp" else None

    def records(self) -> list[Conversation]:
        return sorted(self._table.values(), key=lambda item: item.first_frame)
