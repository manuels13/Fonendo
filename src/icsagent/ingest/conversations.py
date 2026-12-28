"""Agrupa los paquetes TCP y UDP en conversaciones."""

from collections.abc import Collection, Iterable

from icsagent.ingest import ek
from icsagent.models import Conversation

NAMES = {"mbtcp": "modbus"}


def _protocols(layers: dict, transport: str) -> list[str]:
    """Protocolos reconocidos sobre el transporte, del más externo al más interno."""
    names = ek.protocols(layers)
    above = names[len(names) - names[::-1].index(transport) :]
    return [NAMES.get(n, n) for n in above if n != "data" and not n.startswith("_ws")]


def _add_new(known: list[str], values: Iterable[str | None]) -> None:
    for value in values:
        if value is not None and value not in known:
            known.append(value)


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
        time = layers["frame"]["frame_frame_time_epoch"]
        ends = ek.endpoints(layers, transport)
        sender = (ends["src_ip"], ends["src_port"])
        key = (transport, ek.stream(layers, transport))
        item = self._table.get(key)
        if item is None:
            if syn_ack:  # quien responde al SYN es el servidor
                ends = {
                    "src_ip": ends["dst_ip"],
                    "src_port": ends["dst_port"],
                    "dst_ip": ends["src_ip"],
                    "dst_port": ends["src_port"],
                }
            seen = False if transport == "tcp" else None
            item = Conversation(
                transport,
                key[1],
                **ends,
                first_frame=number,
                first_time=time,
                syn_seen=seen,
                syn_ack_seen=seen,
            )
            self._table[key] = item

        source_mac, target_mac = ek.macs(layers)
        payload = ek.payload_bytes(layers, transport)
        if sender == (item.src_ip, item.src_port):
            item.src_packets += 1
            item.src_payload_bytes += payload
        else:
            item.dst_packets += 1
            item.dst_payload_bytes += payload
            source_mac, target_mac = target_mac, source_mac
        _add_new(item.src_macs, [source_mac])
        _add_new(item.dst_macs, [target_mac])

        _add_new(item.protocols, _protocols(layers, transport))
        item.protocol = item.protocols[0] if item.protocols else None
        item.last_frame = number
        item.last_time = time
        item.packets += 1
        item.bytes += int(layers["frame"]["frame_frame_len"])
        item.syn_seen = item.syn_seen or syn if transport == "tcp" else None
        item.syn_ack_seen = item.syn_ack_seen or syn_ack if transport == "tcp" else None

    def mark_modbus(self, streams: Collection[int]) -> None:
        """Conexiones donde el Modbus solo se reconoció al recomponer sus órdenes."""
        for stream in streams:
            item = self._table["tcp", stream]
            _add_new(item.protocols, ["modbus"])
            item.protocol = item.protocols[0]

    def mark_malformed(self, stream: int, sender: tuple[str, int], frame: int) -> None:
        item = self._table["tcp", stream]
        if not item.syn_ack_seen:  # no consta que la conexión llegara a abrirse
            return
        if sender == (item.src_ip, item.src_port):
            item.src_malformed_frame = frame
        else:
            item.dst_malformed_frame = frame

    def mark_undissected(self, ports: Collection[int], streams: Collection[int]) -> None:
        unread = set(streams)
        for (transport, stream), item in self._table.items():
            if transport == "tcp" and {item.src_port, item.dst_port} & set(ports):
                item.undissected = stream in unread

    def records(self) -> list[Conversation]:
        return sorted(self._table.values(), key=lambda item: item.first_frame)
