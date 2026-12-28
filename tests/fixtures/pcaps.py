"""Pcaps sintéticos para las pruebas. Nada se envía a la red: solo se escriben ficheros."""

import struct
from pathlib import Path

from scapy.all import IP, TCP, Ether, wrpcap

CLIENT = ("10.0.0.9", 49152)
SERVER = ("10.0.0.20", 502)
ETHERNET = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


class TcpSession:
    """Construye los segmentos de una conexión TCP con números de secuencia coherentes."""

    def __init__(self, client=CLIENT, server=SERVER):
        self.client, self.server = client, server
        self.seq = {client: 1000, server: 5000}
        self.macs = {client: "02:00:00:00:00:01", server: "02:00:00:00:00:02"}
        self.packets = []

    def _add(self, sender, flags: str, payload: bytes = b""):
        receiver = self.server if sender == self.client else self.client
        ack = self.seq[receiver] if "A" in flags else 0
        packet = (
            Ether(src=self.macs[sender], dst=self.macs[receiver])
            / IP(src=sender[0], dst=receiver[0])
            / TCP(sport=sender[1], dport=receiver[1], flags=flags, seq=self.seq[sender], ack=ack)
        )
        if payload:
            packet = packet / payload
        packet.time = 1_700_000_000 + len(self.packets) * 0.01
        self.packets.append(packet)
        self.seq[sender] += len(payload) + (1 if "S" in flags or "F" in flags else 0)

    def handshake(self):
        self._add(self.client, "S")
        self._add(self.server, "SA")
        self._add(self.client, "A")
        return self

    def request(self, payload: bytes):
        self._add(self.client, "PA", payload)
        return self

    def response(self, payload: bytes):
        self._add(self.server, "PA", payload)
        return self

    def close(self):
        self._add(self.client, "FA")
        self._add(self.server, "FA")
        return self


def adu(transaction_id: int, unit_id: int, pdu: bytes) -> bytes:
    """Cabecera MBAP seguida de la PDU Modbus."""
    return struct.pack(">HHHB", transaction_id, 0, len(pdu) + 1, unit_id) + pdu


def tls_record(content_type: int, version: int, payload: bytes) -> bytes:
    return struct.pack(">BHH", content_type, version, len(payload)) + payload


def _handshake_message(message_type: int, body: bytes) -> bytes:
    return bytes([message_type]) + len(body).to_bytes(3, "big") + body


def client_hello(version: int, supported: tuple[int, ...] = ()) -> bytes:
    extensions = b""
    if supported:
        versions = b"".join(struct.pack(">H", v) for v in supported)
        extensions = struct.pack(">HHB", 43, len(versions) + 1, len(versions)) + versions
    body = struct.pack(">H", version) + bytes(32) + b"\0" + struct.pack(">HH", 2, 0x1301)
    return _handshake_message(
        1, body + b"\x01\x00" + struct.pack(">H", len(extensions)) + extensions
    )


def server_hello(version: int, selected: int | None = None) -> bytes:
    extensions = struct.pack(">HHH", 43, 2, selected) if selected else b""
    body = struct.pack(">H", version) + bytes(range(32)) + b"\0" + struct.pack(">HB", 0x1301, 0)
    return _handshake_message(2, body + struct.pack(">H", len(extensions)) + extensions)


def write(path: Path, *sessions: TcpSession) -> Path:
    wrpcap(str(path), [p for s in sessions for p in s.packets])
    return path
