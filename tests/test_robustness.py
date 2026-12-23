import struct

import pytest
from scapy.all import RawPcapWriter

from icsagent.cli import main
from icsagent.ingest import ingest
from tests.fixtures import pcaps


def modbus_session() -> pcaps.TcpSession:
    session = pcaps.TcpSession().handshake()
    for number in range(1, 4):
        session.request(pcaps.adu(number, 1, struct.pack(">BHH", 3, 0, 2)))
    return session


def test_file_cut_in_the_middle_keeps_readable_part(tmp_path, tshark):
    capture = pcaps.write(tmp_path / "c.pcap", modbus_session())
    capture.write_bytes(capture.read_bytes()[:-10])

    result = ingest(capture)

    assert len(result["modbus"]) == 2
    (warning,) = result["meta"]["warnings"]
    assert "truncada" in warning
    assert str(tmp_path) not in warning


def write_cut(path, packet: bytes, lengths) -> None:
    """Escribe el mismo paquete varias veces, cortado en cada longitud indicada."""
    with RawPcapWriter(str(path), linktype=1) as writer:
        writer.write_header(None)
        for length in lengths:
            writer.write_packet(packet[:length], sec=1, usec=length, wirelen=len(packet))


def test_packet_cut_by_snaplen_is_reported(tmp_path, tshark):
    capture = tmp_path / "c.pcap"
    write_cut(capture, bytes(modbus_session().packets[3]), [62])

    assert "paquetes capturados a medias: 1" in ingest(capture)["meta"]["warnings"]


@pytest.mark.parametrize(
    "payload",
    [
        pcaps.adu(1, 1, struct.pack(">BHHBHH", 16, 5, 2, 4, 11, 12)),
        pcaps.adu(1, 1, struct.pack(">BHHH", 22, 4, 0xF2, 0x25)),
        pcaps.adu(1, 1, struct.pack(">BHHHHBHH", 23, 3, 6, 14, 2, 4, 255, 254)),
        pcaps.tls_record(22, 0x0301, pcaps.client_hello(0x0303, (0x0304,))),
    ],
    ids=["modbus16", "modbus22", "modbus23", "tls"],
)
def test_packet_cut_at_any_point_does_not_break(tmp_path, tshark, payload):
    port = 443 if payload[0] == 22 else 502
    session = pcaps.TcpSession(server=("10.0.0.30", port)).request(payload)
    packet = bytes(session.packets[0])
    capture = tmp_path / "c.pcap"
    write_cut(capture, packet, range(1, len(packet)))

    assert ingest(capture)["meta"]["packets"] == len(packet) - 1


def test_same_capture_gives_same_json(tmp_path, tshark):
    capture = pcaps.write(tmp_path / "c.pcap", modbus_session())
    outputs = [tmp_path / "1.json", tmp_path / "2.json"]
    for out in outputs:
        assert main(["ingest", str(capture), "--out", str(out)]) == 0

    assert outputs[0].read_bytes() == outputs[1].read_bytes()
