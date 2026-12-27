"""Los campos sueltos y las capas enteras de tshark deben dar el mismo resultado."""

import struct

import pytest
from scapy.all import ICMP, IP, TCP, UDP, Dot1Q, Ether, IPv6, Raw, RawPcapWriter, raw, wrpcap

from icsagent.ingest import ingest, runner
from tests.fixtures import pcaps

ETHERNET = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
INNER = (
    IP(src="10.0.0.9", dst="10.0.0.20") / TCP(sport=50000, dport=80, flags="PA", seq=5) / b"hola"
)


def both_ways(capture, monkeypatch) -> tuple[dict, dict]:
    result = ingest(capture)
    monkeypatch.setattr(runner, "DETAILED", "frame")  # capas enteras de todos los paquetes
    return result, ingest(capture)


@pytest.mark.parametrize(
    "packet",
    [
        ETHERNET / INNER,
        ETHERNET / Dot1Q(vlan=5) / INNER,
        ETHERNET / IP(src="1.1.1.1", dst="2.2.2.2") / INNER,
        ETHERNET / IPv6(src="fd00::1", dst="fd00::2") / INNER,
        ETHERNET / IPv6(src="fd00::1", dst="fd00::2") / UDP(sport=5000, dport=5001) / b"x",
        ETHERNET / IP(src="10.0.0.20", dst="10.0.0.9") / ICMP(type=3, code=3) / INNER,
        ETHERNET / IP(src="10.0.0.9", dst="10.0.0.20") / TCP(sport=50000, dport=80, flags="S"),
        ETHERNET / Raw(b"\x00" * 50),
    ],
    ids=["tcp", "vlan", "tunel", "4en6", "udp6", "icmp", "syn", "sin-ip"],
)
def test_same_result(tmp_path, monkeypatch, tshark, packet):
    packet.time = 1_700_000_000.25
    capture = tmp_path / "c.pcap"
    wrpcap(str(capture), [packet])

    selected, complete = both_ways(capture, monkeypatch)

    assert selected == complete


def test_same_result_with_packets_cut_at_any_point(tmp_path, monkeypatch, tshark):
    capture = tmp_path / "c.pcap"
    data = raw(ETHERNET / INNER)
    with RawPcapWriter(str(capture), linktype=1) as writer:
        writer.write_header(None)
        for size in range(1, len(data) + 1):
            writer.write_packet(data[:size], sec=1_700_000_000, usec=size, wirelen=len(data))

    selected, complete = both_ways(capture, monkeypatch)

    assert selected == complete
    assert selected["meta"]["packets"] == len(data)


def test_order_is_kept_when_both_reads_alternate(tmp_path, tshark):
    order = pcaps.adu(1, 1, struct.pack(">BHH", 3, 0, 2))
    session = pcaps.TcpSession().handshake().request(order).handshake().request(order)

    frames = [
        int(layers["frame"]["frame_frame_number"])
        for layers in runner.iter_packets(tshark, pcaps.write(tmp_path / "c.pcap", session), [], [])
    ]

    assert frames == list(range(1, 9))


def test_failure_of_the_detailed_read_is_not_silent(tmp_path, monkeypatch, tshark):
    monkeypatch.setattr(runner, "DETAILED", "campo.que.no.existe")
    capture = pcaps.write(tmp_path / "c.pcap", pcaps.TcpSession().handshake())

    with pytest.raises(runner.IngestError, match="detalle"):
        ingest(capture)
