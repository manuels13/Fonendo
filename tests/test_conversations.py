import pytest
from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, wrpcap

from icsagent.ingest import ingest
from tests.fixtures import pcaps


def conversations(tmp_path, *sessions) -> list[dict]:
    return ingest(pcaps.write(tmp_path / "c.pcap", *sessions))["conversations"]


def test_modbus_conversation(tmp_path, tshark):
    session = pcaps.TcpSession().handshake()
    session.request(pcaps.adu(1, 1, bytes([3, 0, 0, 0, 1])))

    assert conversations(tmp_path, session) == [
        {
            "transport": "tcp",
            "stream": 0,
            "src_ip": "10.0.0.9",
            "src_port": 49152,
            "dst_ip": "10.0.0.20",
            "dst_port": 502,
            "protocol": "modbus",
            "first_frame": 1,
            "last_frame": 4,
            "packets": 4,
            "bytes": 54 * 3 + 66,
            "syn_seen": True,
            "syn_ack_seen": True,
        }
    ]


@pytest.mark.parametrize(
    ("port", "payload", "protocol"),
    [(23, b"admin\r\n", "telnet"), (21, b"USER admin\r\n", "ftp"), (40000, b"\x01\x02\x03", None)],
)
def test_detected_protocol(tmp_path, tshark, port, payload, protocol):
    session = pcaps.TcpSession(server=("10.0.0.30", port)).handshake().request(payload)

    (record,) = conversations(tmp_path, session)

    assert record["protocol"] == protocol


def test_capture_starting_at_syn_ack_keeps_client_as_source(tmp_path, tshark):
    session = pcaps.TcpSession().handshake()
    del session.packets[0]

    (record,) = conversations(tmp_path, session)

    assert (record["syn_seen"], record["syn_ack_seen"]) == (False, True)
    assert (record["src_port"], record["dst_port"]) == (49152, 502)


def test_unanswered_syn(tmp_path, tshark):
    session = pcaps.TcpSession().handshake()
    del session.packets[1:]

    (record,) = conversations(tmp_path, session)

    assert (record["syn_seen"], record["syn_ack_seen"]) == (True, False)


def test_udp_and_quoted_packets_in_icmp(tmp_path, tshark):
    query = (
        Ether()
        / IP(src="10.0.0.9", dst="10.0.0.53")
        / UDP(sport=5000, dport=53)
        / DNS(qd=DNSQR(qname="plc.local"))
    )
    # Un error ICMP cita la cabecera TCP original: no es una conversación.
    quoted = IP(src="10.0.0.9", dst="10.0.0.20") / TCP(sport=1, dport=502)
    error = Ether() / IP(src="10.0.0.1", dst="10.0.0.9") / ICMP(type=3, code=1) / quoted
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [query, error])

    (record,) = ingest(path)["conversations"]

    assert (record["transport"], record["protocol"]) == ("udp", "dns")
    assert record["syn_seen"] is None
