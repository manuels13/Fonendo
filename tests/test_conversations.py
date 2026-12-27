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
            "protocols": ["modbus"],
            "first_frame": 1,
            "last_frame": 4,
            "first_time": "2023-11-14T22:13:20.000000000Z",
            "last_time": "2023-11-14T22:13:20.030000000Z",
            "src_macs": ["02:00:00:00:00:01"],
            "dst_macs": ["02:00:00:00:00:02"],
            "packets": 4,
            "bytes": 54 * 3 + 66,
            "src_payload_bytes": 12,
            "dst_payload_bytes": 0,
            "syn_seen": True,
            "syn_ack_seen": True,
            "undissected": False,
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
    assert record["undissected"] is None
    assert (record["src_payload_bytes"], record["dst_payload_bytes"]) == (27, 0)


def test_payload_bytes_follow_the_client_when_capture_starts_at_syn_ack(tmp_path, tshark):
    session = pcaps.TcpSession().handshake()
    del session.packets[0]
    session.request(pcaps.adu(1, 1, bytes([3, 0, 0, 0, 1])))
    session.response(pcaps.adu(1, 1, bytes([3, 2, 0, 7])))

    (record,) = conversations(tmp_path, session)

    assert (record["src_payload_bytes"], record["dst_payload_bytes"]) == (12, 11)


def test_s7_is_identified_behind_its_transport(tmp_path, tshark):
    setup = bytes.fromhex("0300001902f08032010000000000080000f0000001000101e0")
    session = pcaps.TcpSession(server=("10.0.0.30", 102)).handshake().request(setup)

    (record,) = conversations(tmp_path, session)

    assert record["protocols"] == ["tpkt", "cotp", "s7comm"]


def test_every_mac_of_an_endpoint_is_kept(tmp_path, tshark):
    session = pcaps.TcpSession().handshake()
    session.packets[2]["Ether"].src = "02:00:00:00:00:99"

    (record,) = conversations(tmp_path, session)

    assert record["src_macs"] == ["02:00:00:00:00:01", "02:00:00:00:00:99"]


def test_undissected_modbus_is_marked(tmp_path, tshark):
    order = pcaps.adu(1, 1, bytes([3, 0, 0, 0, 1]))
    split = pcaps.TcpSession().handshake().request(order[:5]).request(order[5:])
    whole = pcaps.TcpSession(client=("10.0.0.9", 50000)).handshake().request(order)

    records = conversations(tmp_path, split, whole)

    assert [record["undissected"] for record in records] == [True, False]
