import pytest
from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, ICMPv6DestUnreach, IPv6, wrpcap

from icsagent.ingest import ek, ingest
from icsagent.ingest.conversations import ConversationTable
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
            "src_packets": 3,
            "dst_packets": 1,
            "bytes": 54 * 3 + 66,
            "src_payload_bytes": 12,
            "dst_payload_bytes": 0,
            "syn_seen": True,
            "syn_ack_seen": True,
            "undissected": False,
            "src_malformed_frame": None,
            "dst_malformed_frame": None,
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
        pcaps.ETHERNET
        / IP(src="10.0.0.9", dst="10.0.0.53")
        / UDP(sport=5000, dport=53)
        / DNS(qd=DNSQR(qname="plc.local"))
    )
    # Un error ICMP cita la cabecera TCP original: no es una conversación.
    quoted = IP(src="10.0.0.9", dst="10.0.0.20") / TCP(sport=1, dport=502)
    error = pcaps.ETHERNET / IP(src="10.0.0.1", dst="10.0.0.9") / ICMP(type=3, code=1) / quoted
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
    unknown = pcaps.TcpSession().handshake().request(b"\xff" * 9)
    whole = pcaps.TcpSession(client=("10.0.0.9", 50000)).handshake().request(order)

    records = conversations(tmp_path, unknown, whole)

    assert [record["undissected"] for record in records] == [True, False]


def test_reset_counts_as_a_packet_from_the_other_side(tmp_path, tshark):
    session = pcaps.TcpSession()
    session._add(session.client, "S")
    session._add(session.server, "RA")

    (item,) = conversations(tmp_path, session)

    assert (item["src_packets"], item["dst_packets"]) == (1, 1)


def test_sides_are_right_when_the_capture_starts_with_the_answer(tmp_path, tshark):
    session = pcaps.TcpSession()
    session._add(session.server, "SA")

    (item,) = conversations(tmp_path, session)

    assert (item["src_ip"], item["src_packets"], item["dst_packets"]) == ("10.0.0.9", 0, 1)


def test_impossible_time_does_not_stop_the_reading():
    fields = {"frame_number": ["1"], "frame_time_epoch": ["1099511627776.000000000"]}

    assert ek.from_fields(fields)["frame"]["frame_frame_time_epoch"] is None


def fields(protocols: str, **values) -> dict:
    """Campos sueltos de un paquete, tal como los da tshark."""
    return {
        "frame_number": ["1"],
        "frame_time_epoch": ["1700000000.0"],
        "frame_len": ["60"],
        "frame_protocols": [protocols],
        **{name: list(value) for name, value in values.items()},
    }


def test_unknown_payload_is_not_a_protocol():
    table = ConversationTable()
    table.add(
        ek.from_fields(
            fields(
                "eth:ethertype:ip:udp:data",
                ip_src=["10.0.0.9"],
                ip_dst=["10.0.0.20"],
                udp_stream=["0"],
                udp_srcport=["5000"],
                udp_dstport=["5001"],
                udp_length=["12"],
            )
        )
    )

    (item,) = table.records()
    assert (item.protocol, item.protocols, item.src_payload_bytes) == (None, [], 4)


def test_inner_ethernet_of_a_tunnel_does_not_hide_the_captured_link():
    layers = ek.from_fields(
        fields(
            "eth:ethertype:ip:udp:vxlan:eth:ethertype:ip:tcp",
            eth_src=["02:00:00:00:00:01", "02:00:00:00:00:0a"],
            eth_dst=["02:00:00:00:00:02", "02:00:00:00:00:0b"],
        )
    )

    assert ek.macs(layers) == ("02:00:00:00:00:01", "02:00:00:00:00:02")


def test_packet_quoted_inside_an_icmpv6_error_is_not_a_conversation(tmp_path, tshark):
    quoted = IPv6(src="fd00::1", dst="fd00::2") / UDP(sport=5000, dport=5001) / b"hola"
    error = pcaps.ETHERNET / IPv6(src="fd00::2", dst="fd00::1") / ICMPv6DestUnreach() / quoted
    capture = tmp_path / "c.pcap"
    wrpcap(str(capture), [error])

    assert ingest(capture)["conversations"] == []
