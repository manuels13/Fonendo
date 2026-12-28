"""Órdenes que tshark no reconoce por cómo se reparten entre segmentos."""

import struct

import pytest
from scapy.all import ICMP, IP, TCP, IPv6, RawPcapWriter, raw, wrpcap

from icsagent import detection, inventory
from icsagent.ingest import ingest
from tests.fixtures import pcaps
from tests.fixtures.pcaps import adu

WRITE = adu(1, 1, struct.pack(">BHH", 6, 6, 500))
READ = adu(2, 1, struct.pack(">BHH", 3, 0, 1))
ANSWER = adu(2, 1, bytes([3, 2, 0, 9]))


def split(session, data: bytes, size: int = 1, send: str = "request"):
    for start in range(0, len(data), size):
        getattr(session, send)(data[start : start + size])
    return session


def read(tmp_path, *sessions, **options) -> tuple[list[dict], list[bool], list[str]]:
    result = ingest(pcaps.write(tmp_path / "c.pcap", *sessions), **options)
    states = [item["undissected"] for item in result["conversations"]]
    return result["modbus"], states, result["meta"]["warnings"]


def orders(records) -> list[tuple]:
    return [(item["frame"], item["transaction_id"], item["values"]) for item in records]


@pytest.mark.parametrize("size", [1, 3, 5, 7])
def test_split_order_reads_like_a_whole_one(tmp_path, tshark, size):
    whole = pcaps.TcpSession().handshake().request(WRITE).response(WRITE)
    parts = split(split(pcaps.TcpSession().handshake(), WRITE, size), WRITE, size, "response")

    expected, *_ = read(tmp_path, whole)
    records, undissected, warnings = read(tmp_path, parts)

    # Solo cambia dónde está: el frame es el del segmento que completa la orden.
    segments = -(-len(WRITE) // size)
    assert [item["frame"] for item in records] == [3 + segments, 3 + 2 * segments]
    assert records[1]["request_frame"] == records[0]["frame"]
    same = {"frame": 0, "timestamp": "", "request_frame": None}
    assert [item | same for item in records] == [item | same for item in expected]
    assert (undissected, warnings) == ([False], [])


def test_split_order_keeps_the_time_format(tmp_path, tshark):
    records, *_ = read(tmp_path, split(pcaps.TcpSession().handshake(), WRITE))

    assert records[0]["timestamp"] == "2023-11-14T22:13:20.140000000Z"


def test_split_order_on_another_port(tmp_path, tshark):
    session = split(pcaps.TcpSession(server=("10.0.0.20", 5020)).handshake(), WRITE)

    records, *_ = read(tmp_path, session, modbus_ports=[5020])

    assert orders(records) == [(15, 1, [500])]


def test_split_orders_of_several_connections_are_not_mixed(tmp_path, tshark):
    first = split(pcaps.TcpSession().handshake(), WRITE)
    second = split(pcaps.TcpSession(client=("10.0.0.8", 49152)).handshake(), READ)
    whole = pcaps.TcpSession(client=("10.0.0.7", 49152)).handshake().request(READ).response(ANSWER)

    records, undissected, _ = read(tmp_path, first, second, whole)

    assert [(item["src_ip"], item["tcp_stream"]) for item in records] == [
        ("10.0.0.9", 0),
        ("10.0.0.8", 1),
        ("10.0.0.7", 2),
        ("10.0.0.20", 2),
    ]
    assert undissected == [False] * 3


def test_whole_orders_next_to_a_split_one_are_not_repeated(tmp_path, tshark):
    session = pcaps.TcpSession().handshake().request(READ).response(ANSWER)
    split(session, WRITE).request(READ).request(READ)

    records, undissected, _ = read(tmp_path, session)

    assert orders(records) == [
        (4, 2, None),
        (5, 2, None),
        (17, 1, [500]),
        (18, 2, None),
        (19, 2, None),
    ]
    assert undissected == [False]


def test_disordered_segments(tmp_path, tshark):
    session = pcaps.TcpSession().handshake().request(READ).request(WRITE).response(ANSWER)
    session.packets[3], session.packets[4] = session.packets[4], session.packets[3]

    records, undissected, _ = read(tmp_path, session)

    assert orders(records) == [(4, 1, [500]), (5, 2, None), (6, 2, None)]
    assert records[2]["request_frame"] == 5
    assert undissected == [False]


def test_repeated_segments_do_not_repeat_the_order(tmp_path, tshark):
    session = split(pcaps.TcpSession().handshake(), WRITE)
    session.packets.insert(6, session.packets[5].copy())

    records, undissected, _ = read(tmp_path, session)

    assert orders(records) == [(16, 1, [500])]
    assert undissected == [False]


def test_orders_before_a_lost_segment_are_read(tmp_path, tshark):
    session = split(split(pcaps.TcpSession().handshake(), WRITE), WRITE).request(READ)
    del session.packets[25]  # un byte del valor: el resto seguiría pareciendo una orden

    records, undissected, warnings = read(tmp_path, session)

    # La segunda orden no se puede recomponer. La última la lee tshark.
    assert orders(records) == [(15, 1, [500]), (27, 2, None)]
    assert undissected == [True]
    assert warnings == ["tráfico Modbus sin interpretar en los streams TCP: 0"]


@pytest.mark.parametrize(
    "other",
    [b"\xff" * 20, WRITE[:3] + b"\x05" + WRITE[4:], WRITE[:4] + b"\x10\x01" + bytes(20)],
    ids=["cualquiera", "otro_protocolo", "demasiado_larga"],
)
def test_bytes_that_are_not_modbus_do_not_hide_the_orders_before(tmp_path, tshark, other):
    session = split(pcaps.TcpSession().handshake(), WRITE + other)

    records, undissected, _ = read(tmp_path, session)

    assert orders(records) == [(15, 1, [500])]
    assert undissected == [True]


def test_connection_joined_halfway_is_not_guessed(tmp_path, tshark):
    # Sin el principio no se sabe dónde empieza una orden: unos datos pueden parecerlo.
    session = split(pcaps.TcpSession(), WRITE + b"\xff" * 20)

    records, undissected, _ = read(tmp_path, session)

    assert (records, undissected) == ([], [True])


def test_connection_joined_halfway_is_read_if_everything_fits(tmp_path, tshark):
    records, undissected, _ = read(tmp_path, split(pcaps.TcpSession(), WRITE + READ))

    assert [item["transaction_id"] for item in records] == [1, 2]
    assert undissected == [False]


def test_warning_does_not_list_every_connection(tmp_path, tshark):
    sessions = [
        pcaps.TcpSession(client=("10.0.0.9", 50000 + n)).handshake().request(b"\xff" * 9)
        for n in range(12)
    ]

    *_, warnings = read(tmp_path, *sessions)

    assert warnings == [
        "tráfico Modbus sin interpretar en los streams TCP: 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 y 2 más"
    ]


@pytest.mark.parametrize(
    ("seconds", "fraction", "expected"),
    [
        (2**32 - 1, 0, "2106-02-07T06:28:15.000000000Z"),
        (1_700_000_000, 4_000_000_000, None),  # más de un segundo de microsegundos
    ],
)
def test_date_of_a_split_order_may_be_impossible(tmp_path, tshark, seconds, fraction, expected):
    capture = tmp_path / "c.pcap"
    with RawPcapWriter(str(capture), linktype=1) as writer:
        writer.write_header(None)
        for packet in split(pcaps.TcpSession().handshake(), WRITE).packets:
            data = raw(packet)
            writer.write_packet(data, sec=seconds, usec=fraction, wirelen=len(data))

    result = ingest(capture)

    assert orders(result["modbus"]) == [(15, 1, [500])]
    assert result["modbus"][0]["timestamp"] == expected
    assert result["conversations"][0]["last_time"] == expected
    # Sin hora también se puede analizar.
    assert detection.build(result, inventory.build(result))["findings"]


def test_date_beyond_32_bits(tmp_path, tshark):
    def block(kind: int, body: bytes) -> bytes:
        body += bytes(-len(body) % 4)
        size = struct.pack("<I", len(body) + 12)
        return struct.pack("<I", kind) + size + body + size

    time = 7_258_118_400 * 10**6  # año 2200
    content = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    content += block(1, struct.pack("<HHI", 1, 0, 65535))
    for packet in split(pcaps.TcpSession().handshake(), WRITE).packets:
        data = raw(packet)
        header = struct.pack("<IIIII", 0, time >> 32, time & 0xFFFFFFFF, len(data), len(data))
        content += block(6, header + data)
    capture = tmp_path / "c.pcapng"
    capture.write_bytes(content)

    (record,) = ingest(capture)["modbus"]

    assert record["timestamp"] == "2200-01-01T00:00:00.000000000Z"


@pytest.mark.parametrize(
    "outer",
    [
        pcaps.ETHERNET / IPv6(src="fd00::1", dst="fd00::2"),
        pcaps.ETHERNET
        / IP(src="1.1.1.1", dst="2.2.2.2", proto=41)
        / IPv6(src="fd00::1", dst="fd00::2"),
    ],
    ids=["ipv6", "ipv6_en_ipv4"],
)
def test_split_order_has_the_addresses_of_its_connection(tmp_path, tshark, outer):
    session = split(pcaps.TcpSession(), WRITE)
    packets = [outer / packet[TCP].copy() for packet in session.packets]
    for index, packet in enumerate(packets):
        packet.time = 1_700_000_000 + index
    capture = tmp_path / "c.pcap"
    wrpcap(str(capture), packets)

    result = ingest(capture)

    (record,), (connection,) = result["modbus"], result["conversations"]
    ends = ("src_ip", "src_port", "dst_ip", "dst_port")
    assert [record[name] for name in ends] == ["fd00::1", 49152, "fd00::2", 502]
    assert [record[name] for name in ends] == [connection[name] for name in ends]


def test_connection_with_split_orders_is_recognized_as_modbus(tmp_path, tshark):
    whole = pcaps.TcpSession().handshake().request(WRITE).response(WRITE)
    parts = split(split(pcaps.TcpSession().handshake(), WRITE), WRITE, send="response")

    def protocols(session):
        (record,) = ingest(pcaps.write(tmp_path / "c.pcap", session))["conversations"]
        return record["protocol"], record["protocols"]

    assert protocols(parts) == protocols(whole)


def test_segment_quoted_in_an_icmp_error_is_not_traffic(tmp_path, tshark):
    session = split(pcaps.TcpSession().handshake(), WRITE)
    quoted = session.packets[3][IP].copy()
    quoted[TCP].remove_payload()
    # Cita otro contenido: si contara, cambiaría la orden.
    error = pcaps.ETHERNET / IP(src="10.0.0.20", dst="10.0.0.9") / ICMP(type=3, code=3)
    error = error / quoted / WRITE.replace(WRITE[-2:], b"\x00\x07")
    error.time = session.packets[2].time
    session.packets.insert(3, error)

    records, *_ = read(tmp_path, session)

    assert orders(records) == [(16, 1, [500])]


LONG = ANSWER[:4] + b"\x00\x1e" + ANSWER[6:]  # dice llevar 30 bytes y lleva 5
EXTRA = ANSWER + b"\x23\x60\x4a"


def malformed(tmp_path, session) -> tuple[int | None, int | None]:
    (record,) = ingest(pcaps.write(tmp_path / "c.pcap", session))["conversations"]
    return record["src_malformed_frame"], record["dst_malformed_frame"]


@pytest.mark.parametrize("answer", [LONG, EXTRA], ids=["promete_de_más", "sobran_bytes"])
def test_answer_that_breaks_the_format(tmp_path, tshark, answer):
    session = pcaps.TcpSession().handshake().request(READ).response(answer).close()

    assert malformed(tmp_path, session) == (None, 5)


def test_request_that_breaks_the_format(tmp_path, tshark):
    session = pcaps.TcpSession().handshake().request(READ).response(ANSWER).request(b"\xff" * 9)

    # Una cabecera imposible lo es aunque la conexión siga abierta.
    assert malformed(tmp_path, session) == (6, None)


def test_length_that_no_equipment_uses(tmp_path, tshark):
    # Los datos no llegan a los 4097 bytes que anuncia, y la conexión sigue abierta.
    session = pcaps.TcpSession().handshake().request(READ).request(b"\0\3\0\0\x10\1" + bytes(9))

    assert malformed(tmp_path, session) == (5, None)


def test_frame_that_breaks_the_format_when_it_arrives_split(tmp_path, tshark):
    session = split(pcaps.TcpSession().handshake(), WRITE + b"\xff" * 9)

    assert malformed(tmp_path, session) == (4 + len(WRITE), None)


def test_order_cut_by_the_end_of_the_capture_is_not_malformed(tmp_path, tshark):
    # Sin el cierre no se sabe si el resto llegó después.
    session = pcaps.TcpSession().handshake().request(READ).response(LONG)

    assert malformed(tmp_path, session) == (None, None)


def test_order_with_a_lost_segment_is_not_malformed(tmp_path, tshark):
    session = split(pcaps.TcpSession().handshake(), WRITE, 5).close()
    del session.packets[5]  # el último de los tres

    assert malformed(tmp_path, session) == (None, None)


def test_order_with_its_first_segment_lost_is_not_malformed(tmp_path, tshark):
    session = split(pcaps.TcpSession().handshake(), WRITE, 5).close()
    del session.packets[3]

    assert malformed(tmp_path, session) == (None, None)


def test_connection_joined_halfway_is_not_malformed(tmp_path, tshark):
    session = split(pcaps.TcpSession(), WRITE[5:] + WRITE + b"\xff" * 9).close()

    assert malformed(tmp_path, session) == (None, None)


def test_data_sent_to_whoever_does_not_answer_is_not_malformed(tmp_path, tshark):
    session = pcaps.TcpSession().handshake().request(b"\xff" * 9)
    del session.packets[1]  # nadie aceptó la conexión

    assert malformed(tmp_path, session) == (None, None)


def test_keepalive_is_not_malformed(tmp_path, tshark):
    session = pcaps.TcpSession().handshake()
    for sender in (session.client, session.server):  # un byte cualquiera, ya confirmado
        session.seq[sender] -= 1
        session._add(sender, "A", b"\0")
    session.request(READ).response(ANSWER).close()

    assert malformed(tmp_path, session) == (None, None)


def test_data_in_the_first_packet_is_not_malformed(tmp_path, tshark):
    session = pcaps.TcpSession()
    session._add(session.client, "S", READ)
    session._add(session.server, "SA")
    split(session, WRITE).response(ANSWER).close()

    assert malformed(tmp_path, session) == (None, None)


def test_opening_seen_on_one_side_does_not_prove_the_other(tmp_path, tshark):
    session = split(pcaps.TcpSession().handshake(), WRITE + WRITE, 5).close()
    del session.packets[3], session.packets[0]  # el SYN y los primeros datos

    assert malformed(tmp_path, session) == (None, None)


def test_connection_joined_halfway_is_read_even_if_its_end_was_lost(tmp_path, tshark):
    session = split(pcaps.TcpSession(), WRITE).request(READ).close()
    del session.packets[len(WRITE)]

    records, *_ = read(tmp_path, session)

    assert [item["transaction_id"] for item in records] == [1]


def test_close_quoted_in_an_icmp_error_is_not_a_close(tmp_path, tshark):
    session = pcaps.TcpSession().handshake().request(WRITE[:5])
    session._add(session.client, "FA")
    error = pcaps.ETHERNET / IP(src="10.0.0.20", dst="10.0.0.9") / ICMP(type=3, code=3)
    error = error / session.packets[4][IP].copy()
    error[TCP].seq = 6  # tshark no la hace relativa: así coincide con el final de los datos
    error.time = session.packets[4].time
    session.packets[4] = error

    assert malformed(tmp_path, session) == (None, None)


@pytest.mark.parametrize("size", [40, 46, 48, 52])
def test_opening_with_its_header_cut(tmp_path, tshark, size):
    other = pcaps.TcpSession(client=("10.0.0.8", 49152)).handshake().packets[:1]
    capture = tmp_path / "c.pcap"
    with RawPcapWriter(str(capture), linktype=1) as writer:
        writer.write_header(None)
        for packet in split(pcaps.TcpSession().handshake(), WRITE).packets:
            writer.write_packet(raw(packet), sec=1)
        data = raw(other[0])
        writer.write_packet(data[:size], sec=1, wirelen=len(data))

    assert orders(ingest(capture)["modbus"]) == [(15, 1, [500])]


def test_message_longer_than_the_standard_is_not_malformed(tmp_path, tshark):
    # Los equipos de Schneider negocian su propio máximo para la función 90.
    long = adu(3, 0, bytes([90]) + bytes(1000))
    session = split(split(pcaps.TcpSession().handshake(), WRITE), long, 500).request(READ)

    result = ingest(pcaps.write(tmp_path / "c.pcap", session))

    assert [item["function_code"] for item in result["modbus"]] == [6, 90, 3]
    (record,) = result["conversations"]
    assert (record["undissected"], record["src_malformed_frame"]) == (False, None)
