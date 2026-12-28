"""Qué IP usa cada MAC, y quién pregunta por quién con ARP y ping."""

import struct

import pytest
from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, IPv6, RawPcapWriter, raw, wrpcap

from icsagent.ingest import ingest, network
from tests.fixtures.pcaps import adu

ROUTER = "02:00:00:00:00:01"
PLC = "02:00:00:00:00:02"
BROADCAST = "ff:ff:ff:ff:ff:ff"


def ip(src: str, dst: str, *, mac: str = ROUTER, to: str = PLC, time: float = 0, inside=b""):
    packet = Ether(src=mac, dst=to) / IP(src=src, dst=dst) / inside
    packet.time = 1_700_000_000 + time
    return packet


def senders(tmp_path, *packets) -> dict[str, dict]:
    capture = tmp_path / "c.pcap"
    wrpcap(str(capture), list(packets))
    return {item["mac"]: item for item in ingest(capture)["senders"]}


def test_who_sends_after_receiving_is_real(tmp_path, tshark):
    ping, pong = ICMP(type=8), ICMP(type=0)
    result = senders(
        tmp_path,
        ip("10.0.0.9", "10.0.0.20", inside=ping),
        ip("10.0.0.20", "10.0.0.9", mac=PLC, to=ROUTER, inside=pong),
        ip("10.0.0.9", "10.0.0.20", inside=ping),
        ip("10.0.0.8", "10.0.0.20", inside=ping),  # le contestan, pero no vuelve a hablar
        ip("10.0.0.20", "10.0.0.8", mac=PLC, to=ROUTER, inside=pong),
        ip("10.0.0.20", "10.0.0.7", mac=PLC, to=ROUTER, inside=ping),
        ip("10.0.0.7", "10.0.0.20", inside=pong),  # solo contesta una vez, y basta
    )

    assert result[ROUTER] == {
        "mac": ROUTER,
        "first_frame": 1,
        "packets": 4,
        "ips": ["10.0.0.9", "10.0.0.7"],
        "silent_ips": 1,
        "silent_peak": 1,
        "silent_frames": [4],
    }
    assert (result[PLC]["ips"], result[PLC]["silent_ips"]) == (["10.0.0.20"], 0)


def test_repeating_without_an_answer_is_not_a_dialogue(tmp_path, tshark):
    result = senders(tmp_path, *[ip("10.0.0.9", "10.0.0.20") for _ in range(5)])[ROUTER]

    assert (result["packets"], result["silent_ips"], result["silent_frames"]) == (5, 1, [1])


def test_packets_without_transport_count(tmp_path, tshark):
    # Así son las tramas de macof: IP con el protocolo TCP y nada dentro.
    forged = [ip(f"1.2.{n}.7", f"9.8.{n}.7", time=n / 100) for n in range(30)]
    for packet in forged:
        packet[IP].proto = 6

    result = senders(tmp_path, *forged)[ROUTER]

    assert (result["ips"], result["silent_ips"], result["silent_peak"]) == ([], 30, 30)
    assert result["silent_frames"] == list(range(1, 11))


def test_peak_counts_new_addresses_in_ten_seconds(tmp_path, tshark):
    times = [0, 5, 9.9, 10, 30]
    result = senders(
        tmp_path, *[ip(f"10.0.1.{n}", "10.0.0.20", time=t) for n, t in enumerate(times)]
    )

    assert (result[ROUTER]["silent_ips"], result[ROUTER]["silent_peak"]) == (5, 3)


@pytest.mark.parametrize(
    ("target", "to"),
    [
        ("239.255.255.250", "01:00:5e:7f:ff:fa"),
        ("255.255.255.255", BROADCAST),
        ("10.0.0.255", BROADCAST),
    ],
)
def test_nobody_answers_to_a_group(tmp_path, tshark, target, to):
    packet = ip("10.0.0.9", target, to=to, inside=UDP(sport=5000, dport=1900) / b"hola")

    result = senders(tmp_path, packet)[ROUTER]

    assert (result["packets"], result["ips"], result["silent_ips"]) == (1, [], 0)


MODBUS = TCP(sport=50000, dport=502, flags="PA") / adu(1, 1, struct.pack(">BHH", 3, 0, 2))
INNER = IP(src="10.0.0.9", dst="10.0.0.30")


@pytest.mark.parametrize(
    "inside",
    [
        INNER / TCP(sport=50000, dport=80),
        INNER / MODBUS,  # tshark da las capas enteras, y no solo unos campos
        ICMP(type=3, code=1) / INNER / TCP(sport=50000, dport=502),
    ],
    ids=["tunel", "tunel_modbus", "error_icmp"],
)
def test_the_outer_header_is_the_one_of_the_mac(tmp_path, tshark, inside):
    result = senders(
        tmp_path,
        ip("172.16.0.2", "172.16.0.1", mac=PLC, to=ROUTER),
        ip("172.16.0.1", "172.16.0.2", inside=inside),
    )

    assert (result[ROUTER]["ips"], result[ROUTER]["silent_ips"]) == (["172.16.0.1"], 0)


def test_ipv4_inside_ipv6_is_not_of_the_mac(tmp_path, tshark):
    tunnel = Ether(src=ROUTER, dst=PLC) / IPv6(src="fd00::1", dst="fd00::2") / INNER / MODBUS

    assert senders(tmp_path, tunnel) == {}


def test_real_address_used_by_another_mac(tmp_path, tshark):
    """La MAC del PLC, copiada, sigue mostrando la IP verdadera."""
    forged = [ip(f"1.2.3.{n}", "9.8.7.6", mac=PLC) for n in range(20)]
    result = senders(
        tmp_path,
        ip("10.0.0.20", "10.0.0.9", mac=PLC, to=ROUTER),
        ip("10.0.0.9", "10.0.0.20"),
        ip("10.0.0.20", "10.0.0.9", mac=PLC, to=ROUTER),
        *forged,
    )

    assert (result[PLC]["ips"], result[PLC]["silent_ips"]) == (["10.0.0.20"], 20)


def test_capture_without_mac_addresses(tmp_path, tshark):
    capture = tmp_path / "c.pcap"
    wrpcap(str(capture), [IP(src="10.0.0.9", dst="10.0.0.20") / TCP(flags="S")])

    assert ingest(capture)["senders"] == []


def arp(op: int, src: str, dst: str, *, mac: str = ROUTER, time: float = 0):
    packet = Ether(src=mac, dst=BROADCAST) / ARP(op=op, hwsrc=mac, psrc=src, pdst=dst)
    packet.time = 1_700_000_000 + time
    return packet


def listed(tmp_path, name: str, *packets) -> list[dict]:
    capture = tmp_path / "c.pcap"
    wrpcap(str(capture), list(packets))
    return ingest(capture)[name]


def test_arp_is_grouped_by_who_asks_for_whom(tmp_path, tshark):
    result = listed(
        tmp_path,
        "arp",
        arp(1, "10.0.0.9", "10.0.0.20"),
        arp(2, "10.0.0.20", "10.0.0.9", mac=PLC, time=1),
        arp(1, "10.0.0.9", "10.0.0.20", time=2),
        arp(1, "10.0.0.9", "10.0.0.21", time=3),
        arp(1, "10.0.0.9", "10.0.0.20", mac=PLC, time=4),
        arp(3, "10.0.0.9", "10.0.0.20"),  # RARP: ni pregunta ni respuesta ARP
    )

    assert result[0] == {
        "src_mac": ROUTER,
        "src_ip": "10.0.0.9",
        "dst_ip": "10.0.0.20",
        "is_request": True,
        "packets": 2,
        "first_frame": 1,
        "first_time": "2023-11-14T22:13:20.000000000Z",
        "last_time": "2023-11-14T22:13:22.000000000Z",
    }
    seen = [(r["src_mac"], r["dst_ip"], r["is_request"], r["packets"]) for r in result[1:]]
    assert seen == [
        (PLC, "10.0.0.9", False, 1),
        (ROUTER, "10.0.0.21", True, 1),
        (PLC, "10.0.0.20", True, 1),
    ]


def test_icmp_is_grouped_by_ends_and_type(tmp_path, tshark):
    ping, pong = ICMP(type=8), ICMP(type=0)
    result = listed(
        tmp_path,
        "icmp",
        ip("10.0.0.9", "10.0.0.20", inside=ping),
        ip("10.0.0.20", "10.0.0.9", inside=pong, time=1),
        ip("10.0.0.9", "10.0.0.20", inside=ping, time=2),
        ip("10.0.0.20", "10.0.0.9", inside=ICMP(type=3, code=1), time=3),
        ip("10.0.0.20", "10.0.0.9", inside=ICMP(type=3, code=3), time=4),
    )

    assert result[0] == {
        "src_ip": "10.0.0.9",
        "dst_ip": "10.0.0.20",
        "type": 8,
        "code": 0,
        "packets": 2,
        "first_frame": 1,
        "first_time": "2023-11-14T22:13:20.000000000Z",
        "last_time": "2023-11-14T22:13:22.000000000Z",
    }
    assert [(r["type"], r["code"], r["packets"]) for r in result[1:]] == [
        (0, 0, 1),
        (3, 1, 1),
        (3, 3, 1),
    ]


@pytest.mark.parametrize("quoted", [INNER / ICMP(type=8), INNER / MODBUS], ids=["ping", "modbus"])
def test_icmp_error_does_not_count_what_it_quotes(tmp_path, tshark, quoted):
    error = ip("10.0.0.20", "10.0.0.9", inside=ICMP(type=3, code=1) / quoted)

    (record,) = listed(tmp_path, "icmp", error)

    assert (record["src_ip"], record["dst_ip"], record["type"]) == ("10.0.0.20", "10.0.0.9", 3)


def test_icmp_without_an_ipv4_header(tmp_path, tshark):
    packet = Ether(src=ROUTER, dst=PLC) / IPv6(src="fd00::1", dst="fd00::2", nh=1) / ICMP(type=8)

    assert listed(tmp_path, "icmp", packet) == []


def test_ping_inside_a_tunnel(tmp_path, tshark):
    (record,) = listed(
        tmp_path, "icmp", ip("172.16.0.1", "172.16.0.2", inside=INNER / ICMP(type=8))
    )

    assert (record["src_ip"], record["dst_ip"]) == ("10.0.0.9", "10.0.0.30")


@pytest.mark.parametrize(
    "packet",
    [arp(1, "10.0.0.9", "10.0.0.20"), ip("10.0.0.9", "10.0.0.20", inside=INNER / ICMP(type=8))],
    ids=["arp", "icmp"],
)
def test_headers_cut_at_any_point(tmp_path, tshark, packet):
    capture, data = tmp_path / "c.pcap", raw(packet)
    with RawPcapWriter(str(capture), linktype=1) as writer:
        writer.write_header(None)
        for size in range(1, len(data) + 1):
            writer.write_packet(data[:size], sec=1, usec=size, wirelen=len(data))

    result = ingest(capture)

    assert result["meta"]["packets"] == len(data)
    assert len(result["arp"] + result["icmp"]) == 1


def test_window_is_the_one_of_the_spec():
    assert network.WINDOW == 10
