"""De la captura al hallazgo, con los tres comandos: las técnicas que cubre la V1."""

import json
import struct

import pytest
from scapy.all import ARP, Ether

from icsagent.cli import main
from tests.fixtures import pcaps
from tests.fixtures.pcaps import adu

MASTER, ATTACKER, PLC = "10.0.0.9", "10.0.0.66", "10.0.0.20"
MACS = {
    MASTER: "02:00:00:00:00:09",
    ATTACKER: "02:00:00:00:00:66",
    PLC: "02:00:00:00:00:20",
}


def session(source: str, port: int = 502, source_port: int = 50000) -> pcaps.TcpSession:
    result = pcaps.TcpSession((source, source_port), (PLC, port))
    result.macs = {result.client: MACS[source], result.server: MACS[PLC]}
    return result


def exchange(line: pcaps.TcpSession, number: int, request: bytes, response: bytes) -> None:
    line.request(adu(number, 1, request)).response(adu(number, 1, response))


def normal_operation() -> list[pcaps.TcpSession]:
    """Un maestro que lee y escribe siempre lo mismo."""
    line = session(MASTER).handshake()
    for turn in range(30):
        exchange(line, 2 * turn, struct.pack(">BHH", 3, 0, 1), struct.pack(">BBH", 3, 2, 7))
        order = struct.pack(">BHH", 6, 10, 1)
        exchange(line, 2 * turn + 1, order, order)
    return [line]


def attack() -> list[pcaps.TcpSession]:
    line = session(ATTACKER).handshake()
    exchange(line, 1, bytes([17]), bytes([17, 6]) + b"\x01\xffPLC1")
    for number in range(60):  # lee cada dirección una sola vez
        request = struct.pack(">BHH", 3, 100 + number, 1)
        exchange(line, 100 + number, request, struct.pack(">BBH", 3, 2, 0))
    for number in range(200):  # insiste en el mismo punto
        order = struct.pack(">BHH", 6, 10, number)
        exchange(line, 200 + number, order, order)
    restart = struct.pack(">BHH", 8, 1, 0)
    exchange(line, 500, restart, restart)
    line.request(adu(501, 1, struct.pack(">BHH", 8, 4, 0)))  # el equipo ya no contesta

    scan = [session(ATTACKER, port, 51000) for port in range(1000, 1012)]
    for attempt in scan:
        attempt.handshake()
        del attempt.packets[1:]

    questions = session(ATTACKER, 1000, 54000)
    for number in range(100, 110):
        ask = ARP(op=1, hwsrc=MACS[ATTACKER], psrc=ATTACKER, pdst=f"10.0.0.{number}")
        packet = Ether(src=MACS[ATTACKER], dst="ff:ff:ff:ff:ff:ff") / ask
        packet.time = 1_700_000_000 + number
        questions.packets.append(packet)

    remote = session(ATTACKER, 22, 52000).handshake()
    remote.request(b"SSH-2.0-cliente\r\n").response(b"SSH-2.0-servidor\r\n")

    impostor = session(MASTER, 502, 53000).handshake()
    for packet in impostor.packets:
        if packet["IP"].src == PLC:
            packet["Ether"].src = MACS[ATTACKER]
    return [line, *scan, questions, remote, impostor]


def audit(folder, *sessions: pcaps.TcpSession) -> dict:
    capture = pcaps.write(folder / "c.pcap", *sessions)
    assets = folder / "activos.toml"
    assets.write_text(f'[maestros]\nautorizados = ["{MASTER}"]\n', encoding="utf-8")
    first, second, third = (folder / name for name in ("1.json", "2.json", "3.json"))

    assert main(["ingest", str(capture), "--out", str(first)]) == 0
    assert main(["inventory", str(first), "--assets", str(assets), "--out", str(second)]) == 0
    assert main(["detect", str(first), str(second), "--out", str(third)]) == 0
    return json.loads(third.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def attacked(tmp_path_factory, tshark) -> dict:
    return audit(tmp_path_factory.mktemp("ataque"), *normal_operation(), *attack())


@pytest.mark.parametrize(
    ("technique", "rule", "source"),
    [
        ("T0848", "rogue_master", ATTACKER),
        ("T1692.001", "unauthorized_write", ATTACKER),
        ("T0836", "unauthorized_write", ATTACKER),
        ("T0806", "repeated_writes", ATTACKER),
        ("T0816", "device_restart", ATTACKER),
        ("T0814", "listen_only", ATTACKER),
        ("T0888", "device_identification", ATTACKER),
        ("T0861", "address_sweep", ATTACKER),
        ("T0846.001", "port_scan", ATTACKER),
        ("T0846", "host_sweep", ATTACKER),
        ("T0886", "remote_access_to_control_device", ATTACKER),
        ("T0830", "mac_change", PLC),
    ],
)
def test_technique_is_found_in_a_capture(attacked, technique, rule, source):
    (finding,) = [item for item in attacked["findings"] if item["rule"] == rule]

    assert technique in finding["techniques"]
    assert finding["source_ip"] == source


def test_the_authorized_master_is_not_accused(attacked):
    assert MASTER not in {item["source_ip"] for item in attacked["findings"]}


def test_normal_operation_only_shows_that_it_is_not_encrypted(tmp_path, tshark):
    result = audit(tmp_path, *normal_operation())

    assert [item["rule"] for item in result["findings"]] == ["cleartext_control"]
