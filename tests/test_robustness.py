import struct
import sys
from pathlib import Path

import pytest
from scapy.all import RawPcapWriter

from icsagent.cli import main
from icsagent.ingest import ingest, runner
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
        pcaps.adu(1, 1, struct.pack(">BHH", 3, 0, 2))
        + pcaps.adu(2, 1, struct.pack(">BHH", 8, 4, 0)),
        pcaps.tls_record(22, 0x0301, pcaps.client_hello(0x0303, (0x0304,))),
    ],
    ids=["modbus16", "modbus22", "modbus23", "two_orders", "tls"],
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


def test_complete_traffic_gives_no_warning(tmp_path, tshark):
    order = pcaps.adu(1, 1, struct.pack(">BHHBHH", 16, 5, 2, 4, 11, 12))
    session = pcaps.TcpSession().handshake().request(order[:9]).request(order[9:])
    session.seq[session.client] -= len(order[9:])
    session.request(order[9:])  # retransmisión

    assert ingest(pcaps.write(tmp_path / "c.pcap", session))["meta"]["warnings"] == []


def test_malformed_packet_is_reported(tmp_path, tshark):
    session = pcaps.TcpSession().handshake().request(pcaps.adu(1, 1, bytes([3, 0])))

    warnings = ingest(pcaps.write(tmp_path / "c.pcap", session))["meta"]["warnings"]

    assert "paquetes mal formados: 1" in warnings


def test_user_wireshark_profile_is_ignored(tmp_path, monkeypatch, tshark):
    profile = tmp_path / "perfil"
    profile.mkdir()
    (profile / "disabled_protos").write_text("mbtcp\n")
    monkeypatch.setenv("WIRESHARK_CONFIG_DIR", str(profile))

    result = ingest(pcaps.write(tmp_path / "c.pcap", modbus_session()))

    assert len(result["modbus"]) == 3


def test_tshark_never_resolves_names():
    capture = Path("c.pcap")

    for command in (
        runner.build_command("tshark", capture, [5020]),
        runner.build_fields_command("tshark", capture, ["frame.number"]),
    ):
        assert "-n" in command
        assert "-i" not in command


# Ejecuta tshark y deja su salida a medias, como si alguien lo cerrara. Quien lo cierra elige
# el código de salida, así que solo es distinto de 0 cuando no hay otra forma de notarlo.
INTERRUPTED = """
import subprocess, sys
output = subprocess.run(sys.argv[2:], capture_output=True).stdout
sys.stdout.buffer.write(output[: int(sys.argv[1])])
sys.exit(sys.argv[1] == "0")
"""
SPLIT_WRITE = pcaps.adu(1, 1, struct.pack(">BHH", 6, 7, 99))
READ = pcaps.adu(2, 1, struct.pack(">BHH", 3, 0, 2))
# Cómo se reconoce cada lectura de tshark.
FIRST = "c.pcap -T ek -e"  # la única sin filtro
DETAIL = "-J"
CONNECTIONS = "tcp.payload"
ORDERS = "ordenes.pcap"
SYSTEMS = "ntlmssp.version"


@pytest.fixture
def split_order(tmp_path) -> Path:
    session = pcaps.TcpSession().handshake()
    session.request(SPLIT_WRITE[:5]).request(SPLIT_WRITE[5:]).request(READ)
    return pcaps.write(tmp_path / "c.pcap", session)


def test_damaged_capture_still_recovers_split_orders(split_order, tshark):
    split_order.write_bytes(split_order.read_bytes()[:-10])

    result = ingest(split_order)

    assert [item["function_code"] for item in result["modbus"]] == [6]
    assert result["meta"]["warnings"] == [runner.DAMAGED]


@pytest.fixture
def interrupt(split_order, monkeypatch, tshark):
    """Lee la captura e interrumpe la lectura que se indique."""
    real = runner._run

    def ingest_with(reading: str, size: int = -20) -> dict:
        def run(command, failures):
            if reading in " ".join(command):
                command = [sys.executable, "-c", INTERRUPTED, str(size), *command]
            return real(command, failures)

        monkeypatch.setattr(runner, "_run", run)
        return ingest(split_order)

    return ingest_with


def test_interrupted_reading_keeps_what_was_read(interrupt):
    result = interrupt(FIRST)

    assert result["meta"]["packets"] == 5
    assert runner.DAMAGED in result["meta"]["warnings"]


@pytest.mark.parametrize(
    ("reading", "size"),
    [
        (FIRST, 100),  # no llega ni al primer paquete
        (DETAIL, -20),
        (CONNECTIONS, -20),
        (CONNECTIONS, 0),
        (ORDERS, -20),
    ],
    ids=["primera", "detalle", "conexiones", "conexiones_vacia", "ordenes"],
)
def test_interrupted_reading_never_loses_orders_silently(interrupt, reading, size):
    with pytest.raises(runner.IngestError, match="tshark no pudo"):
        interrupt(reading, size)


def test_interrupted_reading_of_the_systems_is_reported(interrupt):
    result = interrupt(SYSTEMS, 0)

    assert [item["function_code"] for item in result["modbus"]] == [6, 3]
    assert result["meta"]["warnings"] == ["no se pudo leer el sistema que declaran los equipos"]
