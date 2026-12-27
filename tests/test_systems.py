import base64
import struct
from dataclasses import asdict

import pytest
from scapy.all import Ether, wrpcap

from icsagent.ingest import ingest, runner, systems
from tests.fixtures import pcaps

WEB = ("10.0.0.30", 80)


def packet(frame: int = 1, **fields) -> dict:
    """Capas tal como las da tshark al pedir campos sueltos: siempre listas de texto."""
    return {"frame_number": [str(frame)], **{name: list(v) for name, v in fields.items()}}


def ntlm(major: int, minor: int, build: int, frame: int = 1, ip: str = "10.0.0.9") -> dict:
    return packet(
        frame,
        ip_src=[ip],
        ntlmssp_version_major=[str(major)],
        ntlmssp_version_minor=[str(minor)],
        ntlmssp_version_build_number=[str(build)],
    )


def tlv(kind: int, value: bytes) -> bytes:
    return struct.pack(">H", kind << 9 | len(value)) + value


def test_windows_version_in_ntlm():
    (record,) = systems.records([ntlm(5, 1, 2600, frame=7)])

    assert asdict(record) == {
        "ip": "10.0.0.9",
        "mac": None,
        "source": "ntlm",
        "declared": "5.1.2600",
        "product": "Windows XP",
        "frame": 7,
    }


@pytest.mark.parametrize(
    ("version", "product"),
    [
        ((6, 0, 6002), "Windows Vista / Server 2008"),
        ((10, 0, 19045), "Windows 10 or later / Server 2016 or later"),
        ((6, 1, 0), None),  # Samba envía una versión de Windows sin número de compilación
        ((9, 9, 1), None),
    ],
)
def test_product_is_only_given_for_known_versions(version, product):
    (record,) = systems.records([ntlm(*version)])

    assert record.product == product


def test_system_in_smb():
    (record,) = systems.records([packet(ip_src=["10.0.0.9"], smb_native_os=["Windows 2002 2600"])])

    assert (record.source, record.declared, record.product) == ("smb", "Windows 2002 2600", None)


def test_repeated_declaration_keeps_the_first_frame():
    found = systems.records([ntlm(5, 1, 2600, 3), ntlm(5, 1, 2600, 8), ntlm(6, 1, 7601, 9)])

    assert [(r.declared, r.frame) for r in found] == [("5.1.2600", 3), ("6.1.7601", 9)]


def test_text_is_cleaned_and_limited():
    dirty = "Linux\x1b[31m\n  switch " + "A" * 400
    (record,) = systems.records([packet(ip_src=["10.0.0.9"], smb_native_os=[dirty])])

    assert record.declared.startswith("Linux [31m switch AAA")
    assert len(record.declared) == 255


def test_empty_text_is_not_a_declaration():
    assert systems.records([packet(ip_src=["10.0.0.9"], smb_native_os=["", "\x00"])]) == []


def test_ntlm_inside_http_from_a_capture(tmp_path, tshark):
    # NEGOTIATE con la marca de versión, dominio y equipo vacíos, y versión 5.1.2600.
    message = b"NTLMSSP\0" + struct.pack("<II", 1, 0x02000001) + bytes(16)
    message += struct.pack("<BBHBBBB", 5, 1, 2600, 0, 0, 0, 15)
    token = base64.b64encode(message).decode()
    session = pcaps.TcpSession(server=WEB).handshake()
    session.request(f"GET / HTTP/1.1\r\nAuthorization: NTLM {token}\r\n\r\n".encode())

    result = ingest(pcaps.write(tmp_path / "c.pcap", session))

    assert [(s["ip"], s["declared"], s["frame"]) for s in result["systems"]] == [
        ("10.0.0.9", "5.1.2600", 4)
    ]


@pytest.mark.parametrize(
    ("address", "ip"), [(b"", None), (b"\x05\x01\x0a\x00\x00\x02\x02\0\0\0\1\0", "10.0.0.2")]
)
def test_switch_in_lldp_from_a_capture(tmp_path, tshark, address, ip):
    frame = Ether(src="02:00:00:00:00:07", dst="01:80:c2:00:00:0e", type=0x88CC) / (
        tlv(1, b"\x07sw")
        + tlv(2, b"\x07p1")
        + tlv(3, b"\0\x14")
        + tlv(6, b"SCALANCE FW: V4.02")
        + (tlv(8, address) if address else b"")
        + tlv(0, b"")
    )
    capture = tmp_path / "c.pcap"
    wrpcap(str(capture), [frame])

    assert ingest(capture)["systems"] == [
        {
            "ip": ip,
            "mac": "02:00:00:00:00:07",
            "source": "lldp",
            "declared": "SCALANCE FW: V4.02",
            "product": None,
            "frame": 1,
        }
    ]


def test_damaged_capture_is_reported_once(tmp_path, tshark):
    capture = pcaps.write(tmp_path / "c.pcap", pcaps.TcpSession().handshake())
    capture.write_bytes(capture.read_bytes()[:-10])

    result = ingest(capture)

    assert result["systems"] == []
    assert len(result["meta"]["warnings"]) == 1


def test_second_read_never_resolves_names():
    command = runner.build_fields_command("tshark", "c.pcap", ["frame.number"], "lldp")

    assert "-n" in command
    assert "-i" not in command


def test_failure_of_this_read_is_reported(tmp_path, monkeypatch, tshark):
    monkeypatch.setattr(systems, "FILTER", "campo.que.no.existe")

    result = ingest(pcaps.write(tmp_path / "c.pcap", pcaps.TcpSession().handshake()))

    assert result["systems"] == []
    assert result["meta"]["warnings"] == ["no se pudo leer el sistema que declaran los equipos"]
