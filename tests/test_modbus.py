import struct
from dataclasses import replace

import pytest

from icsagent.cli import main
from icsagent.ingest import ingest
from icsagent.ingest.modbus import pair_exceptions
from icsagent.models import ModbusRecord
from tests.fixtures import pcaps
from tests.fixtures.pcaps import adu


def pdu(function: int, *words: int) -> bytes:
    return struct.pack(f">B{len(words)}H", function, *words)


def records(tmp_path, session, **options) -> list[dict]:
    capture = pcaps.write(tmp_path / "c.pcap", session)
    return ingest(capture, **options)["modbus"]


def test_read_request_and_response(tmp_path, tshark):
    session = pcaps.TcpSession().handshake()
    session.request(adu(7, 3, pdu(3, 100, 2)))
    session.response(adu(7, 3, bytes([3, 4, 0, 11, 0, 12])))

    request, response = records(tmp_path, session)

    assert request == {
        "frame": 4,
        "timestamp": "2023-11-14T22:13:20.030000000Z",
        "tcp_stream": 0,
        "src_ip": "10.0.0.9",
        "src_port": 49152,
        "dst_ip": "10.0.0.20",
        "dst_port": 502,
        "transaction_id": 7,
        "unit_id": 3,
        "function_code": 3,
        "function_name": "Read Holding Registers",
        "subfunction": None,
        "subfunction_name": None,
        "is_request": True,
        "request_frame": None,
        "address": 100,
        "quantity": 2,
        "values": None,
        "exception_code": None,
        "identity": None,
    }
    assert response["is_request"] is False
    assert response["request_frame"] == 4
    assert response["src_ip"] == "10.0.0.20"
    # La respuesta de lectura no lleva dirección: no se rellena.
    assert response["address"] is None
    assert response["values"] is None


def test_two_pdus_in_one_segment(tmp_path, tshark):
    session = pcaps.TcpSession().handshake()
    session.request(adu(1, 1, pdu(3, 0, 2)) + adu(2, 1, pdu(1, 10, 3)))

    first, second = records(tmp_path, session)

    assert (first["transaction_id"], first["function_code"], first["address"]) == (1, 3, 0)
    assert (second["transaction_id"], second["function_code"], second["address"]) == (2, 1, 10)
    assert (first["quantity"], second["quantity"]) == (2, 3)
    assert first["frame"] == second["frame"] == 4


@pytest.mark.parametrize(
    ("request_pdu", "address", "quantity", "values"),
    [
        (pdu(5, 9, 0xFF00), 9, None, [1]),
        (pdu(5, 9, 0x0000), 9, None, [0]),
        (pdu(5, 9, 0x1234), 9, None, [0x1234]),  # valor no válido: se conserva
        (pdu(6, 9, 42), 9, None, [42]),
        (struct.pack(">BHHBB", 15, 0, 3, 1, 0b101), 0, 3, [1, 0, 1]),
        (struct.pack(">BHHBHH", 16, 5, 2, 4, 11, 12), 5, 2, [11, 12]),
        (pdu(22, 4, 0xF2, 0x25), 4, None, [0xF2, 0x25]),  # máscaras AND y OR
        (struct.pack(">BHHHHBHH", 23, 3, 6, 14, 2, 4, 255, 254), 14, 2, [255, 254]),
    ],
)
def test_writes(tmp_path, tshark, request_pdu, address, quantity, values):
    session = pcaps.TcpSession().handshake()
    session.request(adu(1, 1, request_pdu))

    (record,) = records(tmp_path, session)

    assert record["function_code"] == request_pdu[0]
    assert (record["address"], record["quantity"], record["values"]) == (address, quantity, values)


def test_exception_is_paired_with_its_request(tmp_path, tshark):
    session = pcaps.TcpSession().handshake()
    session.request(adu(4, 1, pdu(6, 9, 42)))
    session.response(adu(4, 1, bytes([0x86, 2])))

    _, response = records(tmp_path, session)

    assert response["function_code"] == 6
    assert response["exception_code"] == 2
    assert response["request_frame"] == 4


def test_exception_without_request_is_not_paired(tmp_path, tshark):
    session = pcaps.TcpSession().handshake()
    session.request(adu(4, 1, pdu(3, 0, 1)))
    session.response(adu(4, 1, bytes([0x86, 2])))  # otra función

    _, response = records(tmp_path, session)

    assert response["request_frame"] is None


def test_response_without_request(tmp_path, tshark):
    session = pcaps.TcpSession().handshake()
    session.response(adu(9, 1, bytes([3, 2, 0, 1])))

    (record,) = records(tmp_path, session)

    assert record["is_request"] is False
    assert record["request_frame"] is None


def test_non_standard_port(tmp_path, tshark):
    session = pcaps.TcpSession(server=("10.0.0.20", 5020)).handshake()
    session.request(adu(1, 1, pdu(3, 0, 1)))
    capture = pcaps.write(tmp_path / "c.pcap", session)

    assert ingest(capture)["modbus"] == []
    (record,) = ingest(capture, modbus_ports=[5020])["modbus"]
    assert record["is_request"] is True
    assert (record["address"], record["quantity"]) == (0, 1)

    out = tmp_path / "out.json"
    assert main(["ingest", str(capture), "--modbus-port", "5020", "--out", str(out)]) == 0
    assert '"dst_port": 5020' in out.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("request_pdu", "expected"),
    [
        (pdu(8, 1, 0), ("Diagnostics", 1, "Restart Communications Option")),
        (pdu(8, 4, 0), ("Diagnostics", 4, "Force Listen Only Mode")),
        (
            bytes([43, 14, 1, 0]),
            ("Encapsulated Interface Transport", 14, "Read Device Identification"),
        ),
        (pdu(8, 99, 0), ("Diagnostics", 99, None)),
        (bytes([100, 1]), (None, None, None)),
    ],
)
def test_function_names(tmp_path, tshark, request_pdu, expected):
    session = pcaps.TcpSession().handshake().request(adu(1, 1, request_pdu))

    (record,) = records(tmp_path, session)

    names = (record["function_name"], record["subfunction"], record["subfunction_name"])
    assert names == expected


def test_empty_header_does_not_shift_the_next_order(tmp_path, tshark):
    empty = struct.pack(">HHHB", 1, 0, 1, 7)
    session = pcaps.TcpSession().handshake().request(empty + adu(2, 1, pdu(6, 9, 42)))

    (record,) = records(tmp_path, session)

    assert (record["transaction_id"], record["unit_id"]) == (2, 1)


def test_exception_from_another_unit_is_not_paired(tmp_path, tshark):
    session = pcaps.TcpSession().handshake()
    session.request(adu(4, 1, pdu(6, 9, 42)))
    session.response(adu(4, 2, bytes([0x86, 2])))

    _, response = records(tmp_path, session)

    assert response["request_frame"] is None


def device_identification(*objects: tuple[int, bytes]) -> bytes:
    """Respuesta de la función 43/14 con los objetos indicados."""
    body = b"".join(bytes([number, len(value)]) + value for number, value in objects)
    return bytes([43, 14, 1, 1, 0, 0, len(objects)]) + body


def identity(tmp_path, request_pdu: bytes, response_pdu: bytes) -> dict | None:
    session = pcaps.TcpSession().handshake()
    session.request(adu(1, 1, request_pdu)).response(adu(1, 1, response_pdu))
    request, response = records(tmp_path, session)
    assert request["identity"] is None
    return response["identity"]


def test_device_identification(tmp_path, tshark):
    answer = device_identification((0, b"Schneider"), (1, b"BMX P34"), (2, b"v2.5"), (0x80, b"x"))

    assert identity(tmp_path, bytes([43, 14, 1, 0]), answer) == {
        "vendor_name": "Schneider",
        "product_code": "BMX P34",
        "revision": "v2.5",
        "object_128": "x",
    }


def test_empty_object_does_not_shift_the_others(tmp_path, tshark):
    answer = device_identification((0, b""), (1, b"BMX P34"), (2, b"v2.5"))

    result = identity(tmp_path, bytes([43, 14, 1, 0]), answer)

    assert result == {"product_code": "BMX P34", "revision": "v2.5"}


def test_private_object_does_not_shift_the_others(tmp_path, tshark):
    answer = device_identification((0, b"Schneider"), (0x80, b"x"), (1, b"BMX P34"))

    result = identity(tmp_path, bytes([43, 14, 1, 0]), answer)

    assert result == {"vendor_name": "Schneider", "object_128": "x", "product_code": "BMX P34"}


def test_report_server_id(tmp_path, tshark):
    content = b"\x00\xffWingpath Limited"
    answer = bytes([17, len(content)]) + content

    assert identity(tmp_path, bytes([17]), answer) == {"server_id": "Wingpath Limited"}


def test_server_id_without_text(tmp_path, tshark):
    assert identity(tmp_path, bytes([17]), bytes([17, 2, 0, 0xFF])) is None


def test_identity_text_is_cleaned_and_limited(tmp_path, tshark):
    answer = device_identification((0, b"AC\x1b[31m\nME" + b"A" * 200))

    text = identity(tmp_path, bytes([43, 14, 1, 0]), answer)["vendor_name"]

    assert text.isprintable()
    assert len(text) == 100


def test_request_is_paired_with_only_one_exception(tmp_path, tshark):
    session = pcaps.TcpSession().handshake()
    session.request(adu(1, 1, struct.pack(">BHH", 3, 0, 2)))
    session.response(adu(1, 1, bytes([0x83, 2])))
    session.response(adu(1, 1, bytes([0x83, 2])))

    result = ingest(pcaps.write(tmp_path / "c.pcap", session))

    request, first, second = result["modbus"]
    assert first["request_frame"] == request["frame"]
    assert second["request_frame"] is None


def test_answer_that_tshark_did_not_link_stays_unlinked():
    request = ModbusRecord(
        frame=4,
        timestamp="2023-11-14T22:13:20.000000000Z",
        tcp_stream=0,
        src_ip="10.0.0.9",
        src_port=49152,
        dst_ip="10.0.0.20",
        dst_port=502,
        transaction_id=1,
        unit_id=1,
        function_code=3,
        function_name="Read Holding Registers",
        is_request=True,
    )
    answer = replace(request, frame=5, is_request=False)

    assert pair_exceptions([request, answer]) == [request, answer]
