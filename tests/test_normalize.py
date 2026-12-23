"""Pruebas sobre salida guardada de tshark: no necesitan tenerlo instalado."""

import json

from icsagent.ingest import normalize
from tests.fixtures.regenerate import SAVED


def normalized() -> tuple[dict, list[str]]:
    warnings: list[str] = []
    lines = SAVED.read_text(encoding="utf-8").splitlines()
    return normalize(map(json.loads, lines), {502}, warnings), warnings


def test_modbus_from_saved_output():
    result, warnings = normalized()

    write, echo, coil, exception = result["modbus"]
    assert (write["address"], write["quantity"], write["values"]) == (5, 2, [11, 12])
    assert echo["request_frame"] == write["frame"]
    assert coil["values"] == [1]
    assert (exception["exception_code"], exception["request_frame"]) == (2, coil["frame"])
    assert warnings == []


def test_conversations_and_tls_from_saved_output():
    result, _ = normalized()

    assert [c["protocol"] for c in result["conversations"]] == ["modbus", "tls"]
    assert [t["supported_versions"] for t in result["tls"]] == [["0x0304"], ["0x0304"]]
