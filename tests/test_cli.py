import io
import json
import sys

import pytest

from icsagent.cli import main
from tests.fixtures import pcaps


def test_ingest_writes_meta(tmp_path, tshark):
    capture = pcaps.write(tmp_path / "c.pcap", pcaps.TcpSession().handshake())
    out = tmp_path / "out.json"

    assert main(["ingest", str(capture), "--out", str(out)]) == 0

    meta = json.loads(out.read_text(encoding="utf-8"))["meta"]
    assert meta["schema_version"] == 5
    assert meta["file_name"] == "c.pcap"
    assert meta["packets"] == 3
    assert meta["duration_seconds"] == 0.02
    assert len(meta["sha256"]) == 64


def test_missing_file(tmp_path, capsys):
    assert main(["ingest", str(tmp_path / "no.pcap")]) != 0
    assert "no existe" in capsys.readouterr().err


def test_corrupt_file(tmp_path, capsys, tshark):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"esto no es un pcap" * 10)

    assert main(["ingest", str(bad)]) != 0
    err = capsys.readouterr().err
    assert err.startswith("error:")
    assert "Traceback" not in err


def test_missing_tshark(tmp_path, capsys):
    capture = pcaps.write(tmp_path / "c.pcap", pcaps.TcpSession().handshake())

    assert main(["ingest", str(capture), "--tshark", str(tmp_path / "nada.exe")]) != 0
    assert "tshark" in capsys.readouterr().err


def test_output_cannot_overwrite_the_capture(tmp_path, capsys, tshark):
    capture = pcaps.write(tmp_path / "c.pcap", pcaps.TcpSession().handshake())
    before = capture.read_bytes()

    assert main(["ingest", str(capture), "--out", str(capture)]) != 0

    assert capture.read_bytes() == before
    assert "sobrescribir" in capsys.readouterr().err


def test_screen_output_works_on_limited_consoles(tmp_path, monkeypatch, tshark):
    capture = pcaps.write(tmp_path / "planta_Ω.pcap", pcaps.TcpSession().handshake())
    console = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", console)

    assert main(["ingest", str(capture)]) == 0

    console.seek(0)
    assert json.load(console)["meta"]["file_name"] == "planta_Ω.pcap"


def test_ingest_reports_the_result(tmp_path, capsys, tshark):
    capture = pcaps.write(tmp_path / "c.pcap", pcaps.TcpSession().handshake())

    main(["ingest", str(capture), "--out", str(tmp_path / "c.json")])

    first = capsys.readouterr().err.splitlines()[0]
    assert first == "Correcto: 3 paquetes, 1 conversación, 0 mensajes Modbus, 0 mensajes TLS"


def test_json_given_as_a_capture_is_a_clear_error(tmp_path, capsys, tshark):
    source = tmp_path / "captura.json"
    source.write_text('{"meta": {}}', encoding="utf-8")

    assert main(["ingest", str(source)]) == 1

    shown = capsys.readouterr()
    assert shown.out == ""
    assert "no es una captura de red" in shown.err


@pytest.mark.parametrize("port", ["0", "65536", "-1", "http"])
def test_impossible_modbus_port_is_rejected(port):
    with pytest.raises(SystemExit) as caught:
        main(["ingest", "c.pcap", f"--modbus-port={port}"])

    assert caught.value.code == 2


def test_accents_are_readable_in_the_file(tmp_path, tshark):
    capture = pcaps.write(tmp_path / "c.pcap", pcaps.TcpSession().handshake())
    capture.write_bytes(capture.read_bytes()[:-10])

    main(["ingest", str(capture), "--out", str(tmp_path / "c.json")])

    assert "captura truncada o dañada" in (tmp_path / "c.json").read_text(encoding="utf-8")
