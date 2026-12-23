import json

from icsagent.cli import main
from tests.fixtures import pcaps


def test_ingest_writes_meta(tmp_path, tshark):
    capture = pcaps.write(tmp_path / "c.pcap", pcaps.TcpSession().handshake())
    out = tmp_path / "out.json"

    assert main(["ingest", str(capture), "--out", str(out)]) == 0

    meta = json.loads(out.read_text(encoding="utf-8"))["meta"]
    assert meta["schema_version"] == 1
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
