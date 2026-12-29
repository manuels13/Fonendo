"""El comando `explain` sin conexión: técnicas, medidas y normas de cada hallazgo."""

import json
import socket

import pytest

from fonendo.cli import main
from fonendo.detection import build as detect
from fonendo.inventory import build as build_inventory
from fonendo.inventory.assets import Assets
from fonendo.knowledge import build
from tests.fixtures.captures import capture, conversation, modbus

MASTER, INTRUDER, PLC = "10.0.0.9", "10.0.0.66", "10.0.0.20"


def documents() -> tuple[dict, dict]:
    """Un maestro que nadie autorizó, por Modbus en claro."""
    line = conversation(f"{INTRUDER}:50000", f"{PLC}:502", protocols=["mbtcp", "modbus"])
    found = capture([line], [modbus(f"{INTRUDER}:50000", f"{PLC}:502", request=True, frame=4)])
    inventory = build_inventory(found, Assets(authorized_masters=[MASTER]))
    return detect(found, inventory), inventory


def explained() -> dict:
    return build(*documents())


def finding(result: dict, rule: str) -> dict:
    return next(item for item in result["findings"] if item["rule"] == rule)


def test_finding_with_its_technique_and_measures():
    found = finding(explained(), "rogue_master")

    assert found["techniques"] == [
        {
            "id": "T0848",
            "name": "Rogue Master",
            "url": "https://attack.mitre.org/techniques/T0848",
        }
    ]
    assert [item["id"] for item in found["measures"]] == [
        "M0802",
        "M0807",
        "M0813",
        "M0930",
        "M0937",
    ]
    assert found["measures"][2] == {
        "id": "M0813",
        "name": "Software Process and Device Authentication",
        "source": "attack",
        "advice": [
            "Devices should authenticate all messages between master and outstation assets."
        ],
    }


def test_finding_without_technique():
    found = finding(explained(), "cleartext_control")

    assert found["techniques"] == []
    assert [item["id"] for item in found["measures"]] == ["M0930", "M0802", "M0808"]


def test_measures_are_described_once():
    result = explained()
    used = {item["id"] for found in result["findings"] for item in found["measures"]}

    assert [item["id"] for item in result["measures"]] == sorted(used)
    segmentation = next(item for item in result["measures"] if item["id"] == "M0930")
    assert segmentation.keys() == {"id", "name", "url", "description", "controls"}
    assert "NIST SP 800-53 Rev. 5 - AC-3" in segmentation["controls"]


def test_what_detect_found_does_not_change():
    detection, inventory = documents()
    before = json.dumps([detection, inventory])
    result = build(detection, inventory)

    assert json.dumps([detection, inventory]) == before
    assert result["coverage"] == detection["coverage"]
    added = {"techniques", "measures", "explanation", "explanation_error"}
    for old, new in zip(detection["findings"], result["findings"], strict=True):
        assert {k: v for k, v in new.items() if k not in added} == {
            k: v for k, v in old.items() if k != "techniques"
        }
        assert [item["id"] for item in new["techniques"]] == old["techniques"]


def test_meta():
    detection, inventory = documents()
    detection["meta"]["warnings"] = ["captura truncada"]

    assert build(detection, inventory)["meta"] == {
        "schema_version": 1,
        "capture_file_name": "c.pcap",
        "capture_sha256": "0" * 64,
        "attack_version": "20.2",
        "attack_notice": "© 2026 The MITRE Corporation. This work is reproduced and distributed "
        "with the permission of The MITRE Corporation.",
        "nvd_date": None,
        "nvd_notice": None,
        "model": None,
        "epss_date": None,
        "kev_date": None,
        "warnings": ["captura truncada"],
    }


def write(folder, detection, inventory) -> list[str]:
    paths = folder / "h.json", folder / "i.json"
    for path, document in zip(paths, (detection, inventory), strict=True):
        path.write_text(json.dumps(document), encoding="utf-8")
    return [str(path) for path in paths]


def test_command(tmp_path, capsys):
    source, out = write(tmp_path, *documents()), tmp_path / "e.json"

    assert main(["explain", *source, "--out", str(out)]) == 0

    assert json.loads(out.read_text(encoding="utf-8")) == explained()
    assert capsys.readouterr().err.startswith("Correcto: 2 hallazgos, 6 medidas\n")


def test_documents_of_different_captures(tmp_path, capsys):
    detection, inventory = documents()
    inventory["meta"]["capture_sha256"] = "1" * 64

    assert main(["explain", *write(tmp_path, detection, inventory)]) == 1
    assert "capturas distintas" in capsys.readouterr().err


def test_documents_in_the_wrong_order(tmp_path, capsys):
    detection, inventory = write(tmp_path, *documents())

    assert main(["explain", inventory, detection]) == 1
    assert "no es una salida válida de 'fonendo detect'" in capsys.readouterr().err


@pytest.mark.parametrize("which", [0, 1])
def test_old_schema(tmp_path, capsys, which):
    found = documents()
    found[which]["meta"]["schema_version"] = 0

    assert main(["explain", *write(tmp_path, *found)]) == 1
    command = ("detect", "inventory")[which]
    assert f"vuelve a ejecutar 'fonendo {command}'" in capsys.readouterr().err


def test_unknown_rule_is_a_clear_error(tmp_path, capsys):
    detection, inventory = documents()
    detection["findings"][1] |= {"rule": "inventada", "techniques": []}

    assert main(["explain", *write(tmp_path, detection, inventory)]) == 1
    assert "vuelve a generarlos" in capsys.readouterr().err


def test_tests_cannot_connect():
    with pytest.raises(AssertionError, match="ninguna prueba"):
        socket.create_connection(("127.0.0.1", 9))
