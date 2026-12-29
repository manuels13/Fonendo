import json

import pytest

from fonendo.cli import main
from fonendo.inventory import InventoryError, build
from fonendo.inventory.assets import load
from tests.fixtures.captures import capture, conversation, modbus

OFFICE, JUMP, MASTER, PLC = "192.168.1.5", "172.16.0.5", "10.0.0.9", "10.0.0.20"
FULL = """
[zonas]
IT = ["192.168.1.0/24"]
DMZ = ["172.16.0.0/24"]
OT = ["10.0.0.0/24"]

[maestros]
autorizados = ["10.0.0.9"]

[ingenieria]
estaciones = ["10.0.0.15"]

[[activos]]
ip = "10.0.0.20"
nombre = "PLC bombeo"
sistema = "S7-1200"
cpe = "cpe:2.3:o:siemens:simatic_s7-1200_firmware:4.2"
"""
CPE = "cpe:2.3:o:siemens:simatic_s7-1200_firmware:4.2"


@pytest.fixture
def assets(tmp_path):
    def write(text: str):
        path = tmp_path / "activos.toml"
        path.write_text(text, encoding="utf-8")
        return load(path)

    return write


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "c.json"
    talk = conversation(f"{MASTER}:50000", f"{PLC}:502", protocols=["modbus"])
    request = modbus(f"{MASTER}:50000", f"{PLC}:502", request=True)
    path.write_text(json.dumps(capture([talk], [request])), encoding="utf-8")
    return path


def talk(src: str, dst: str, **changes) -> dict:
    return conversation(f"{src}:50000", f"{dst}:443", **changes)


def zones(result: dict) -> dict:
    return {host["ip"]: host["zone"] for host in result["hosts"]}


def test_without_assets_nothing_is_declared():
    result = build(capture([talk(OFFICE, PLC)]))

    assert zones(result) == {PLC: None, OFFICE: None}
    assert result["declared"] is None
    assert result["links"][0]["crosses_zone"] is None
    assert result["meta"]["assumed_subnets"] is True


def test_declared_data_reaches_the_inventory(assets):
    result = build(capture([talk(OFFICE, JUMP), talk(JUMP, PLC)]), assets(FULL))

    assert zones(result) == {PLC: "OT", JUMP: "DMZ", OFFICE: "IT"}
    plc = result["hosts"][0]
    assert (plc["name"], plc["system"], plc["cpe"]) == ("PLC bombeo", "S7-1200", CPE)
    assert result["hosts"][1]["cpe"] is None
    assert [link["crosses_zone"] for link in result["links"]] == [True, True]
    assert result["meta"]["assumed_subnets"] is False
    assert result["declared"] == {
        "zones": {"IT": ["192.168.1.0/24"], "DMZ": ["172.16.0.0/24"], "OT": ["10.0.0.0/24"]},
        "authorized_masters": ["10.0.0.9"],
        "engineering_stations": ["10.0.0.15"],
        "assets": [{"ip": PLC, "name": "PLC bombeo", "system": "S7-1200", "cpe": CPE}],
    }


def test_smallest_subnet_wins(assets):
    declared = assets('[zonas]\nOT = ["10.0.0.0/16"]\nDMZ = ["10.0.0.0/28"]')

    result = build(capture([talk(MASTER, PLC)]), declared)

    assert zones(result) == {MASTER: "DMZ", PLC: "OT"}


def test_single_address_sets_the_zone_but_not_the_subnet(assets):
    result = build(capture([talk(MASTER, PLC)]), assets('[zonas]\nDMZ = ["10.0.0.9"]'))

    host = result["hosts"][0]
    assert (host["zone"], host["subnet"]) == ("DMZ", "10.0.0.0/24")
    assert result["links"][0]["crosses_subnet"] is False


def test_known_zones_ignore_case(assets):
    result = build(capture([talk(MASTER, PLC)]), assets('[zonas]\not = ["10.0.0.0/24"]'))

    assert zones(result) == {MASTER: "OT", PLC: "OT"}


def test_not_declared_is_not_the_same_as_none_authorized(assets):
    empty = build(capture(), assets(""))["declared"]
    none = build(capture(), assets("[maestros]\nautorizados = []"))["declared"]

    assert (empty["authorized_masters"], none["authorized_masters"]) == (None, [])


def test_missing_it_ot_traffic_is_not_presented_as_separation(assets):
    declared = assets(FULL)
    through_dmz = build(capture([talk(OFFICE, JUMP), talk(JUMP, PLC)]), declared)
    direct = build(capture([talk(OFFICE, PLC)]), declared)

    assert any("no demuestra" in text for text in through_dmz["meta"]["warnings"])
    assert not any("no demuestra" in text for text in direct["meta"]["warnings"])


def test_hosts_outside_the_declared_zones_are_reported(assets):
    result = build(capture([talk("8.8.8.8", PLC)]), assets(FULL))

    assert "equipos sin zona declarada: 1" in result["meta"]["warnings"]


@pytest.mark.parametrize(
    ("text", "hint"),
    [
        ("[zonas", "TOML"),
        ("[zona]", "zona"),
        ("[maestros]\nautorizado = []", "autorizado"),
        ('[zonas]\nOT = "10.0.0.0/24"', "lista"),
        ('[zonas]\nOT = ["10.0.0.5/24"]', "10.0.0.5/24"),
        ('[zonas]\nOT = ["10.0.0.0/24"]\nIT = ["10.0.0.0/24"]', "10.0.0.0/24"),
        ('[maestros]\nautorizados = ["plc-1"]', "plc-1"),
        ("[maestros]\nautorizados = [1]", "1"),
        ("maestros = 3", "maestros"),
        ("activos = [3]", "activos"),
        ('[[activos]]\nnombre = "x"', "ip"),
        ('[[activos]]\nip = "10.0.0.1"\nnombre = 3', "nombre"),
        ('[[activos]]\nip = "10.0.0.1"\n[[activos]]\nip = "10.0.0.1"', "10.0.0.1"),
    ],
)
def test_wrong_file_gives_a_clear_message(assets, text, hint):
    with pytest.raises(InventoryError) as caught:
        assets(text)

    assert "activos.toml" in str(caught.value)
    assert hint in str(caught.value)


def declared_cpe(assets, value: str) -> str:
    return assets(f"[[activos]]\nip = '{PLC}'\ncpe = '{value}'").details[PLC]["cpe"]


@pytest.mark.parametrize(
    "value",
    [
        CPE,
        f"{CPE}:sp1",
        f"{CPE}:*:*:*:*:*:*:*",
        "cpe:2.3:a:7-zip:7-zip:9.20:beta:*:*:*:*:x64:*",
        r"cpe:2.3:a:claws-mail:vcalendar:2.0\:rc1\+x",
    ],
)
def test_valid_cpe(assets, value):
    assert declared_cpe(assets, value) == value


def test_cpe_is_stored_in_lower_case(assets):
    assert declared_cpe(assets, CPE.upper()) == CPE


@pytest.mark.parametrize(
    "value",
    [
        "",
        "S7-1200",
        "cpe:/o:siemens:simatic_s7-1200_firmware:4.2",
        "cpe:2.3:x:siemens:simatic_s7-1200_firmware:4.2",
        "cpe:2.3:o:*:simatic_s7-1200_firmware:4.2",
        "cpe:2.3:o:siemens:-:4.2",
        "cpe:2.3:o:siemens::4.2",
        "cpe:2.3:o:siemens:simatic s7:4.2",
        "cpe:2.3:o:siemens:s7&apiKey=1:4.2",
        "cpe:2.3:o:siemens:válvula:4.2",
        f"{CPE}:",
        f"{CPE}:*:*:*:*:*:*:*:*",
        f" {CPE}",
    ],
)
def test_badly_written_cpe(assets, value):
    with pytest.raises(InventoryError, match=f"'cpe' del activo '{PLC}' está mal escrito"):
        declared_cpe(assets, value)


@pytest.mark.parametrize("version", ["", ":*", ":-", ":4.*", ":4.?", ":*:sp1"])
def test_cpe_without_an_exact_version(assets, version):
    with pytest.raises(InventoryError, match=f"'cpe' del activo '{PLC}' no indica una versión"):
        declared_cpe(assets, f"cpe:2.3:o:siemens:simatic_s7-1200_firmware{version}")


def test_cpe_must_be_a_text(assets):
    with pytest.raises(InventoryError, match="'cpe' debe ser un texto"):
        assets(f"[[activos]]\nip = '{PLC}'\ncpe = 3")


def test_draft_explains_where_to_find_the_cpe(tmp_path, source, assets):
    path = tmp_path / "activos.toml"
    main(["inventory", str(source), "--draft-assets", str(path)])

    lines = path.read_text(encoding="utf-8").splitlines()
    example = next(line for line in lines if line.startswith("# cpe = "))
    assert any("nvd.nist.gov" in line for line in lines)
    # Quien copie el ejemplo tiene que obtener algo válido.
    assert assets(f"[[activos]]\nip = '{PLC}'\n{example[2:]}").details[PLC]["cpe"]


def test_file_saved_by_windows_notepad(tmp_path):
    path = tmp_path / "activos.toml"
    path.write_bytes(b"\xef\xbb\xbf" + FULL.replace("\n", "\r\n").encode())

    assert load(path).zone(PLC) == "OT"


def test_cli_uses_the_assets(tmp_path, source):
    path, out = tmp_path / "activos.toml", tmp_path / "i.json"
    path.write_text(FULL, encoding="utf-8")

    assert main(["inventory", str(source), "--assets", str(path), "--out", str(out)]) == 0

    assert zones(json.loads(out.read_text(encoding="utf-8"))) == {MASTER: "OT", PLC: "OT"}


@pytest.mark.parametrize("content", [None, "[zonas"])
def test_cli_reports_a_bad_file_without_a_trace(tmp_path, source, capsys, content):
    path = tmp_path / "activos.toml"
    if content:
        path.write_text(content, encoding="utf-8")

    assert main(["inventory", str(source), "--assets", str(path)]) == 1

    shown = capsys.readouterr()
    assert shown.out == ""
    assert shown.err.startswith("error:")


def test_output_cannot_overwrite_the_assets(tmp_path, source):
    path = tmp_path / "activos.toml"
    path.write_text(FULL, encoding="utf-8")

    assert main(["inventory", str(source), "--assets", str(path), "--out", str(path)]) == 1

    assert path.read_text(encoding="utf-8") == FULL


def test_draft_lists_what_was_seen_and_declares_nothing(tmp_path, source, capsys):
    path = tmp_path / "activos.toml"

    assert main(["inventory", str(source), "--draft-assets", str(path)]) == 0

    text = path.read_text(encoding="utf-8")
    assert '"10.0.0.0/24"' in text
    assert '"10.0.0.9"' in text
    declared = load(path)
    assert declared.zone(PLC) is None
    assert declared.authorized_masters is None
    assert declared.engineering_stations is None
    shown = capsys.readouterr()
    assert shown.out == ""
    assert str(path) in shown.err


def test_draft_does_not_overwrite(tmp_path, source, capsys):
    path = tmp_path / "activos.toml"
    path.write_text(FULL, encoding="utf-8")

    assert main(["inventory", str(source), "--draft-assets", str(path)]) == 1

    assert path.read_text(encoding="utf-8") == FULL
    assert "ya existe" in capsys.readouterr().err


@pytest.mark.parametrize("option", ["--assets", "--out"])
def test_draft_is_not_combined_with_other_outputs(tmp_path, source, option):
    path = tmp_path / "activos.toml"

    code = main(["inventory", str(source), "--draft-assets", str(path), option, "x"])

    assert code == 1
    assert not path.exists()


def test_draft_ignores_addresses_that_never_answered(tmp_path):
    source, path = tmp_path / "c.json", tmp_path / "activos.toml"
    silent = conversation(f"{MASTER}:50000", "10.7.0.1:502", dst_packets=0, dst_payload_bytes=0)
    source.write_text(json.dumps(capture([silent])), encoding="utf-8")

    main(["inventory", str(source), "--draft-assets", str(path)])

    text = path.read_text(encoding="utf-8")
    assert '"10.0.0.0/24"  equipos: 1' in text
    assert "10.7.0" not in text
