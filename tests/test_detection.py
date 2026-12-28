import json

import pytest

from icsagent.cli import main
from icsagent.detection import build
from icsagent.detection.findings import Finding, number
from icsagent.inventory import build as build_inventory
from icsagent.inventory.assets import Assets
from tests.fixtures.captures import capture, conversation, modbus

MASTER, OTHER, STATION = "10.0.0.9", "10.0.0.66", "10.0.0.15"
PLC, PLC_2 = "10.0.0.20", "10.0.0.21"


def ask(src: str, dst: str = PLC, **changes) -> dict:
    return modbus(f"{src}:50000", f"{dst}:502", request=True, **changes)


def detect(*records, assets=None, conversations=None, **blocks) -> dict:
    if conversations is None:
        conversations = [conversation(f"{MASTER}:50000", f"{PLC}:502", protocols=["mbtcp"])]
    document = capture(conversations, records, **blocks)
    return build(document, build_inventory(document, assets))


def found(result: dict, rule: str) -> list[dict]:
    return [item for item in result["findings"] if item["rule"] == rule]


def coverage(result: dict, rule: str) -> tuple[str, str | None]:
    return next((c["state"], c["reason"]) for c in result["coverage"] if c["rule"] == rule)


def test_rogue_master():
    result = detect(
        ask(MASTER, frame=4),
        ask(OTHER, PLC_2, frame=7),
        ask(OTHER, frame=8),
        ask(OTHER, frame=9),
        assets=Assets(authorized_masters=[MASTER]),
    )

    assert found(result, "rogue_master") == [
        {
            "id": "H001",
            "rule": "rogue_master",
            "severity": "high",
            "status": "confirmed",
            "techniques": ["T0848"],
            "source_ip": OTHER,
            "target_ips": [PLC, PLC_2],
            "details": {},
            "count": 3,
            "evidence": [7, 8, 9],
        }
    ]
    assert found(result, "masters_not_declared") == []


def test_engineering_station_is_authorized():
    result = detect(
        ask(STATION),
        assets=Assets(authorized_masters=[MASTER], engineering_stations=[STATION]),
    )

    assert result["findings"] == []


def test_declaring_that_there_are_no_masters_makes_every_master_rogue():
    result = detect(ask(MASTER), assets=Assets(authorized_masters=[]))

    assert [item["source_ip"] for item in found(result, "rogue_master")] == [MASTER]


@pytest.mark.parametrize("assets", [None, Assets(), Assets(engineering_stations=[STATION])])
def test_without_a_list_of_masters_nobody_is_accused(assets):
    time = "2023-11-14T22:13:{}.000000000Z".format
    result = detect(
        ask(OTHER, frame=5, function_code=5, timestamp=time(40)),
        ask(MASTER, frame=6, timestamp=time(50)),
        ask(MASTER, frame=4, timestamp=time(30)),
        assets=assets,
    )

    (finding,) = result["findings"]
    assert finding["rule"] == "masters_not_declared"
    assert (finding["severity"], finding["status"]) == ("info", "unconfirmed")
    assert finding["source_ip"] is None
    assert finding["details"] == {
        "masters": [
            {"ip": MASTER, "requests": 2, "writes": 0, "first_time": time(30)},
            {"ip": OTHER, "requests": 1, "writes": 1, "first_time": time(40)},
        ]
    }
    assert (finding["count"], finding["evidence"]) == (2, [4, 5])
    state, reason = coverage(result, "rogue_master")
    assert state == "not_checked"
    assert "maestros" in reason


def test_master_seen_first_in_a_message_without_time():
    result = detect(
        ask(MASTER, frame=4, timestamp=None), ask(MASTER, frame=6), ask(OTHER, timestamp=None)
    )

    (finding,) = found(result, "masters_not_declared")
    times = [master["first_time"] for master in finding["details"]["masters"]]
    assert times == ["2023-11-14T22:13:20.000000000Z", None]


def test_a_declared_station_is_not_listed_as_unknown():
    result = detect(ask(STATION), assets=Assets(engineering_stations=[STATION]))

    assert result["findings"] == []


def test_answers_do_not_make_a_master():
    answer = modbus(f"{PLC}:502", f"{MASTER}:50000", request=False)

    assert detect(answer, assets=Assets(authorized_masters=[MASTER]))["findings"] == []


def test_evidence_is_limited_but_the_count_is_not():
    records = [ask(OTHER, frame=frame) for frame in range(30, 0, -1)]

    (finding,) = found(
        detect(*records, assets=Assets(authorized_masters=[])),
        "rogue_master",
    )

    assert finding["count"] == 30
    assert finding["evidence"] == list(range(1, 11))


def test_several_orders_in_one_frame_are_one_piece_of_evidence():
    result = detect(ask(OTHER), ask(OTHER), assets=Assets(authorized_masters=[]))

    (finding,) = found(result, "rogue_master")
    assert (finding["count"], finding["evidence"]) == (2, [4])


def test_findings_are_numbered_in_order_of_address():
    result = detect(
        ask("10.0.0.100"), ask("10.0.0.11"), ask("9.0.0.200"), assets=Assets(authorized_masters=[])
    )

    assert [(item["id"], item["source_ip"]) for item in result["findings"]] == [
        ("H001", "9.0.0.200"),
        ("H002", "10.0.0.11"),
        ("H003", "10.0.0.100"),
    ]


def test_most_serious_findings_go_first():
    findings = [
        Finding(rule=rule, severity=severity, status="confirmed", frames=[1], count=1)
        for rule, severity in [("a", "info"), ("b", "low"), ("c", "high"), ("d", "medium")]
    ]

    assert [item["rule"] for item in number(findings)] == ["c", "d", "b", "a"]


def test_rules_are_checked_when_nothing_is_missing():
    result = detect(ask(MASTER), assets=Assets(authorized_masters=[MASTER]))

    assert coverage(result, "rogue_master") == ("checked", None)
    assert coverage(result, "masters_not_declared") == ("checked", None)


def test_capture_without_modbus_is_not_reported_as_checked():
    web = conversation(f"{MASTER}:50000", f"{PLC}:80", protocols=["http"])

    result = detect(conversations=[web], assets=Assets(authorized_masters=[MASTER]))

    assert coverage(result, "rogue_master") == ("not_checked", "no hay tráfico Modbus")


def test_undissected_modbus_makes_the_coverage_partial():
    broken = conversation(f"{MASTER}:50000", f"{PLC}:502", undissected=True, stream=3)
    assets = Assets(authorized_masters=[MASTER])

    state, reason = coverage(
        detect(ask(MASTER), conversations=[broken], assets=assets), "rogue_master"
    )
    assert state == "partial"
    assert "sin interpretar" in reason

    state, reason = coverage(detect(conversations=[broken], assets=assets), "rogue_master")
    assert state == "not_checked"
    assert "interpretar" in reason


def test_meta_keeps_the_origin_and_the_warnings():
    document = capture(warnings=["captura truncada"])

    assert build(document, build_inventory(document))["meta"] == {
        "schema_version": 1,
        "capture_file_name": "c.pcap",
        "capture_sha256": "0" * 64,
        "warnings": ["captura truncada"],
    }


@pytest.fixture
def files(tmp_path):
    document = capture(
        [conversation(f"{MASTER}:50000", f"{PLC}:502", protocols=["mbtcp"])], [ask(MASTER)]
    )
    paths = tmp_path / "captura.json", tmp_path / "inventario.json"
    for path, content in zip(paths, (document, build_inventory(document)), strict=True):
        path.write_text(json.dumps(content), encoding="utf-8")
    return paths


def run(*arguments) -> int:
    return main(["detect", *map(str, arguments)])


def change(path, **meta) -> None:
    document = json.loads(path.read_text(encoding="utf-8"))
    document["meta"].update(meta)
    path.write_text(json.dumps(document), encoding="utf-8")


def test_command_writes_the_findings_and_reports_them(tmp_path, capsys, files):
    out = tmp_path / "hallazgos.json"

    assert run(*files, "--out", out) == 0

    result = json.loads(out.read_text(encoding="utf-8"))
    assert [item["rule"] for item in result["findings"]] == ["masters_not_declared"]
    shown = capsys.readouterr()
    assert shown.out == ""
    first, second, *_ = shown.err.splitlines()
    assert first == "Correcto: 1 hallazgo (1 informativo)"
    assert second.startswith("  sin comprobar: rogue_master")


def test_same_input_gives_the_same_output(tmp_path, files):
    outs = tmp_path / "1.json", tmp_path / "2.json"
    for out in outs:
        run(*files, "--out", out)

    assert outs[0].read_bytes() == outs[1].read_bytes()


@pytest.mark.parametrize("index", [0, 1])
def test_output_cannot_overwrite_an_input(capsys, files, index):
    before = files[index].read_bytes()

    assert run(*files, "--out", files[index]) == 1

    assert files[index].read_bytes() == before
    assert "sobrescribir" in capsys.readouterr().err


def test_files_from_different_captures_are_rejected(capsys, files):
    change(files[1], capture_sha256="f" * 64)

    assert run(*files) == 1
    assert "capturas distintas" in capsys.readouterr().err


@pytest.mark.parametrize(("index", "command"), [(0, "ingest"), (1, "inventory")])
def test_unknown_schema_version_says_what_to_run_again(capsys, files, index, command):
    change(files[index], schema_version=99)

    assert run(*files) == 1
    error = capsys.readouterr().err
    assert "versión 99" in error
    assert f"icsagent {command}" in error


@pytest.mark.parametrize("index", [0, 1])
@pytest.mark.parametrize("content", ["", "[]", "{}", '{"meta": 1}', '{"meta": {}}', "\udcff"])
def test_damaged_json_is_a_clear_error(capsys, files, index, content):
    files[index].write_bytes(content.encode("utf-8", "surrogateescape"))

    assert run(*files) == 1
    error = capsys.readouterr().err
    assert error.startswith("error:")
    assert files[index].name in error


def test_swapped_files_are_a_clear_error(capsys, files):
    assert run(files[1], files[0]) == 1
    assert "no es una salida válida de 'icsagent ingest'" in capsys.readouterr().err


def test_missing_file_is_a_clear_error(capsys, tmp_path, files):
    assert run(files[0], tmp_path / "no.json") == 1
    assert "no existe" in capsys.readouterr().err


def test_file_with_missing_data_is_a_clear_error(capsys, files):
    document = json.loads(files[0].read_text(encoding="utf-8"))
    del document["modbus"][0]["src_ip"]
    files[0].write_text(json.dumps(document), encoding="utf-8")

    assert run(*files) == 1
    assert capsys.readouterr().err.startswith("error:")


@pytest.mark.parametrize("wrong", ["texto", [1], 7])
def test_damaged_declaration_is_a_clear_error(capsys, files, wrong):
    document = json.loads(files[1].read_text(encoding="utf-8"))
    document["declared"] = wrong
    files[1].write_text(json.dumps(document), encoding="utf-8")

    assert run(*files) == 1
    assert capsys.readouterr().err.startswith("error:")


def reply(src: str, dst: str = MASTER, **changes) -> dict:
    return modbus(f"{src}:502", f"{dst}:50000", request=False, **changes)


def test_slave_that_starts_giving_orders():
    result = detect(
        ask(MASTER, frame=3),
        reply(PLC, frame=5),
        reply(PLC, frame=4),
        reply(PLC, frame=6),
        ask(PLC, PLC_2, frame=9),
        ask(PLC, PLC_2, frame=8),
        reply(PLC_2, PLC, frame=10),
    )

    (finding,) = found(result, "slave_as_master")
    assert (finding["severity"], finding["status"]) == ("medium", "unconfirmed")
    assert finding["techniques"] == ["T0848"]
    assert (finding["source_ip"], finding["target_ips"]) == (PLC, [PLC_2])
    assert finding["details"] == {"first_answer_frame": 4}
    assert (finding["count"], finding["evidence"]) == (2, [8, 9])


@pytest.mark.parametrize(
    ("assets", "expected"),
    [
        # Un concentrador declarado puede obedecer a uno y mandar a otros.
        (Assets(authorized_masters=[MASTER, PLC]), 0),
        (Assets(authorized_masters=[MASTER]), 1),
    ],
)
def test_authorized_equipment_may_obey_and_give_orders(assets, expected):
    result = detect(ask(MASTER), reply(PLC), ask(PLC, PLC_2), assets=assets)

    assert len(found(result, "slave_as_master")) == expected
