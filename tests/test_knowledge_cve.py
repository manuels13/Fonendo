"""Los CVE de cada equipo con `cpe`, con respuestas de NVD preparadas."""

import json

import pytest

from fonendo.cli import main
from fonendo.inventory import build as build_inventory
from fonendo.inventory.assets import Assets
from fonendo.knowledge import cve, web
from tests.fixtures.captures import capture, conversation, modbus

MASTER, PLC, OTHER = "10.0.0.9", "10.0.0.20", "10.0.0.21"
CPE = "cpe:2.3:o:schneider-electric:modicon_m340_firmware:2.7"
SECOND = "cpe:2.3:o:siemens:simatic_s7-1200_firmware:4.2"
NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."


def metric(score: float, severity: str = "HIGH", version: str = "3.1", kind: str = "Primary"):
    data = {"version": version, "vectorString": f"v{version}", "baseScore": score}
    entry = {"source": "nvd@nist.gov", "type": kind, "cvssData": data}
    # En CVSS 2, NVD pone la gravedad fuera de `cvssData`.
    (entry if version == "2.0" else data)["baseSeverity"] = severity
    return entry


def entry(number: str, metrics=None, product: str = CPE, vulnerable=True, status="Analyzed"):
    family = product.rsplit(":", 1)[0]
    match = {"vulnerable": vulnerable, "criteria": f"{family}:*:*:*:*:*:*:*:*"}
    hardware = {"vulnerable": False, "criteria": "cpe:2.3:h:x:y:-:*:*:*:*:*:*:*"}
    nodes = [{"operator": "OR", "cpeMatch": [item]} for item in (match, hardware)]
    return {
        "cve": {
            "id": number,
            "vulnStatus": status,
            "descriptions": [{"lang": "es", "value": "texto"}, {"lang": "en", "value": "text"}],
            "metrics": metrics if metrics is not None else {"cvssMetricV31": [metric(7.5)]},
            "configurations": [{"operator": "AND", "nodes": nodes}],
        }
    }


def answer(*entries, total=None, date="2026-12-29T10:00:00.000") -> dict:
    return {
        "totalResults": len(entries) if total is None else total,
        "timestamp": date,
        "vulnerabilities": list(entries),
    }


@pytest.fixture
def nvd(monkeypatch):
    """Lo que responde NVD a cada CPE. Devuelve también las consultas recibidas."""
    answers, asked = {}, []

    def get_json(url, params):
        assert url == "https://services.nvd.nist.gov/rest/json/cves/2.0"
        asked.append(params)
        found = answers[params["virtualMatchString"]]
        if isinstance(found, list):
            found = found.pop(0)
        if isinstance(found, Exception):
            raise found
        return found

    monkeypatch.setattr(web, "get_json", get_json)
    return answers, asked


def inventory(details: dict[str, dict], **changes) -> dict:
    lines = [
        conversation(f"{MASTER}:5000{n}", f"{ip}:502", protocols=["mbtcp", "modbus"])
        for n, ip in enumerate((PLC, OTHER))
    ]
    messages = [modbus(f"{MASTER}:50000", f"{PLC}:502", request=True, frame=4)]
    declared = {ip: {"name": None, "system": None, "cpe": None} | d for ip, d in details.items()}
    return build_inventory(capture(lines, messages), Assets(details=declared)) | changes


def search(details: dict[str, dict]) -> dict:
    return cve.search(inventory(details))


def ids(result: dict, index: int = 0) -> list[str]:
    return [item["id"] for item in result["vulnerabilities"][index]["cves"]]


def test_host_with_its_vulnerabilities(nvd):
    nvd[0][CPE] = answer(entry("CVE-2018-7842", {"cvssMetricV31": [metric(9.8, "CRITICAL")]}))

    result = search({PLC: {"name": "PLC bombeo", "cpe": CPE}})

    assert result["vulnerabilities"] == [
        {
            "ip": PLC,
            "name": "PLC bombeo",
            "cpe": CPE,
            "cves": [
                {
                    "id": "CVE-2018-7842",
                    "url": "https://nvd.nist.gov/vuln/detail/CVE-2018-7842",
                    "description": "text",
                    "cvss": {
                        "version": "3.1",
                        "score": 9.8,
                        "severity": "critical",
                        "vector": "v3.1",
                    },
                }
            ],
        }
    ]
    assert result["date"] == "2026-12-29T10:00:00.000"


def test_only_the_cpe_is_sent(nvd):
    nvd[0][CPE] = answer()
    search({PLC: {"name": "PLC bombeo", "cpe": CPE}})

    assert nvd[1] == [{"virtualMatchString": CPE, "startIndex": 0}]


def test_two_hosts_of_the_same_model_need_one_request(nvd):
    nvd[0][CPE] = answer(entry("CVE-2018-7842"))
    result = search({PLC: {"cpe": CPE}, OTHER: {"cpe": CPE}})

    assert len(nvd[1]) == 1
    assert [item["ip"] for item in result["vulnerabilities"]] == [PLC, OTHER]
    assert ids(result, 0) == ids(result, 1) == ["CVE-2018-7842"]


def test_answer_in_several_pages(nvd):
    pages = [answer(entry("CVE-2018-0001"), entry("CVE-2018-0002"), total=3)]
    pages.append(answer(entry("CVE-2018-0003"), total=3, date="2026-12-28T10:00:00.000"))
    nvd[0][CPE] = pages

    result = search({PLC: {"cpe": CPE}})

    assert ids(result) == ["CVE-2018-0001", "CVE-2018-0002", "CVE-2018-0003"]
    assert [params["startIndex"] for params in nvd[1]] == [0, 2]
    # La más antigua: es lo que se puede asegurar de todo el conjunto.
    assert result["date"] == "2026-12-28T10:00:00.000"


def test_incomplete_answer_does_not_ask_forever(nvd):
    nvd[0][CPE] = [answer(entry("CVE-2018-0001"), total=5), answer(total=5)]
    result = search({PLC: {"cpe": CPE}})

    assert result["vulnerabilities"][0]["cves"] is None
    assert any("no se entiende" in text for text in result["warnings"])


def test_what_does_not_affect_the_host_is_left_out(nvd):
    nvd[0][CPE] = answer(
        entry("CVE-2018-0001", vulnerable=False),
        entry("CVE-2018-0002", product=SECOND),
        entry("CVE-2018-0003", product=CPE.replace("m340", "m340_x")),
        entry("CVE-2018-0004", status="Rejected"),
        entry("CVE-2018-0005"),
    )

    assert ids(search({PLC: {"cpe": CPE}})) == ["CVE-2018-0005"]


def test_incomplete_entry_does_not_spoil_the_rest(nvd):
    bare, silent = entry("CVE-2018-0001"), entry("CVE-2018-0002")
    del bare["cve"]["configurations"]
    silent["cve"]["descriptions"] = []
    nvd[0][CPE] = answer(bare, silent)
    result = search({PLC: {"cpe": CPE}})

    assert ids(result) == ["CVE-2018-0002"]
    assert result["vulnerabilities"][0]["cves"][0]["description"] is None


def test_product_with_escaped_signs(nvd):
    strange = r"cpe:2.3:a:x:a\:b:1.0"
    nvd[0][strange] = answer(
        entry("CVE-2018-0001", product=strange),
        entry("CVE-2018-0002", product=r"cpe:2.3:a:x:a\:c:1.0"),
    )

    assert ids(search({PLC: {"cpe": strange}})) == ["CVE-2018-0001"]


@pytest.mark.parametrize(
    ("metrics", "expected"),
    [
        ({"cvssMetricV2": [metric(5, "MEDIUM", "2.0")]}, ("2.0", 5, "medium")),
        (
            {
                "cvssMetricV2": [metric(5, "MEDIUM", "2.0")],
                "cvssMetricV30": [metric(8, version="3.0")],
                "cvssMetricV31": [metric(9, "CRITICAL")],
            },
            ("3.1", 9, "critical"),
        ),
        # La de NVD (Primary) antes que la de un tercero, aunque sea de una versión más nueva.
        (
            {
                "cvssMetricV40": [metric(6, "MEDIUM", "4.0", "Secondary")],
                "cvssMetricV31": [metric(3, "LOW", kind="Secondary"), metric(9, "CRITICAL")],
            },
            ("3.1", 9, "critical"),
        ),
        ({"cvssMetricV40": [metric(6, "MEDIUM", "4.0", "Secondary")]}, ("4.0", 6, "medium")),
        ({"ssvcV203": [{"source": "x", "ssvcData": {}}]}, None),
        ({}, None),
    ],
)
def test_score(nvd, metrics, expected):
    nvd[0][CPE] = answer(entry("CVE-2018-0001", metrics))
    found = search({PLC: {"cpe": CPE}})["vulnerabilities"][0]["cves"][0]["cvss"]

    assert (found and (found["version"], found["score"], found["severity"])) == expected


def test_worst_first(nvd):
    scores = {"CVE-2018-0001": 5, "CVE-2018-0003": 9, "CVE-2018-0002": 9}
    entries = [entry(number, {"cvssMetricV31": [metric(s)]}) for number, s in scores.items()]
    nvd[0][CPE] = answer(entry("CVE-2018-0000", {}), *entries)

    assert ids(search({PLC: {"cpe": CPE}})) == [
        "CVE-2018-0002",
        "CVE-2018-0003",
        "CVE-2018-0001",
        "CVE-2018-0000",
    ]


def test_finding_nothing_is_not_presented_as_safe(nvd):
    nvd[0][CPE] = answer()
    result = search({PLC: {"cpe": CPE}})

    assert result["vulnerabilities"][0]["cves"] == []
    assert any("no significa que un equipo sea seguro" in text for text in result["warnings"])


def test_error_with_one_model_does_not_stop_the_others(nvd):
    nvd[0][CPE] = web.WebError("error 404", 404)
    nvd[0][SECOND] = answer(entry("CVE-2020-0001", product=SECOND))
    result = search({PLC: {"cpe": CPE}, OTHER: {"cpe": SECOND}})

    assert result["vulnerabilities"][0]["cves"] is None
    assert ids(result, 1) == ["CVE-2020-0001"]
    assert f"no se pudieron buscar los CVE de {CPE}: error 404" in result["warnings"]


@pytest.mark.parametrize("code", [None, 403, 503])
def test_server_down_is_asked_only_once(nvd, code):
    nvd[0][CPE] = web.WebError("no hay red", code)
    result = search({PLC: {"cpe": CPE}, OTHER: {"cpe": SECOND}})

    assert len(nvd[1]) == 1
    assert [item["cves"] for item in result["vulnerabilities"]] == [None, None]
    assert result["date"] is None
    for model in (CPE, SECOND):
        assert f"no se pudieron buscar los CVE de {model}: no hay red" in result["warnings"]


@pytest.mark.parametrize(
    "found",
    [
        [],
        {},
        {"totalResults": 1, "timestamp": "x", "vulnerabilities": [{}]},
        {"totalResults": "x", "timestamp": "x", "vulnerabilities": []},
        answer(entry("CVE-2018-0001&x=1")),
        answer(entry("CVE-2018-0001", {"cvssMetricV31": [{"type": "Primary", "cvssData": {}}]})),
    ],
)
def test_unexpected_answer(nvd, found):
    nvd[0][CPE] = [found]
    result = search({PLC: {"cpe": CPE}})

    assert result["vulnerabilities"][0]["cves"] is None
    assert any("no se entiende" in text for text in result["warnings"])


def test_hosts_without_cpe_are_counted(nvd):
    nvd[0][CPE] = answer()
    warnings = search({PLC: {"cpe": CPE}})["warnings"]

    assert "equipos sin 'cpe' en activos.toml, de los que no se buscan CVE: 2" in warnings


def test_addresses_that_sent_nothing_are_not_counted_as_hosts(nvd):
    document = inventory({})
    document["hosts"][2]["seen_sending"] = False

    warnings = cve.search(document)["warnings"]
    assert "equipos sin 'cpe' en activos.toml, de los que no se buscan CVE: 2" in warnings


def test_nobody_has_cpe(nvd):
    result = search({})

    assert (result["vulnerabilities"], result["date"], nvd[1]) == ([], None, [])
    assert "equipos sin 'cpe' en activos.toml, de los que no se buscan CVE: 3" in result["warnings"]


def test_host_that_tells_its_model(nvd):
    document = inventory({})
    document["hosts"][1]["identities"] = [{"unit_id": 1, "declared": {"product_code": "M340"}}]
    ip = document["hosts"][1]["ip"]

    warnings = cve.search(document)["warnings"]
    assert f"equipos que dicen su modelo por Modbus; busca su CPE en NVD: {ip}" in warnings


def test_declared_host_that_is_not_in_the_capture(nvd):
    result = search({"10.9.9.9": {"cpe": CPE}, "10.9.9.8": {"name": "sin cpe"}})

    assert (result["vulnerabilities"], nvd[1]) == ([], [])
    assert "equipos con 'cpe' que no aparecen en la captura: 10.9.9.9" in result["warnings"]


@pytest.fixture
def files(tmp_path):
    from fonendo.detection import build as detect

    line = conversation(f"{MASTER}:50000", f"{PLC}:502", protocols=["mbtcp", "modbus"])
    found = capture([line], [modbus(f"{MASTER}:50000", f"{PLC}:502", request=True, frame=4)])
    declared = {PLC: {"name": None, "system": None, "cpe": CPE}}
    document = build_inventory(found, Assets(details=declared))
    paths = tmp_path / "h.json", tmp_path / "i.json"
    for path, content in zip(paths, (detect(found, document), document), strict=True):
        path.write_text(json.dumps(content), encoding="utf-8")
    return [str(path) for path in paths]


def test_command(nvd, files, tmp_path, capsys):
    nvd[0][CPE] = answer(entry("CVE-2018-0001"), entry("CVE-2018-0002"))
    out = tmp_path / "e.json"

    assert main(["explain", *files, "--cve", "--out", str(out)]) == 0

    result = json.loads(out.read_text(encoding="utf-8"))
    assert [item["id"] for item in result["vulnerabilities"][0]["cves"]] == [
        "CVE-2018-0001",
        "CVE-2018-0002",
    ]
    assert result["meta"]["nvd_date"] == "2026-12-29T10:00:00.000"
    assert result["meta"]["nvd_notice"] == NOTICE
    assert any("no significa" in text for text in result["meta"]["warnings"])
    shown = capsys.readouterr().err
    assert "3 medidas, 2 CVE\n" in shown.splitlines(keepends=True)[0]
    assert NOTICE in shown


def test_command_without_network(nvd, files, capsys):
    nvd[0][CPE] = web.WebError("no hay red")

    assert main(["explain", *files, "--cve"]) == 0

    shown = capsys.readouterr()
    result = json.loads(shown.out)
    assert result["findings"][0]["measures"]
    assert result["vulnerabilities"][0]["cves"] is None
    assert "no hay red" in shown.err
    assert "0 CVE" not in shown.err


def test_command_without_the_option_asks_nothing(nvd, files, capsys):
    assert main(["explain", *files]) == 0

    result = json.loads(capsys.readouterr().out)
    assert nvd[1] == []
    assert result["vulnerabilities"] is None
    assert (result["meta"]["nvd_date"], result["meta"]["nvd_notice"]) == (None, None)
