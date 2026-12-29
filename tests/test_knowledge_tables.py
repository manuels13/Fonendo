"""Las tablas que relacionan cada regla con ATT&CK y con las normas."""

import re
from pathlib import Path

import pytest

import fonendo.detection.rules as rules
from fonendo.knowledge.tables import INFORMATIVE, RULE_MEASURES, attack, measures_for
from tools.extract_attack import extract, plain

RULE_NAMES = {rule.name for rule in rules.RULES}


def used_techniques() -> set[str]:
    source = "".join(
        path.read_text(encoding="utf-8") for path in Path(rules.__file__).parent.glob("*.py")
    )
    return set(re.findall(r'"(T\d{4}(?:\.\d{3})?)"', source))


def test_techniques_of_the_rules_are_current_and_have_measures():
    used = used_techniques()

    assert len(used) == 12
    for technique in used:
        assert attack()["techniques"][technique]["measures"], technique


def test_measures_chosen_by_hand_exist():
    assert RULE_MEASURES.keys() | INFORMATIVE <= RULE_NAMES
    assert not RULE_MEASURES.keys() & INFORMATIVE
    for rule, measures in RULE_MEASURES.items():
        assert measures, rule
        assert set(measures) <= attack()["measures"].keys(), rule


def test_no_rule_is_forgotten():
    spec = Path(__file__).parents[1] / "spec" / "SPEC-deteccion.md"
    rows = re.findall(r"^\| `(\w+)` \|.*\| ([^|]+) \|$", spec.read_text(encoding="utf-8"), re.M)
    without_technique = {rule for rule, technique in rows if technique == "—"} & RULE_NAMES

    assert len(without_technique) == 14
    assert without_technique <= RULE_MEASURES.keys() | INFORMATIVE


def test_measures_of_a_finding():
    found = measures_for("rogue_master", ["T0848"])

    assert [item["id"] for item in found] == ["M0802", "M0807", "M0813", "M0930", "M0937"]
    segmentation = found[3]
    assert segmentation["name"] == "Network Segmentation"
    assert segmentation["url"] == "https://attack.mitre.org/mitigations/M0930"
    assert segmentation["controls"] == [
        "IEC 62443-3-3:2013 - SR 5.1",
        "IEC 62443-4-2:2019 - CR 5.1",
        "NIST SP 800-53 Rev. 5 - AC-3",
    ]


def test_advice_is_the_one_for_the_technique():
    found = {item["id"]: item["advice"] for item in measures_for("rogue_master", ["T0848"])}
    message = "Devices should authenticate all messages between master and outstation assets."

    assert found["M0813"] == [message]
    # Dos técnicas pueden dar dos consejos para la misma medida, o el mismo.
    both = {item["id"]: item["advice"] for item in measures_for("x", ["T0848", "T0830", "T0848"])}
    assert len(both["M0802"]) == 2
    assert all(item["advice"] == [] for item in measures_for("old_tls", []))


def test_measures_shared_by_two_techniques_appear_once():
    found = [item["id"] for item in measures_for("unauthorized_write", ["T1692.001", "T0836"])]

    assert len(found) == len(set(found))
    assert {"M0818", "M0930", "M0947"} <= set(found)


def test_measures_of_a_rule_without_technique():
    found = [item["id"] for item in measures_for("old_tls", [])]

    assert found == list(RULE_MEASURES["old_tls"])
    assert measures_for("masters_not_declared", []) == []


def test_where_each_measure_comes_from():
    # ATT&CK solo propone un temporizador contra la denegación de servicio.
    found = measures_for("listen_only", ["T0814"])

    assert [(item["id"], item["source"]) for item in found] == [
        ("M0937", "fonendo"),
        ("M0807", "fonendo"),
        ("M0815", "attack"),
    ]
    assert found[0]["advice"] == []


def test_measure_chosen_by_hand_that_is_also_in_attack():
    found = measures_for("multiple_writers", ["T0848"])

    assert [(item["id"], item["source"]) for item in found] == [
        ("M0800", "fonendo"),
        ("M0807", "attack"),
        ("M0813", "attack"),
        ("M0802", "attack"),
        ("M0930", "attack"),
        ("M0937", "attack"),
    ]


def test_no_finding_depends_on_a_single_measure():
    single = {"device_identification", "function_scan", "host_sweep", "unit_id_sweep"}
    single |= {"listen_only", "request_flood", "syn_flood"}

    for rule in single:
        assert "M0937" in RULE_MEASURES[rule], rule


def test_unknown_rule_or_technique_is_an_error():
    with pytest.raises(KeyError):
        measures_for("inventada", [])
    with pytest.raises(KeyError):
        measures_for("rogue_master", ["T9999"])


def test_copyright_notice_travels_with_the_data():
    assert attack()["notice"].startswith("© 2026 The MITRE Corporation.")
    licence = Path(rules.__file__).parents[2] / "knowledge" / "ATTACK-LICENSE.txt"
    assert attack()["notice"] in licence.read_text(encoding="utf-8")


def test_text_without_citations_or_links():
    text = "Usa [Audit](https://attack.mitre.org/mitigations/M0947).(Citation: NIST 2013)  Y más.\n"

    assert plain(text) == "Usa Audit. Y más."
    assert "(Citation" not in str(attack())
    advice = [
        text for item in attack()["techniques"].values() for text in item["measures"].values()
    ]
    assert all(advice)


def entry(kind: str, number: str, **changes) -> dict:
    reference = {"source_name": "mitre-attack", "external_id": number, "url": f"https://x/{number}"}
    return {
        "type": kind,
        "id": f"{kind}--{number}",
        "name": f"nombre {number}",
        "description": "texto",
        "external_references": [reference],
    } | changes


def link(kind: str, source: dict, target: dict, **changes) -> dict:
    ends = {"source_ref": source["id"], "target_ref": target["id"]}
    return {"type": "relationship", "relationship_type": kind, **ends} | changes


def test_extract_leaves_out_what_is_no_longer_valid():
    parent = entry("attack-pattern", "T0001")
    child = entry("attack-pattern", "T0001.001")
    old = entry("attack-pattern", "T0002", revoked=True)
    measure = entry("course-of-action", "M0002", labels=["norma"])
    other = entry("course-of-action", "M0001")
    retired = entry("course-of-action", "M0003", x_mitre_deprecated=True)
    useless = entry("course-of-action", "M0816")
    collection = {"type": "x-mitre-collection", "x_mitre_version": "20.2"}
    links = [
        link("subtechnique-of", child, parent),
        link("mitigates", measure, child, description="así"),
        link("mitigates", other, child, description="de otro modo"),
        link("mitigates", other, parent, revoked=True),
        *[link("mitigates", item, child, description="no") for item in (retired, useless)],
        link("uses", measure, parent),
    ]
    objects = [collection, parent, child, old, measure, other, retired, useless, *links]

    result = extract({"objects": objects})

    assert result["version"] == "20.2"
    assert result["techniques"] == {
        "T0001": {"name": "nombre T0001", "url": "https://x/T0001", "measures": {}},
        "T0001.001": {
            "name": "nombre T0001: nombre T0001.001",
            "url": "https://x/T0001.001",
            "measures": {"M0001": "de otro modo", "M0002": "así"},
        },
    }
    assert result["measures"].keys() == {"M0001", "M0002"}
    assert result["measures"]["M0002"]["controls"] == ["norma"]
    assert result["measures"]["M0001"]["controls"] == []
