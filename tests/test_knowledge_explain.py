"""Las explicaciones del modelo, con un modelo falso: qué se acepta y qué no."""

import json

import pytest

from fonendo.cli import main
from fonendo.knowledge import explanation, gemini, web
from tests.test_knowledge_request import INTRUDER, PLC, documents, files  # noqa: F401

KEY = "AIzaClaveSecreta123"
URL = "https://generativelanguage.googleapis.com/v1/interactions"


def answer(**changes) -> dict:
    return {
        "meaning": "El equipo-1 envía órdenes de escritura al equipo-2 sin estar autorizado.",
        "consequence": "Podría cambiar el funcionamiento de la planta.",
        "legitimate_causes": ["Un equipo nuevo que aún no está en la lista."],
        "measures": [{"id": "M0930", "how": "Separar las redes en la próxima parada."}],
    } | changes


def interaction(content, status: str = "completed") -> dict:
    text = content if isinstance(content, str) else json.dumps(content)
    return {
        "status": status,
        "steps": [
            {"type": "thought", "content": [{"type": "text", "text": "pienso"}]},
            {"type": "model_output", "content": [{"type": "text", "text": text}]},
        ],
    }


@pytest.fixture
def model(monkeypatch):
    """Respuestas preparadas, en orden; la última se repite. Apunta cada petición."""
    answers, asked = [interaction(answer())], []

    def post_json(url, body, headers):
        assert url == URL
        asked.append((body, headers))
        found = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(found, Exception):
            raise found
        return found

    monkeypatch.setattr(web, "post_json", post_json)
    monkeypatch.setattr(gemini.time, "sleep", lambda seconds: asked.append(seconds))
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    return answers, asked


def explain_one(rule: str = "unauthorized_write") -> dict:
    detection, inventory = documents()
    findings = [item for item in detection["findings"] if item["rule"] == rule]
    result = explanation.explain_all(findings, inventory, "un-modelo")
    return result["findings"][findings[0]["id"]] | {"warnings": result["warnings"]}


def test_accepted_explanation(model):
    result = explain_one()

    assert result["explanation"] == {
        "generated_by": "un-modelo",
        "devices": {"equipo-1": INTRUDER, "equipo-2": PLC},
        **answer(),
    }
    assert result["explanation_error"] is None
    ((body, headers),) = model[1]
    assert headers == {"x-goog-api-key": KEY}
    assert body["store"] is False
    assert KEY not in json.dumps(body)
    assert any("un-modelo" in text and "puede" in text for text in result["warnings"])


@pytest.mark.parametrize(
    "bad",
    [
        "no es JSON",
        "[" * 200_000,
        "[]",
        {},
        answer(extra="x"),
        answer(meaning=""),
        answer(meaning="   "),
        answer(meaning=3),
        answer(consequence="x" * 2001),
        answer(legitimate_causes="una"),
        answer(legitimate_causes=[1]),
        answer(legitimate_causes=["x"] * 11),
        answer(measures=[]),
        answer(measures=[{"id": "M0930"}]),
        answer(measures=["M0930"]),
        answer(measures=[{"id": "M0930", "how": "a"}, {"id": "M0930", "how": "b"}]),
        answer(measures=[{"id": m, "how": "a"} for m in ("M0930", "M0937", "M0807", "M0802")]),
        # Una medida real, pero que no estaba en la lista enviada.
        answer(measures=[{"id": "M0815", "how": "a"}]),
        answer(measures=[{"id": "M9999", "how": "a"}]),
        answer(meaning="Como en CVE-2015-5374."),
        answer(meaning="Es la técnica T0855."),
        answer(meaning="Es la técnica T0836.001."),
        answer(consequence="Aplica M0815."),
        answer(consequence="El equipo 10.0.0.20 podría parar."),
        answer(consequence="Podría parar el equipo 10.0.0.20."),
        answer(consequence="El equipo 10.0.0.20:502 podría parar."),
        answer(consequence="Equipo 10.0.0.20: podría parar."),
        answer(consequence="El equipo fe80::1 podría parar."),
        answer(consequence="Equipo fe80::1: podría parar."),
        answer(consequence="Podría parar la red 2001:db8::"),
        answer(measures=[{"id": "M0930", "how": "Corrige CVE-2015-5374."}]),
        answer(consequence="La MAC 02:00:00:00:00:66 es rara."),
        # Las medidas enviadas citan la IEC 62443, pero no esta.
        answer(legitimate_causes=["Lo pide IEC 61511."]),
        answer(legitimate_causes=["Lo pide la norma NIST SP 800-82."]),
        answer(legitimate_causes=["Mira https://example.com"]),
        answer(meaning="El equipo-7 escribe."),
        answer(meaning="Ha habido un ataque."),
        answer(meaning="Esto es un ataque."),
        answer(meaning="Esto es un ataque y no un fallo."),
        answer(meaning="Un atacante ha tomado el control."),
        answer(meaning="No es normal. Se trata de un ataque."),
        answer(consequence="La planta ha sufrido un ciberataque."),
    ],
)
def test_wrong_answer_is_asked_again_and_then_discarded(model, bad):
    model[0][:] = [interaction(bad)]
    result = explain_one()

    assert len(model[1]) == 2
    assert result["explanation"] is None
    assert result["explanation_error"] == "la respuesta del modelo no superó las comprobaciones"
    assert any("no superó las comprobaciones" in text for text in result["warnings"])


def test_second_answer_can_be_right(model):
    model[0][:] = [interaction({}), interaction(answer())]

    assert explain_one()["explanation"]["meaning"] == answer()["meaning"]
    assert len(model[1]) == 2


@pytest.mark.parametrize(
    "good",
    [
        answer(meaning="Es la técnica T0836, y no significa que haya habido un ataque."),
        answer(
            consequence="Podría ocurrir un ataque. El equipo-2 dejaría de responder a las 10:30."
        ),
        answer(legitimate_causes=[]),
        answer(meaning="Equipo-1 envía órdenes."),
        answer(consequence="Podría significar que un atacante ha entrado en la red."),
        answer(consequence="Otra posibilidad es un ataque."),
        answer(consequence="Conviene mirar si un atacante ha entrado."),
        answer(meaning="No se puede saber si ha habido un ataque."),
        answer(meaning="Esto no es un ataque: es un aviso de las 10:30:15."),
        answer(meaning="Usa IEC 104 e ISO-TSAP. La norma IEC 62443 pide separar las redes."),
        answer(measures=[{"id": m, "how": "a"} for m in ("M0930", "M0937", "M0807")]),
    ],
)
def test_right_answers_are_not_discarded(model, good):
    model[0][:] = [interaction(good)]

    assert explain_one()["explanation"] is not None


@pytest.mark.parametrize(
    "broken",
    [
        interaction(answer(), status="incomplete"),
        interaction(answer(), status="failed"),
        {"status": "completed", "steps": []},
        {"status": "completed"},
        {},
        [],
        {"status": "completed", "steps": [{"type": "model_output"}]},
    ],
)
def test_cut_or_empty_answer(model, broken):
    model[0][:] = [broken]
    result = explain_one()

    assert result["explanation"] is None
    assert result["explanation_error"] == "el modelo no terminó la respuesta"
    assert len(model[1]) == 2


def test_finding_without_measures(model):
    detection, inventory = documents()
    finding = detection["findings"][0] | {"rule": "incomplete_audit", "techniques": []}
    without = answer()
    del without["measures"]

    model[0][:] = [interaction(without)]
    result = explanation.explain_all([finding], inventory, "m")["findings"][finding["id"]]
    assert result["explanation"]["measures"] == []

    model[0][:] = [interaction(answer())]
    result = explanation.explain_all([finding], inventory, "m")["findings"][finding["id"]]
    assert result["explanation"] is None


def many(count: int) -> tuple[list[dict], dict]:
    detection, inventory = documents()
    finding = next(f for f in detection["findings"] if f["rule"] == "unauthorized_write")
    return [finding | {"id": f"H{n:03}"} for n in range(1, count + 1)], inventory


def test_nothing_is_sent_if_a_finding_is_wrong(model):
    findings, inventory = many(1)
    wrong = findings[0] | {"id": "H002", "rule": "inventada", "techniques": []}

    with pytest.raises(KeyError):
        explanation.explain_all([*findings, wrong], inventory, "m")
    assert model[1] == []


@pytest.mark.parametrize("code", [429, 500, 503])
def test_busy_service_is_tried_again(model, code):
    model[0][:] = [*[web.WebError("ocupado", code)] * 3, interaction(answer())]
    findings, inventory = many(1)
    result = explanation.explain_all(findings, inventory, "m")

    assert result["findings"]["H001"]["explanation"]
    assert [item for item in model[1] if not isinstance(item, tuple)] == [30, 60, 120]


@pytest.mark.parametrize(("wait", "requests"), [(120, 4), (121, 1)])
def test_it_does_not_wait_for_a_daily_quota(model, wait, requests):
    model[0][:] = [web.WebError("sin cuota", 429, wait)]
    findings, inventory = many(3)
    explanation.explain_all(findings, inventory, "m")

    assert len([item for item in model[1] if isinstance(item, tuple)]) == requests


@pytest.mark.parametrize(("code", "requests"), [(429, 4), (503, 4), (400, 1), (403, 1), (None, 1)])
def test_without_service_it_does_not_insist(model, code, requests):
    model[0][:] = [web.WebError("no se puede", code)]
    findings, inventory = many(3)
    result = explanation.explain_all(findings, inventory, "m")

    assert len([item for item in model[1] if isinstance(item, tuple)]) == requests
    for item in result["findings"].values():
        assert (item["explanation"], item["explanation_error"]) == (None, "no se puede")
    assert "hallazgos sin explicación: H001, H002, H003 (no se puede)" in result["warnings"]
    assert not any("generad" in text for text in result["warnings"])


@pytest.mark.parametrize(
    ("key", "reason"),
    [
        (None, "falta la clave en la variable GEMINI_API_KEY"),
        ("", "falta la clave en la variable GEMINI_API_KEY"),
        ("clave\ncon salto", "la clave de GEMINI_API_KEY tiene caracteres no válidos"),
        ("clavé", "la clave de GEMINI_API_KEY tiene caracteres no válidos"),
    ],
)
def test_without_a_usable_key(model, monkeypatch, key, reason):
    monkeypatch.delenv("GEMINI_API_KEY")
    if key is not None:
        monkeypatch.setenv("GEMINI_API_KEY", key)

    assert explain_one()["explanation_error"] == reason
    assert model[1] == []


def test_spaces_around_the_key(model, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", f" {KEY}\r\n")
    explain_one()

    assert model[1][0][1] == {"x-goog-api-key": KEY}


def test_command(model, files, tmp_path, capsys):  # noqa: F811
    detection, _ = documents()
    given = json.loads(json.dumps(detection["findings"]))
    out = tmp_path / "e.json"

    assert main(["explain", *files, "--llm", "--model", "otro", "--out", str(out)]) == 0

    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["meta"]["model"] == "otro"
    assert any("generadas por un modelo (otro)" in text for text in result["meta"]["warnings"])
    shown = next(f for f in result["findings"] if f["rule"] == "unauthorized_write")
    assert shown["explanation"]["generated_by"] == "otro"
    for before, after in zip(given, result["findings"], strict=True):
        for name in ("id", "rule", "severity", "status", "evidence", "count", "details"):
            assert after[name] == before[name]
    err = capsys.readouterr().err
    assert "explicados por el modelo" in err.splitlines()[0]
    assert KEY not in err + out.read_text(encoding="utf-8")


@pytest.mark.parametrize("out", ["no/existe.json", "."])
def test_wrong_output_is_seen_before_asking(model, files, tmp_path, capsys, out):  # noqa: F811
    assert main(["explain", *files, "--llm", "--out", str(tmp_path / out)]) == 1

    assert model[1] == []
    assert "no se puede escribir en" in capsys.readouterr().err


@pytest.mark.parametrize("failure", [web.WebError("error 400", 400), interaction("nada")])
def test_command_ends_well_without_the_model(model, files, capsys, failure):  # noqa: F811
    model[0][:] = [failure]

    assert main(["explain", *files, "--llm"]) == 0

    shown = capsys.readouterr()
    result = json.loads(shown.out)
    assert all(finding["explanation"] is None for finding in result["findings"])
    assert any(finding["measures"] for finding in result["findings"])
    assert KEY not in shown.out + shown.err


def test_without_llm_nobody_is_asked(model, files, capsys):  # noqa: F811
    assert main(["explain", *files]) == 0

    result = json.loads(capsys.readouterr().out)
    assert model[1] == []
    assert result["meta"]["model"] is None
    for finding in result["findings"]:
        assert (finding["explanation"], finding["explanation_error"]) == (None, None)
