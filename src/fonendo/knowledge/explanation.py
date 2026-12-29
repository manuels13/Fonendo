"""Pide al modelo que explique los hallazgos y comprueba lo que contesta.

Las comprobaciones detectan datos inventados, no un razonamiento equivocado.
"""

import json
import re
from ipaddress import ip_address

from fonendo.knowledge import gemini, web
from fonendo.knowledge.request import MAX_DEVICES, MAX_MEASURES, aliases, build_request

ATTEMPTS = 2
MAX_TEXT = 2000
MAX_CAUSES = 10

# Lo que el modelo solo puede citar si se le ha dado. IEC 104 e ISO-TSAP son protocolos.
IDENTIFIERS = re.compile(
    r"CVE-\d+-\d+|CWE-\d+|\bT\d{4}(?:\.\d{3})?|\bM\d{4}\b|equipo-\d+|https?://|www\."
    r"|\b(?:NIST|NERC|NIS ?2|IEC(?!\W*(?:104|60870))|ISO(?!\W*TSAP))\b"
    r"(?:[ /-]*(?:SP|CIP)?[ -]*\d[\d-]*)?"
    r"|(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}",
    re.IGNORECASE,
)
ADDRESS = re.compile(r"[0-9a-f:.]{3,}", re.IGNORECASE)
ATTACK = re.compile(
    r"\b(?:ha habido|hubo|ha ocurrido|se ha producido|(?:ha|han|habéis) sufrido"
    r"|(?:está|están) sufriendo) un (?:ciber)?ataque",
    re.IGNORECASE,
)


def _is_address(text: str) -> bool:
    try:
        ip_address(text.strip("."))
    except ValueError:
        return False
    return True


def _text(value: object) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_TEXT:
        raise ValueError("texto vacío, demasiado largo o de otro tipo")
    return value.strip()


def _list(value: object, most: int) -> list:
    if not isinstance(value, list) or len(value) > most:
        raise ValueError("lista demasiado larga o de otro tipo")
    return value


def _keys(value: object, expected: set[str]) -> dict:
    if not isinstance(value, dict) or value.keys() != expected:
        raise ValueError("faltan campos o sobran")
    return value


def _check_words(texts: list[str], given: str) -> None:
    known = set(IDENTIFIERS.findall(given))
    for text in texts:
        if set(IDENTIFIERS.findall(text)) - known:
            raise ValueError("cita algo que no se le dio")
        if any(map(_is_address, ADDRESS.findall(text))):
            raise ValueError("cita una dirección")
        if ATTACK.search(text):
            raise ValueError("afirma que ha habido un ataque")


def check(text: str, request: dict) -> dict:
    """La respuesta, ya comprobada. Si algo no cuadra, ValueError."""
    given = [measure["id"] for measure in json.loads(request["input"])["measures"]]
    expected = set(request["response_format"]["schema"]["properties"])
    answer = _keys(json.loads(text), expected)
    chosen = [
        _keys(item, {"id", "how"}) for item in _list(answer.get("measures", []), MAX_MEASURES)
    ]
    numbers = [item["id"] for item in chosen]
    if len(set(numbers)) != len(numbers) or not set(numbers) <= set(given):
        raise ValueError("medidas repetidas o que no se le dieron")
    if given and not chosen:
        raise ValueError("no elige ninguna medida")
    result = {
        "meaning": _text(answer["meaning"]),
        "consequence": _text(answer["consequence"]),
        "legitimate_causes": [
            _text(item) for item in _list(answer["legitimate_causes"], MAX_CAUSES)
        ],
        "measures": [{"id": item["id"], "how": _text(item["how"])} for item in chosen],
    }
    texts = [result["meaning"], result["consequence"], *result["legitimate_causes"]]
    _check_words(texts + [item["how"] for item in chosen], request["input"])
    return result


def _explain(request: dict, key: str) -> tuple[dict | None, str | None]:
    """La explicación o el motivo por el que falta."""
    reason = None
    for _ in range(ATTEMPTS):
        text = gemini.ask(request, key)
        if text is None:
            reason = "el modelo no terminó la respuesta"
            continue
        try:
            return check(text, request), None
        except (ValueError, TypeError):
            reason = "la respuesta del modelo no superó las comprobaciones"
    return None, reason


def explain_all(findings: list[dict], inventory: dict, model: str) -> dict:
    """Una petición por hallazgo. Si el servicio no responde, no insiste con los demás."""
    results: dict[str, dict] = {}
    missing: dict[str, list[str]] = {}
    key, down = "", None
    try:
        key = gemini.read_key()
    except web.WebError as error:
        down = str(error)
    for finding in findings:
        explanation, reason = None, down
        if not down:
            try:
                explanation, reason = _explain(build_request(finding, inventory, model), key)
            except web.WebError as error:
                reason = down = str(error)
        if explanation:
            devices = dict(list(aliases(finding).items())[:MAX_DEVICES])
            explanation = {"generated_by": model, "devices": devices, **explanation}
        else:
            missing.setdefault(reason, []).append(finding["id"])
        results[finding["id"]] = {"explanation": explanation, "explanation_error": reason}
    warnings = [
        f"hallazgos sin explicación: {', '.join(numbers)} ({reason})"
        for reason, numbers in missing.items()
    ]
    if any(item["explanation"] for item in results.values()):
        warnings.append(
            f"explicaciones generadas por un modelo ({model}): pueden contener errores; "
            "contrástalas con los datos del hallazgo"
        )
    return {"model": model, "findings": results, "warnings": warnings}
