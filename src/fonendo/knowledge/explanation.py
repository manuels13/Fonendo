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
IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
IPV6 = re.compile(r"[0-9a-f:]*:[0-9a-f:]*:[0-9a-f:]*", re.IGNORECASE)
# Solo las formas más directas: no sustituye a leer la explicación.
ATTACK = re.compile(
    r"\b(?:ha habido|hubo|ha ocurrido|se ha producido|(?:ha|han|habéis) sufrido"
    r"|(?:está|están) sufriendo|es|se trata de) un (?:ciber)?ataque|\batacantes? han?\b",
    re.IGNORECASE,
)
DOUBT = re.compile(
    r"\b(?:no|si|sin|nunca|tampoco|quizás?|tal vez|pod\w+|pued\w+|posib\w+)\b", re.IGNORECASE
)


def _identifiers(text: str) -> set[str]:
    return {found.casefold() for found in IDENTIFIERS.findall(text)}


def _has_address(text: str) -> bool:
    if IPV4.search(text):
        return True
    for found in IPV6.findall(text):
        # Los dos puntos del final pueden ser de la frase.
        for candidate in (found, found.removesuffix(":")):
            try:
                ip_address(candidate)
            except ValueError:
                continue
            return True
    return False


def _claims_attack(text: str) -> bool:
    """«No se sabe si ha habido un ataque» no lo afirma."""
    for sentence in re.split(r"[.;:\n]", text):
        found = ATTACK.search(sentence)
        if found and not DOUBT.search(sentence[: found.start()]):
            return True
    return False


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
    known = _identifiers(given)
    for text in texts:
        if _identifiers(text) - known:
            raise ValueError("cita algo que no se le dio")
        if _has_address(text):
            raise ValueError("cita una dirección")
        if _claims_attack(text):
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
        except (ValueError, TypeError, RecursionError):
            reason = "la respuesta del modelo no superó las comprobaciones"
    return None, reason


def explain_all(findings: list[dict], inventory: dict, model: str) -> dict:
    """Una petición por hallazgo. Si el servicio no responde, no insiste con los demás."""
    # Todas antes de enviar la primera: si un hallazgo está mal, no sale nada.
    requests = [build_request(finding, inventory, model) for finding in findings]
    results: dict[str, dict] = {}
    missing: dict[str, list[str]] = {}
    key, down = "", None
    try:
        key = gemini.read_key()
    except web.WebError as error:
        down = str(error)
    for finding, request in zip(findings, requests, strict=True):
        explanation, reason = None, down
        if not down:
            try:
                explanation, reason = _explain(request, key)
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
