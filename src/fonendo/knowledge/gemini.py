"""Habla con la API de Gemini. Es lo único que habría que cambiar para usar otro proveedor."""

import os
import re
import time

from fonendo.knowledge import web

URL = "https://generativelanguage.googleapis.com/v1/interactions"
KEY_NAME = "GEMINI_API_KEY"
# Segundos antes de cada nuevo intento, si se acaba la cuota o el servicio está saturado.
RETRY_WAITS = (30, 60, 120)


def read_key() -> str:
    key = os.environ.get(KEY_NAME, "").strip()
    if not key:
        raise web.WebError(f"falta la clave en la variable {KEY_NAME}")
    # Con otros caracteres, el error de Python al crear la cabecera enseñaría la clave.
    if not re.fullmatch(r"[!-~]+", key):
        raise web.WebError(f"la clave de {KEY_NAME} tiene caracteres no válidos")
    return key


def ask(request: dict, key: str) -> str | None:
    """El texto de la respuesta, o None si el modelo no la terminó."""
    headers = {"x-goog-api-key": key}
    for wait in (*RETRY_WAITS, None):
        try:
            answer = web.post_json(URL, request, headers)
            break
        except web.WebError as error:
            temporary = error.code == 429 or (error.code or 0) >= 500
            # Una cuota diaria no vuelve en unos minutos.
            if wait is None or not temporary or (error.wait or 0) > RETRY_WAITS[-1]:
                raise
        time.sleep(wait)
    try:
        if answer["status"] != "completed":
            return None
        texts = [
            part["text"]
            for step in answer["steps"]
            if step["type"] == "model_output"
            for part in step["content"]
            if part["type"] == "text"
        ]
        return "".join(texts) or None
    except (KeyError, TypeError):
        return None
