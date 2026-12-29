"""Habla con la API de Gemini. Es lo único que habría que cambiar para usar otro proveedor."""

import os
import re
import time

from fonendo.knowledge import web

URL = "https://generativelanguage.googleapis.com/v1/interactions"
KEY_NAME = "GEMINI_API_KEY"
# Segundos antes de volver a intentarlo, una sola vez, si se acaba la cuota o el servicio falla.
RETRY_WAIT = 30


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
    try:
        answer = web.post_json(URL, request, headers)
    except web.WebError as error:
        if error.code != 429 and (error.code or 0) < 500:
            raise
        time.sleep(RETRY_WAIT)
        answer = web.post_json(URL, request, headers)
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
