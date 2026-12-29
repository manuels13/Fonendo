"""La única puerta a Internet del programa. Solo se usa si el usuario lo pide."""

import json
import os
import time
from hashlib import sha256
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

# Servidores permitidos y segundos entre peticiones. NVD admite 5 cada 30 segundos sin clave.
SERVERS = {"services.nvd.nist.gov": 6.0, "api.first.org": 1.0, "www.cisa.gov": 1.0}
TIMEOUT = 60
MAX_BYTES = 100_000_000
DAY = 24 * 60 * 60


class WebError(Exception):
    """Fallo de la consulta, con un mensaje apto para el usuario."""

    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


class _NoRedirect(HTTPRedirectHandler):
    """Una redirección podría llevar los datos a un servidor que no está en la lista."""

    def redirect_request(self, *_):
        return None


_OPENER = build_opener(_NoRedirect)
_last_request: dict[str, float] = {}


def cache_folder() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CACHE_HOME")
    return (Path(base) if base else Path.home() / ".cache") / "fonendo"


def _saved(path: Path) -> dict | None:
    """Lo guardado hace menos de un día. Un fichero dañado es como si no estuviera."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
        if 0 <= time.time() - document["saved"] < DAY and "answer" in document:
            return document
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def _save(path: Path, answer: object) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        # Se cambia de nombre al final, para no dejar nunca un fichero a medias.
        partial = path.with_suffix(f".{os.getpid()}")
        partial.write_text(json.dumps({"saved": time.time(), "answer": answer}), encoding="utf-8")
        partial.replace(path)
    except OSError:
        pass  # Sin caché también funciona: solo habrá que volver a preguntar.


def _download(url: str, server: str) -> bytes:
    if server in _last_request:
        wait = _last_request[server] + SERVERS[server] - time.monotonic()
        if wait > 0:
            time.sleep(wait)
    request = Request(url, headers={"User-Agent": "python-client"})
    try:
        with _OPENER.open(request, timeout=TIMEOUT) as response:
            body = response.read(MAX_BYTES + 1)
    except HTTPError as error:
        raise WebError(f"{server} respondió con el error {error.code}", error.code) from error
    except (OSError, HTTPException) as error:
        raise WebError(f"no se pudo conectar con {server}") from error
    finally:
        _last_request[server] = time.monotonic()
    if len(body) > MAX_BYTES:
        raise WebError(f"{server} dio una respuesta demasiado grande")
    return body


def get_json(url: str, params: dict) -> object:
    """Respuesta de un servidor permitido, o la guardada si tiene menos de un día."""
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.netloc not in SERVERS:
        raise ValueError(f"servidor no permitido: {url}")
    if params:
        url = f"{url}?{urlencode(params)}"
    path = cache_folder() / f"{sha256(url.encode()).hexdigest()}.json"
    saved = _saved(path)
    if saved:
        return saved["answer"]
    body = _download(url, parts.netloc)
    try:
        answer = json.loads(body)
    except ValueError as error:
        raise WebError(f"{parts.netloc} dio una respuesta que no se entiende") from error
    _save(path, answer)
    return answer
