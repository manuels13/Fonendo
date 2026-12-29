"""La única puerta a Internet del programa. Solo se usa si el usuario lo pide."""

import json
import os
import re
import time
from hashlib import sha256
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

# Servidores permitidos y segundos entre peticiones. NVD admite 5 cada 30 segundos sin clave.
SERVERS = {
    "services.nvd.nist.gov": 6.0,
    "api.first.org": 1.0,
    "www.cisa.gov": 1.0,
    "generativelanguage.googleapis.com": 6.0,
}
TIMEOUT = 120
MAX_BYTES = 100_000_000
DAY = 24 * 60 * 60


class WebError(Exception):
    """Fallo de la consulta, con un mensaje apto para el usuario."""

    def __init__(self, message: str, code: int | None = None, wait: int | None = None):
        super().__init__(message)
        self.code = code
        self.wait = wait  # Segundos que el servidor pide esperar.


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
        # Lo caducado se borra: dice qué modelos de equipo hay en la planta.
        for old in path.parent.glob("?" * 64 + ".*"):
            if time.time() - old.stat().st_mtime >= DAY:
                old.unlink()
        # Se cambia de nombre al final, para no dejar nunca un fichero a medias.
        partial = path.with_suffix(f".{os.getpid()}")
        partial.write_text(json.dumps({"saved": time.time(), "answer": answer}), encoding="utf-8")
        partial.replace(path)
    except OSError:
        pass  # Sin caché también funciona: solo habrá que volver a preguntar.


def _server(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.netloc not in SERVERS:
        raise ValueError(f"servidor no permitido: {url}")
    return parts.netloc


def _cause(error: HTTPError) -> str:
    """El código, como API_KEY_INVALID. El resto del error podría repetir datos enviados."""
    try:
        text = error.read(10_000).decode("utf-8", "replace")
    except (OSError, HTTPException):
        return ""
    found = re.findall(r'"(?:reason|status|code)":\s*"([A-Z_]{3,60}|[a-z_]{3,60})"', text)
    return f" ({found[-1]})" if found else ""


def _wait(error: HTTPError) -> int | None:
    text = (error.headers or {}).get("Retry-After") or ""
    return int(text) if re.fullmatch(r"[0-9]{1,7}", text) else None


def _download(request: Request, server: str) -> object:
    if server in _last_request:
        wait = _last_request[server] + SERVERS[server] - time.monotonic()
        if wait > 0:
            time.sleep(wait)
    request.add_header("User-Agent", "python-client")
    try:
        with _OPENER.open(request, timeout=TIMEOUT) as response:
            body = response.read(MAX_BYTES + 1)
    except HTTPError as error:
        message = f"{server} respondió con el error {error.code}{_cause(error)}"
        wait = _wait(error)
        if wait is not None:
            minutes = -(-wait // 60)
            message += f"; se puede repetir en {minutes // 60} h {minutes % 60} min"
        raise WebError(message, error.code, wait) from error
    except (OSError, HTTPException) as error:
        raise WebError(f"no se pudo conectar con {server}") from error
    finally:
        _last_request[server] = time.monotonic()
    if len(body) > MAX_BYTES:
        raise WebError(f"{server} dio una respuesta demasiado grande")
    try:
        return json.loads(body)
    except (ValueError, RecursionError) as error:
        raise WebError(f"{server} dio una respuesta que no se entiende") from error


def get_json(url: str, params: dict) -> object:
    """Respuesta de un servidor permitido, o la guardada si tiene menos de un día."""
    server = _server(url)
    if params:
        url = f"{url}?{urlencode(params)}"
    path = cache_folder() / f"{sha256(url.encode()).hexdigest()}.json"
    saved = _saved(path)
    if saved:
        return saved["answer"]
    answer = _download(Request(url), server)
    _save(path, answer)
    return answer


def post_json(url: str, body: dict, headers: dict) -> object:
    """Envía datos a un servidor permitido. Ni ellos ni la respuesta se guardan en la caché."""
    server = _server(url)
    data = json.dumps(body, ensure_ascii=False).encode()
    headers = {"Content-Type": "application/json", **headers}
    return _download(Request(url, data=data, headers=headers), server)
