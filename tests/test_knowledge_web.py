"""La única puerta a Internet: servidores permitidos, esperas, errores y caché."""

import io
import json
import os
from email.message import Message
from urllib.error import HTTPError, URLError

import pytest

from fonendo.knowledge import web

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class Internet:
    """Sustituye a la red: apunta cada petición y da la respuesta preparada."""

    def __init__(self):
        self.requests, self.answer, self.now, self.waits = [], {"a": 1}, 1000.0, []

    def open(self, request, timeout):
        assert timeout
        self.requests.append(request)
        if isinstance(self.answer, Exception):
            raise self.answer
        body = self.answer if isinstance(self.answer, bytes) else json.dumps(self.answer).encode()
        return io.BytesIO(body)

    def sleep(self, seconds):
        self.waits.append(seconds)
        self.now += seconds


@pytest.fixture
def internet(monkeypatch, tmp_path):
    fake = Internet()
    monkeypatch.setattr(web, "_OPENER", fake)
    monkeypatch.setattr(web, "_last_request", {})
    monkeypatch.setattr(web, "cache_folder", lambda: tmp_path / "cache")
    monkeypatch.setattr(web.time, "time", lambda: fake.now)
    monkeypatch.setattr(web.time, "monotonic", lambda: fake.now)
    monkeypatch.setattr(web.time, "sleep", fake.sleep)
    return fake


def test_request(internet):
    assert web.get_json(NVD, {"q": "a b:c&d"}) == {"a": 1}

    (request,) = internet.requests
    assert request.full_url == f"{NVD}?q=a+b%3Ac%26d"
    assert request.get_method() == "GET"
    # Nada que identifique al usuario ni al proyecto.
    assert request.header_items() == [("User-agent", "python-client")]


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/",
        "http://services.nvd.nist.gov/",
        "https://services.nvd.nist.gov.example.com/",
        "https://services.nvd.nist.gov@example.com/",
        "file:///etc/passwd",
    ],
)
def test_other_servers_are_not_allowed(internet, url):
    with pytest.raises(ValueError, match="no permitido"):
        web.get_json(url, {})
    assert internet.requests == []


def test_redirections_are_not_followed():
    # Podrían llevar la petición a un servidor que no está en la lista.
    handler = next(h for h in web._OPENER.handlers if isinstance(h, web.HTTPRedirectHandler))

    assert handler.redirect_request(None, None, 302, "", Message(), "https://example.com") is None


def test_waits_between_requests_to_the_same_server(internet):
    web.get_json(NVD, {"q": "1"})
    internet.now += 2
    web.get_json(NVD, {"q": "2"})
    internet.now += 60
    web.get_json(NVD, {"q": "3"})

    assert internet.waits == [4]


def test_waits_after_a_failed_request_too(internet):
    internet.answer = URLError("x")
    for query in "12":
        with pytest.raises(web.WebError):
            web.get_json(NVD, {"q": query})

    assert internet.waits == [6]


def test_answer_is_kept_for_a_day(internet):
    web.get_json(NVD, {"q": "1"})
    internet.answer = {"a": 2}

    internet.now += web.DAY - 1
    assert web.get_json(NVD, {"q": "1"}) == {"a": 1}
    assert web.get_json(NVD, {"q": "2"}) == {"a": 2}
    internet.now += 1
    assert web.get_json(NVD, {"q": "1"}) == {"a": 2}
    assert len(internet.requests) == 3
    # Solo se espera entre peticiones de verdad: la última llegó un segundo después de otra.
    assert internet.waits == [5]


def test_answer_saved_in_the_future_is_not_used(internet):
    web.get_json(NVD, {})
    internet.now -= 10
    web.get_json(NVD, {})

    assert len(internet.requests) == 2


@pytest.mark.parametrize("content", [b"", b"[]", b"{}", b'{"saved": "x", "answer": 1}', b"\xff"])
def test_damaged_cache_is_ignored(internet, content):
    web.get_json(NVD, {})
    (saved,) = web.cache_folder().iterdir()
    saved.write_bytes(content)

    assert web.get_json(NVD, {}) == {"a": 1}
    assert len(internet.requests) == 2


def test_old_answers_are_deleted(internet):
    # Dicen qué modelos de equipo hay en la planta: no deben quedarse para siempre.
    web.get_json(NVD, {"q": "1"})
    web.get_json(NVD, {"q": "2"})
    first, second = web.cache_folder().iterdir()
    os.utime(first, (internet.now - web.DAY, internet.now - web.DAY))
    os.utime(second, (internet.now, internet.now))
    other = web.cache_folder() / "notas.txt"
    other.write_text("no es de Fonendo", encoding="utf-8")
    os.utime(other, (internet.now - 2 * web.DAY, internet.now - 2 * web.DAY))
    web.get_json(NVD, {"q": "3"})

    kept = set(web.cache_folder().iterdir()) - {other}
    assert other.exists()
    assert len(kept) == 2
    assert first not in kept


def test_works_without_a_place_for_the_cache(internet, monkeypatch, tmp_path):
    blocked = tmp_path / "fichero"
    blocked.write_text("x")
    monkeypatch.setattr(web, "cache_folder", lambda: blocked)

    assert web.get_json(NVD, {}) == {"a": 1}


def http_error(code: int, body: bytes = b"") -> HTTPError:
    return HTTPError(NVD, code, "x", Message(), io.BytesIO(body))


GEMINI = "https://generativelanguage.googleapis.com/v1/interactions"


def test_data_is_sent_and_the_answer_is_not_kept(internet):
    for _ in range(2):
        assert web.post_json(GEMINI, {"a": "ñ"}, {"X-key": "k"}) == {"a": 1}

    first, _ = internet.requests
    assert first.get_method() == "POST"
    assert json.loads(first.data) == {"a": "ñ"}
    assert dict(first.header_items()) == {
        "User-agent": "python-client",
        "Content-type": "application/json",
        "X-key": "k",
    }
    assert "k" not in first.full_url.split("/")[-1]
    assert not web.cache_folder().exists()
    assert len(internet.waits) == 1


def test_data_is_not_sent_to_other_servers(internet):
    with pytest.raises(ValueError, match="no permitido"):
        web.post_json("https://example.com/", {}, {})
    assert internet.requests == []


def test_error_with_a_known_cause(internet):
    body = (
        b'[{"error": {"status": "INVALID_ARGUMENT", "details": [{"reason": "API_KEY_INVALID"}]}}]'
    )
    internet.answer = http_error(400, body)

    with pytest.raises(web.WebError, match=r"con el error 400 \(API_KEY_INVALID\)$"):
        web.post_json(GEMINI, {}, {})


def test_error_with_the_other_format(internet):
    # Así contesta Gemini cuando está saturado.
    internet.answer = http_error(503, b'{"error": {"message": "x", "code": "service_unavailable"}}')

    with pytest.raises(web.WebError, match=r"con el error 503 \(service_unavailable\)$"):
        web.post_json(GEMINI, {}, {})


@pytest.mark.parametrize(
    ("header", "wait", "text"),
    [
        ("53064", 53064, "; se puede repetir en 14 h 45 min"),
        ("30", 30, "; se puede repetir en 0 h 1 min"),
        ("Wed, 30 Dec 2026 08:00:00 GMT", None, ""),
        ("-5", None, ""),
        (None, None, ""),
    ],
)
def test_how_long_to_wait(internet, header, wait, text):
    # La cuota gratuita de Gemini es diaria: hay que decir cuándo se renueva.
    internet.answer = http_error(429, b'{"error": {"code": "too_many_requests"}}')
    if header:
        internet.answer.headers["Retry-After"] = header

    with pytest.raises(web.WebError) as caught:
        web.post_json(GEMINI, {}, {})
    assert caught.value.wait == wait
    assert str(caught.value).endswith(f"con el error 429 (too_many_requests){text}")


@pytest.mark.parametrize("name", ["reason", "code"])
def test_error_text_is_not_shown(internet, name):
    # Podría repetir la clave u otros datos de la petición.
    body = {"message": "AIzaSecreta", name: "AIzaSecreta"}
    internet.answer = http_error(400, json.dumps(body).encode())

    with pytest.raises(web.WebError) as caught:
        web.post_json(GEMINI, {}, {})
    assert str(caught.value).endswith("respondió con el error 400")


@pytest.mark.parametrize(
    ("answer", "text"),
    [
        (URLError("getaddrinfo failed"), "no se pudo conectar con services.nvd.nist.gov"),
        (TimeoutError(), "no se pudo conectar con services.nvd.nist.gov"),
        (http_error(503), "services.nvd.nist.gov respondió con el error 503"),
        (b"<html>", "services.nvd.nist.gov dio una respuesta que no se entiende"),
        (b"[" * 200_000, "services.nvd.nist.gov dio una respuesta que no se entiende"),
        (b"\xff", "services.nvd.nist.gov dio una respuesta que no se entiende"),
    ],
)
def test_errors(internet, answer, text):
    internet.answer = answer

    with pytest.raises(web.WebError) as caught:
        web.get_json(NVD, {})

    assert str(caught.value) == text
    assert not web.cache_folder().exists()


def test_error_code_is_available(internet):
    internet.answer = http_error(404)

    with pytest.raises(web.WebError) as caught:
        web.get_json(NVD, {})

    assert caught.value.code == 404


def test_huge_answer_is_rejected(internet, monkeypatch):
    monkeypatch.setattr(web, "MAX_BYTES", 10)
    internet.answer = b'"12345678"'
    assert web.get_json(NVD, {"q": "1"}) == "12345678"

    internet.answer = b'"123456789"'
    with pytest.raises(web.WebError, match="demasiado grande"):
        web.get_json(NVD, {"q": "2"})


def test_cache_is_outside_the_project(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert web.cache_folder() == tmp_path / "fonendo"

    monkeypatch.delenv("LOCALAPPDATA")
    monkeypatch.delenv("XDG_CACHE_HOME")
    assert web.cache_folder() == web.Path.home() / ".cache" / "fonendo"
