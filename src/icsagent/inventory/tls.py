"""Versión negociada y estado del handshake de cada conversación TLS."""

from collections import defaultdict
from collections.abc import Iterable

from icsagent.inventory.services import Service

CHANGE_CIPHER_SPEC, ALERT = 20, 21
SERVER_HELLO = 2
VERSIONS = {
    "0x0300": "SSL 3.0",
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2",
    "0x0304": "TLS 1.3",
}


def _version(messages: list[dict]) -> str | None:
    """La elige el servidor en su ServerHello; lo que ofrece el cliente no cuenta."""
    answers = [m for m in messages if m["handshake_type"] == SERVER_HELLO]
    if not answers:
        return None
    last = answers[-1]
    code = (last["supported_versions"] or [last["handshake_version"]])[0]
    return VERSIONS.get(code, code)


def _handshake(messages: list[dict], version: str | None) -> str:
    if not messages:
        return "not_seen"
    finished = {
        (m["src_ip"], m["src_port"]) for m in messages if m["content_type"] == CHANGE_CIPHER_SPEC
    }
    failed = any(m["content_type"] == ALERT for m in messages)
    if version == "TLS 1.3":  # el final va cifrado: solo se ve si falla antes
        return "failed" if failed else "unknown"
    if len(finished) == 2:
        return "complete"
    return "failed" if failed else "incomplete"


def build_tls(capture: dict, services: Iterable[Service]) -> list[dict]:
    by_stream: dict[int, list[dict]] = defaultdict(list)
    for message in capture["tls"]:
        by_stream[message["tcp_stream"]].append(message)

    sessions = []
    for use in services:
        item = use.conversation
        if item["transport"] != "tcp" or "tls" not in item["protocols"]:
            continue
        messages = by_stream[item["stream"]]
        version = _version(messages)
        sessions.append(
            {
                "tcp_stream": item["stream"],
                "source_ip": use.client_ip,
                "target_ip": use.server_ip,
                "port": use.port,
                "service": use.service,
                "version": version,
                "handshake": _handshake(messages, version),
                "first_frame": item["first_frame"],
            }
        )
    return sessions
