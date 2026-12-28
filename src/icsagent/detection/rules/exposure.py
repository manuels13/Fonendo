"""Qué va sin proteger, y qué parte de la captura no se pudo leer."""

from collections.abc import Iterator

from icsagent.detection.audit import (
    Audit,
    Rule,
    control,
    group,
    modbus_connections,
    tcp,
    tls_versions,
)
from icsagent.detection.findings import MAX_EVIDENCE, Finding
from icsagent.inventory.addresses import sort_key
from icsagent.inventory.labels import CONTROL
from icsagent.inventory.tls import SERVER_HELLO

LOGINS = frozenset({"ftp", "telnet"})
OLD_VERSIONS = frozenset({"SSL 3.0", "TLS 1.0", "TLS 1.1"})


def _in_the_clear(audit: Audit, services: frozenset[str]) -> list[dict]:
    return [
        link
        for link in audit.inventory["links"]
        # `None` es que no se sabe: no se afirma nada.
        if link["service"] in services and link["encrypted"] is False
    ]


def _clients(items: list[dict]) -> list[str]:
    return sorted({item["source_ip"] for item in items}, key=sort_key)


def cleartext_control(audit: Audit) -> Iterator[Finding]:
    for (service,), links in group(_in_the_clear(audit, CONTROL), "service").items():
        servers = [link["target_ip"] for link in links]
        # Si no se sabe cuál es el servidor, cuentan los dos.
        servers += [link["source_ip"] for link in links if not link["oriented"]]
        yield Finding(
            rule="cleartext_control",
            severity="low",
            status="confirmed",
            target_ips=servers,
            details={"service": service},
            count=sum(link["conversations"] for link in links),
            frames=[link["first_frame"] for link in links],
        )


def cleartext_login(audit: Audit) -> Iterator[Finding]:
    answered = [link for link in _in_the_clear(audit, LOGINS) if link["answered"]]
    for (server, service), links in group(answered, "target_ip", "service").items():
        yield Finding(
            rule="cleartext_login",
            severity="medium",
            status="confirmed",
            target_ips=[server],
            details={"service": service, "clients": _clients(links)},
            count=sum(link["conversations"] for link in links),
            frames=[link["first_frame"] for link in links],
        )


def old_tls(audit: Audit) -> Iterator[Finding]:
    # El último ServerHello, que es el que decide la versión en el inventario.
    hello = {
        message["tcp_stream"]: message["frame"]
        for message in audit.capture["tls"]
        if message["handshake_type"] == SERVER_HELLO
    }
    old = [item for item in audit.inventory["tls"] if item["version"] in OLD_VERSIONS]
    for (server, port, version), sessions in group(old, "target_ip", "port", "version").items():
        yield Finding(
            rule="old_tls",
            severity="medium",
            status="confirmed",
            target_ips=[server],
            details={"version": version, "port": port, "clients": _clients(sessions)},
            count=len(sessions),
            frames=[hello[session["tcp_stream"]] for session in sessions],
        )


def _per_target(connections: list[dict], **verdict: str) -> Iterator[Finding]:
    for (target,), items in group(connections, "dst_ip").items():
        sources = {item["src_ip"] for item in items}
        streams = sorted(item["stream"] for item in items)
        yield Finding(
            **verdict,
            source_ip=min(sources) if len(sources) == 1 else None,
            target_ips=[target],
            details={"source_count": len(sources), "tcp_streams": streams[:MAX_EVIDENCE]},
            count=len(items),
            frames=[item["frame"] for item in items],
        )


def _sent_malformed(audit: Audit) -> Iterator[dict]:
    """Un elemento por cada extremo que rompe el formato: `src_ip` es quien lo envía."""
    for item in audit.capture["conversations"]:
        for sender, receiver in (("src", "dst"), ("dst", "src")):
            frame = item[f"{sender}_malformed_frame"]
            if frame is not None:
                yield {
                    "src_ip": item[f"{sender}_ip"],
                    "dst_ip": item[f"{receiver}_ip"],
                    "stream": item["stream"],
                    "frame": frame,
                }


def malformed_modbus(audit: Audit) -> Iterator[Finding]:
    # Sin confirmar: también lo hacen los equipos que envían Modbus RTU sobre TCP.
    return _per_target(
        list(_sent_malformed(audit)),
        rule="malformed_modbus",
        severity="medium",
        status="unconfirmed",
    )


def incomplete_audit(audit: Audit) -> Iterator[Finding]:
    explained = {item["stream"] for item in _sent_malformed(audit)}
    unread = [
        item | {"frame": item["first_frame"]}
        for item in audit.capture["conversations"]
        if item["undissected"] and item["stream"] not in explained
    ]
    return _per_target(unread, rule="incomplete_audit", severity="low", status="confirmed")


RULES = (
    Rule("cleartext_control", (control,), cleartext_control),
    Rule("cleartext_login", (tcp,), cleartext_login),
    Rule("old_tls", (tls_versions,), old_tls),
    Rule("malformed_modbus", (modbus_connections,), malformed_modbus),
    Rule("incomplete_audit", (modbus_connections,), incomplete_audit),
)
