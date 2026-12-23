"""Normaliza los mensajes TLS que permiten conocer la versión y el estado del handshake."""

from icsagent.ingest import ek
from icsagent.models import TlsRecord

CHANGE_CIPHER_SPEC, ALERT, HANDSHAKE = 20, 21, 22
HELLOS = (1, 2)


def _hex(value: str | None) -> str | None:
    return None if value is None else f"0x{int(value):04x}"


def records(layers: dict) -> list[TlsRecord]:
    """Un registro por mensaje de handshake en claro, ChangeCipherSpec o alerta."""
    if "tls" not in layers or ek.transport(layers) != "tcp":
        return []
    common = {
        "frame": ek.frame_number(layers),
        "tcp_stream": ek.stream(layers, "tcp"),
        **ek.endpoints(layers, "tcp"),
    }
    result = []
    for layer in ek.as_list(layers["tls"]):
        # tshark aplana los registros TLS del segmento en listas paralelas.
        content_types = [int(t) for t in ek.as_list(layer.get("tls_tls_record_content_type"))]
        versions = ek.as_list(layer.get("tls_tls_record_version"))
        typed = list(zip(content_types, versions, strict=False))
        handshake_record = next((v for t, v in typed if t == HANDSHAKE), None)
        hello_versions = iter(ek.as_list(layer.get("tls_tls_handshake_version")))
        supported = ek.as_list(layer.get("tls_tls_handshake_extensions_supported_version"))

        for message in map(int, ek.as_list(layer.get("tls_tls_handshake_type"))):
            hello = message in HELLOS
            result.append(
                TlsRecord(
                    **common,
                    content_type=HANDSHAKE,
                    handshake_type=message,
                    record_version=_hex(handshake_record),
                    handshake_version=_hex(next(hello_versions, None)) if hello else None,
                    supported_versions=[_hex(v) for v in supported] or None if hello else None,
                )
            )
        result += [
            TlsRecord(**common, content_type=kind, record_version=_hex(version))
            for kind, version in typed
            if kind in (CHANGE_CIPHER_SPEC, ALERT)
        ]
    return result
