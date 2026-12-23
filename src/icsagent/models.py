"""Registros que produce la ingesta. Un campo ausente en la captura vale None."""

from dataclasses import dataclass


@dataclass(frozen=True)
class ModbusRecord:
    frame: int
    timestamp: str
    tcp_stream: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    transaction_id: int
    unit_id: int
    function_code: int
    function_name: str | None
    is_request: bool
    subfunction: int | None = None
    subfunction_name: str | None = None
    request_frame: int | None = None
    address: int | None = None
    quantity: int | None = None
    values: list[int] | None = None
    exception_code: int | None = None


@dataclass
class Conversation:
    """`src` es quien inicia la conexión si se vio el SYN o el SYN-ACK.

    Si no, es quien envía el primer paquete capturado. `bytes` cuenta tramas completas.
    """

    transport: str
    stream: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str | None = None
    first_frame: int = 0
    last_frame: int = 0
    packets: int = 0
    bytes: int = 0
    syn_seen: bool | None = None
    syn_ack_seen: bool | None = None


@dataclass(frozen=True)
class TlsRecord:
    frame: int
    tcp_stream: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    content_type: int
    handshake_type: int | None = None
    record_version: str | None = None
    handshake_version: str | None = None
    supported_versions: list[str] | None = None
