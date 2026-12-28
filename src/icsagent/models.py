"""Registros que produce la ingesta. Un campo ausente en la captura vale None."""

from dataclasses import dataclass, field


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
    identity: dict[str, str] | None = None


@dataclass
class Conversation:
    """`src` es quien inicia la conexión si se vio el SYN o el SYN-ACK.

    Si no, es quien envía el primer paquete capturado. `bytes` cuenta tramas completas y
    `*_payload_bytes`, solo los datos que envía cada extremo. Tras un router, las MAC son las
    del router. `undissected` solo tiene valor en los puertos Modbus. `*_malformed_frame` es
    el primer paquete en que lo que envía ese extremo deja de cumplir el formato de Modbus/TCP.
    """

    transport: str
    stream: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str | None = None
    protocols: list[str] = field(default_factory=list)
    first_frame: int = 0
    last_frame: int = 0
    first_time: str | None = None
    last_time: str | None = None
    src_macs: list[str] = field(default_factory=list)
    dst_macs: list[str] = field(default_factory=list)
    packets: int = 0
    src_packets: int = 0
    dst_packets: int = 0
    bytes: int = 0
    src_payload_bytes: int = 0
    dst_payload_bytes: int = 0
    syn_seen: bool | None = None
    syn_ack_seen: bool | None = None
    undissected: bool | None = None
    src_malformed_frame: int | None = None
    dst_malformed_frame: int | None = None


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


@dataclass(frozen=True)
class DeclaredSystem:
    ip: str | None
    mac: str | None
    source: str
    declared: str
    product: str | None
    frame: int


@dataclass(frozen=True)
class Sender:
    """Una MAC y las IPv4 que usa como origen. Las mudas pueden ser miles: solo se cuentan."""

    mac: str
    first_frame: int
    packets: int
    ips: list[str]
    silent_ips: int
    silent_peak: int
    silent_frames: list[int]


@dataclass
class ArpExchange:
    src_mac: str | None
    src_ip: str
    dst_ip: str
    is_request: bool
    packets: int
    first_frame: int
    first_time: str | None
    last_time: str | None


@dataclass
class IcmpExchange:
    src_ip: str
    dst_ip: str
    type: int
    code: int
    packets: int
    first_frame: int
    first_time: str | None
    last_time: str | None
