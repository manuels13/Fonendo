"""Recompone las órdenes Modbus que tshark no reconoce por cómo llegan repartidas.

tshark descarta una orden si el primer segmento trae menos que su cabecera, como hacen los
equipos que envían byte a byte, o si los segmentos llegan desordenados. Aquí se juntan los
bytes y se le devuelven las órdenes enteras: quien interpreta Modbus sigue siendo tshark.
"""

import socket
import struct
import tempfile
from collections.abc import Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from icsagent.ingest import ek, modbus, runner
from icsagent.models import ModbusRecord

FIELDS = [*ek.BASIC_FIELDS, "tcp.flags.fin", "tcp.payload"]
HEADER = 6  # bytes de la cabecera MBAP que no cuenta su propia longitud
MAX_LENGTH = 4096  # el estándar admite 254, pero hay fabricantes que negocian más
PCAP_MAGIC = 0xA1B2C3D4
RAW_IP = 101


@dataclass(frozen=True)
class Segment:
    frame: int
    timestamp: str | None
    ends: dict
    stream: int
    seq: int  # del primer byte de datos
    length: int  # mayor que los datos si el paquete se capturó a medias
    data: bytes
    syn: bool = False
    fin: bool = False


@dataclass(frozen=True)
class Reading:
    """Lo que se entiende de un sentido de una conexión."""

    orders: list[tuple[bytes, Segment]]  # cada orden, con el segmento que la completa
    whole: bool  # no sobra nada
    malformed: Segment | None  # donde los datos dejan de cumplir el formato


@dataclass(frozen=True)
class Recovery:
    records: list[ModbusRecord]
    complete: set[int]  # conexiones que se han podido leer enteras
    malformed: list[Segment]


def _segments(
    tshark: str,
    capture: Path,
    ports: Collection[int],
    streams: Collection[int],
    failures: list[str],
) -> Iterator[Segment]:
    """Los segmentos de esas conexiones que llevan datos, las abren o las cierran."""
    either = " or ".join(f"tcp.port == {port}" for port in sorted(ports))
    useful = f"(tcp.len > 0 or tcp.flags.syn == 1 or tcp.flags.fin == 1) and ({either})"
    for fields in runner.iter_fields(tshark, capture, FIELDS, useful, failures):
        layers = ek.from_fields(fields)
        # Un error ICMP cita la cabecera del paquete que falló, que no es tráfico nuevo.
        if ek.transport(layers) != "tcp" or ek.stream(layers, "tcp") not in streams:
            continue
        syn = layers["tcp"]["tcp_tcp_flags_syn"]
        yield Segment(
            frame=ek.frame_number(layers),
            timestamp=layers["frame"]["frame_frame_time_epoch"],
            ends=ek.endpoints(layers, "tcp"),
            stream=ek.stream(layers, "tcp"),
            seq=int(layers["tcp"]["tcp_tcp_seq"]) + syn,  # el SYN ocupa un número
            length=ek.payload_bytes(layers, "tcp"),
            data=bytes.fromhex(fields.get("tcp_payload", [""])[-1].replace(":", "")),
            syn=syn,
            fin=fields["tcp_flags_fin"][-1] in ("True", "1"),
        )


def _join(ordered: Iterable[Segment], first: int) -> tuple[bytes, list[tuple[int, Segment]]]:
    """Los datos desde `first` hasta el primer hueco, y dónde termina lo que aporta cada uno."""
    data = bytearray()
    pieces: list[tuple[int, Segment]] = []
    for segment in ordered:
        repeated = first + len(data) - segment.seq
        if repeated < 0:
            break
        if repeated < len(segment.data):
            data += segment.data[repeated:]
            pieces.append((len(data), segment))
    return bytes(data), pieces


def split_orders(segments: Iterable[Segment]) -> Reading:
    """Separa las órdenes de un sentido, en el que debe haber datos.

    Se detiene en el primer hueco o dato que no sea Modbus: detrás no se sabe dónde empieza
    cada orden. Si no se vio el principio, las órdenes solo valen si todo encaja, y no se dice
    que el formato sea incorrecto. Tampoco si queda una orden a medias, salvo que el emisor
    cierre la conexión sin terminarla.
    """
    ordered = sorted(segments, key=lambda item: item.seq)
    opening = [item.seq for item in ordered if item.syn]
    first = opening[0] if opening else ordered[0].seq
    data, pieces = _join(ordered, first)

    orders = []
    start = piece = 0
    closed = any(item.fin and item.seq + item.length == first + len(data) for item in ordered)
    broken = False
    while start + HEADER < len(data):
        protocol, length = struct.unpack_from(">HH", data, start + 2)
        end = start + HEADER + length
        broken = bool(protocol) or not 1 <= length <= MAX_LENGTH
        if broken or end > len(data):
            break
        while pieces[piece][0] <= start:
            piece += 1
        last = piece
        while pieces[last][0] < end:
            last += 1
        completed = max((item for _, item in pieces[piece : last + 1]), key=lambda x: x.frame)
        orders.append((data[start:end], completed))
        start = end

    malformed = None
    if opening and start < len(data) and (broken or closed):
        malformed = next(item for end, item in pieces if end > start)
    whole = first + start == max(item.seq + item.length for item in ordered if item.length)
    return Reading(orders if whole or opening else [], whole, malformed)


def _packets(orders: Iterable[tuple[bytes, Segment]]) -> Iterator[bytes]:
    """Un pcap con una orden por paquete.

    Las IP son ficticias, solo separan conexiones, y no lleva horas: las de una captura dañada
    pueden no caber. Los datos verdaderos los pone `_restore`.
    """
    yield struct.pack("<IHHiIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, RAW_IP)
    sent: dict[tuple, int] = {}
    for data, segment in orders:
        source, target = segment.ends["src_port"], segment.ends["dst_port"]
        client = (segment.ends["src_ip"], source) < (segment.ends["dst_ip"], target)
        addresses = [socket.inet_aton(f"{net}.0.0.0") for net in (10, 11)]
        ends = [(int.from_bytes(ip) + segment.stream).to_bytes(4) for ip in addresses]
        if not client:
            ends.reverse()
        seq = sent.get((segment.stream, client), 1)
        sent[segment.stream, client] = seq + len(data)
        tcp = struct.pack(">HHIIBBHHH", source, target, seq, 1, 5 << 4, 0x18, 65535, 0, 0)
        size = 20 + len(tcp) + len(data)
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, size, 0, 0, 64, 6, 0, *ends)
        yield struct.pack("<IIII", 0, 0, size, size)
        yield ip + tcp + data


def recover(
    tshark: str,
    capture: Path,
    modbus_ports: Sequence[int],
    ports: Collection[int],
    failures: list[str],
    incomplete: Collection[int],
) -> Recovery:
    """Vuelve a leer las conexiones incompletas. Si tshark falla, lo añade a `failures`."""
    directions: dict[tuple, list[Segment]] = {}
    for segment in _segments(tshark, capture, ports, incomplete, failures):
        key = segment.stream, segment.ends["src_ip"], segment.ends["src_port"]
        directions.setdefault(key, []).append(segment)

    orders: list[tuple[bytes, Segment]] = []
    complete = set(incomplete)
    malformed: list[Segment] = []
    for (stream, *_), segments in directions.items():
        if not any(item.length for item in segments):
            continue
        reading = split_orders(segments)
        if not reading.whole:
            complete.discard(stream)
        orders += reading.orders
        if reading.malformed:
            malformed.append(reading.malformed)
    if not orders:
        return Recovery([], complete, malformed)
    orders.sort(key=lambda order: order[1].frame)

    problems: list[str] = []
    with tempfile.TemporaryDirectory() as folder:
        rebuilt = Path(folder) / "ordenes.pcap"
        rebuilt.write_bytes(b"".join(_packets(orders)))
        found = [
            record
            for layers in runner.iter_packets(tshark, rebuilt, modbus_ports, problems)
            for record in modbus.records(layers, ports)
        ]
    if problems:  # este fichero es nuestro: no puede estar dañado
        raise runner.IngestError("tshark no pudo leer las órdenes recompuestas")
    segments = [segment for _, segment in orders]
    return Recovery([_restore(record, segments) for record in found], complete, malformed)


def _restore(record: ModbusRecord, segments: list[Segment]) -> ModbusRecord:
    """Devuelve a un mensaje recompuesto su sitio en la captura original."""
    segment = segments[record.frame - 1]
    request = record.request_frame
    return replace(
        record,
        frame=segment.frame,
        timestamp=segment.timestamp,
        tcp_stream=segment.stream,
        request_frame=None if request is None else segments[request - 1].frame,
        **segment.ends,
    )
