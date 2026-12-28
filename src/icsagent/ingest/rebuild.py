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

FIELDS = [*ek.BASIC_FIELDS, "tcp.payload"]
HEADER = 6  # bytes de la cabecera MBAP que no cuenta su propia longitud
MAX_LENGTH = 254  # unit id y PDU
PCAP_MAGIC = 0xA1B2C3D4
RAW_IP = 101


@dataclass(frozen=True)
class Segment:
    frame: int
    timestamp: str | None
    ends: dict
    stream: int
    seq: int
    length: int  # mayor que los datos si el paquete se capturó a medias
    data: bytes


def _segments(
    tshark: str, capture: Path, ports: Collection[int], streams: Collection[int]
) -> Iterator[Segment]:
    """Los segmentos con datos de esas conexiones."""
    either = " or ".join(f"tcp.port == {port}" for port in sorted(ports))
    # Si la captura está dañada ya hay un aviso de la primera lectura.
    for fields in runner.iter_fields(tshark, capture, FIELDS, f"tcp.len > 0 and ({either})", []):
        layers = ek.from_fields(fields)
        if ek.stream(layers, "tcp") not in streams:
            continue
        yield Segment(
            frame=ek.frame_number(layers),
            timestamp=layers["frame"]["frame_frame_time_epoch"],
            ends=ek.endpoints(layers, "tcp"),
            stream=ek.stream(layers, "tcp"),
            seq=int(layers["tcp"]["tcp_tcp_seq"]),
            length=ek.payload_bytes(layers, "tcp"),
            data=bytes.fromhex(fields.get("tcp_payload", [""])[-1].replace(":", "")),
        )


def split_orders(segments: Iterable[Segment]) -> tuple[list[tuple[bytes, Segment]], bool]:
    """Las órdenes de un sentido, con el segmento que completa cada una, y si no sobra nada.

    Se detiene en el primer hueco o dato que no sea Modbus: detrás no se sabe dónde empieza
    cada orden.
    """
    ordered = sorted(segments, key=lambda item: item.seq)
    first = ordered[0].seq
    data = bytearray()
    pieces: list[tuple[int, Segment]] = []  # dónde termina lo que aporta cada segmento
    for segment in ordered:
        repeated = first + len(data) - segment.seq
        if repeated < 0:
            break
        if repeated < len(segment.data):
            data += segment.data[repeated:]
            pieces.append((len(data), segment))

    orders = []
    start = piece = 0
    while start + HEADER < len(data):
        protocol, length = struct.unpack_from(">HH", data, start + 2)
        end = start + HEADER + length
        if protocol or not 1 <= length <= MAX_LENGTH or end > len(data):
            break
        while pieces[piece][0] <= start:
            piece += 1
        last = piece
        while pieces[last][0] < end:
            last += 1
        completed = max((item for _, item in pieces[piece : last + 1]), key=lambda x: x.frame)
        orders.append((bytes(data[start:end]), completed))
        start = end
    return orders, first + start == max(item.seq + item.length for item in ordered)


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
    incomplete: Collection[int],
    started: Collection[int],
) -> tuple[list[ModbusRecord], set[int]]:
    """Los mensajes de las conexiones incompletas y cuáles se han podido leer enteras.

    `started` son las conexiones de las que se vio el principio.
    """
    directions: dict[tuple, list[Segment]] = {}
    for segment in _segments(tshark, capture, ports, incomplete):
        key = segment.stream, segment.ends["src_ip"], segment.ends["src_port"]
        directions.setdefault(key, []).append(segment)

    orders: list[tuple[bytes, Segment]] = []
    complete = set(incomplete)
    for (stream, *_), segments in directions.items():
        found, whole = split_orders(segments)
        if not whole:
            complete.discard(stream)
        if whole or stream in started:
            orders += found
    if not orders:
        return [], complete
    orders.sort(key=lambda order: order[1].frame)

    with tempfile.TemporaryDirectory() as folder:
        rebuilt = Path(folder) / "ordenes.pcap"
        rebuilt.write_bytes(b"".join(_packets(orders)))
        found = [
            record
            for layers in runner.iter_packets(tshark, rebuilt, modbus_ports, [])
            for record in modbus.records(layers, ports)
        ]
    segments = [segment for _, segment in orders]
    return [_restore(record, segments) for record in found], complete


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
