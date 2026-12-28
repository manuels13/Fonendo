"""Ingesta pasiva de capturas."""

import hashlib
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import asdict
from functools import partial
from pathlib import Path

from icsagent.ingest import modbus, rebuild, runner, systems, tls
from icsagent.ingest.conversations import ConversationTable
from icsagent.models import ModbusRecord

SCHEMA_VERSION = 4
MAX_LISTED = 10

# Recibe las conexiones incompletas y aquellas de las que se vio el principio. Devuelve los
# mensajes recuperados y las conexiones que ya están completas.
Recover = Callable[[Collection[int], Collection[int]], tuple[list[ModbusRecord], set[int]]]


def _listed(streams: list[int]) -> str:
    text = ", ".join(map(str, streams[:MAX_LISTED]))
    rest = len(streams) - MAX_LISTED
    return f"{text} y {rest} más" if rest > 0 else text


def normalize(
    packets: Iterable[dict],
    ports: Collection[int],
    warnings: list[str],
    recover: Recover | None = None,
) -> dict:
    """Convierte las capas de tshark en registros. No necesita tshark."""
    count = truncated = malformed = 0
    first = last = 0.0
    modbus_records, tls_records, conversations = [], [], ConversationTable()
    coverage = modbus.Coverage(ports)
    for layers in packets:
        frame = layers["frame"]
        time = float(frame["frame_frame_time_relative"])
        first, last = min(first, time), max(last, time)
        count += 1
        truncated += int(frame["frame_frame_cap_len"]) < int(frame["frame_frame_len"])
        malformed += "_ws_malformed" in layers
        modbus_records += modbus.records(layers, ports)
        tls_records += tls.records(layers)
        conversations.add(layers)
        coverage.add(layers)

    if truncated:
        warnings.append(f"paquetes capturados a medias: {truncated}")
    if malformed:
        warnings.append(f"paquetes mal formados: {malformed}")
    incomplete = coverage.incomplete_streams()
    if incomplete and recover:
        recovered, complete = recover(set(incomplete), conversations.started())
        conversations.mark_modbus({record.tcp_stream for record in recovered})
        modbus_records = modbus.merge(modbus_records, recovered)
        incomplete = [stream for stream in incomplete if stream not in complete]
    conversations.mark_undissected(ports, incomplete)
    if incomplete:
        warnings.append(f"tráfico Modbus sin interpretar en los streams TCP: {_listed(incomplete)}")
    return {
        "packets": count,
        "duration_seconds": round(last - first, 6),
        "conversations": [asdict(item) for item in conversations.records()],
        "modbus": [asdict(item) for item in modbus.pair_exceptions(modbus_records)],
        "tls": [asdict(item) for item in tls_records],
    }


def ingest(capture: Path, tshark: str | None = None, modbus_ports: Sequence[int] = ()) -> dict:
    """Lee una captura y devuelve el documento JSON de la ingesta."""
    if not capture.is_file():
        raise runner.IngestError(f"no existe el fichero '{capture}'")
    executable = runner.find_tshark(tshark)
    version = runner.tshark_version(executable)

    with capture.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()

    warnings: list[str] = []
    packets = runner.iter_packets(executable, capture, modbus_ports, warnings)
    ports = {runner.MODBUS_PORT, *modbus_ports}
    recover = partial(rebuild.recover, executable, capture, modbus_ports, ports)
    result = normalize(packets, ports, warnings, recover)
    failures: list[str] = []
    declared = runner.iter_fields(executable, capture, systems.FIELDS, systems.FILTER, failures)
    result["systems"] = [asdict(item) for item in systems.records(declared)]
    # Una captura dañada hace fallar todas las lecturas y ya tiene su aviso.
    if failures and runner.DAMAGED not in warnings:
        warnings.append("no se pudo leer el sistema que declaran los equipos")
    return {
        "meta": {
            "schema_version": SCHEMA_VERSION,
            "file_name": capture.name,
            "sha256": digest,
            "tshark_version": version,
            "packets": result.pop("packets"),
            "duration_seconds": result.pop("duration_seconds"),
            "warnings": warnings,
        },
        **result,
    }
