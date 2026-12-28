"""Ejecución de tshark. Solo lee ficheros: nunca captura ni resuelve nombres."""

import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterator, Sequence
from pathlib import Path

from icsagent.ingest import ek

MODBUS_PORT = 502
LAYERS = "frame eth ip ipv6 icmp tcp udp mbtcp modbus tls"
# Volcar capas enteras es lo más lento: solo se hace con los paquetes que lo necesitan.
DETAILED = "mbtcp or modbus or tls"
WINDOWS_DEFAULT = Path(r"C:\Program Files\Wireshark\tshark.exe")


DAMAGED = "captura truncada o dañada: se procesó solo la parte legible"


class IngestError(Exception):
    """Error esperado, con un mensaje apto para el usuario."""


def find_tshark(explicit: str | None = None) -> str:
    requested = explicit or os.environ.get("ICSAGENT_TSHARK")
    if requested:
        found = shutil.which(requested)
        if not found:
            raise IngestError(f"no se encuentra tshark en '{requested}'")
        return found
    found = shutil.which("tshark")
    if found:
        return found
    if WINDOWS_DEFAULT.is_file():
        return str(WINDOWS_DEFAULT)
    raise IngestError("no se encuentra tshark: instala Wireshark o usa --tshark")


def tshark_version(tshark: str) -> str:
    result = subprocess.run([tshark, "--version"], capture_output=True, text=True, errors="replace")
    words = result.stdout.split("\n", 1)[0].split()
    if result.returncode or len(words) < 3:
        raise IngestError(f"'{tshark}' no parece ser tshark")
    return words[2]


def _decode_as(modbus_ports: Sequence[int]) -> list[str]:
    if not modbus_ports:
        return []
    decode = [part for port in modbus_ports for part in ("-d", f"tcp.port=={port},mbtcp")]
    # Sin esta preferencia tshark no distingue en esos puertos una petición de una respuesta,
    # y no da la dirección, los valores ni la pareja.
    ports = ",".join(map(str, sorted({MODBUS_PORT, *modbus_ports})))
    return [*decode, "-o", f"mbtcp.tcp.port:{ports}"]


def build_command(tshark: str, capture: Path, modbus_ports: Sequence[int]) -> list[str]:
    # -n desactiva la resolución de nombres: sin ella tshark podría consultar el DNS.
    command = [tshark, "-n", "-r", str(capture), "-Y", DETAILED, "-T", "ek", "-J", LAYERS]
    return command + _decode_as(modbus_ports)


def build_fields_command(
    tshark: str, capture: Path, fields: Sequence[str], display_filter: str | None = None
) -> list[str]:
    command = [tshark, "-n", "-r", str(capture), "-T", "ek"]
    if display_filter:
        command += ["-Y", display_filter]
    for field in fields:
        command += ["-e", field]
    return command


def _run(command: list[str], failures: list[str]) -> Iterator[dict]:
    """Capas de cada paquete. Si tshark falla, añade el detalle a `failures` al terminar."""
    # stderr va a un fichero para que tshark no se bloquee si escribe mucho.
    # El perfil vacío evita que los ajustes de Wireshark del usuario cambien el resultado.
    with tempfile.TemporaryFile() as errors, tempfile.TemporaryDirectory() as profile:
        process = subprocess.Popen(
            command,
            env={**os.environ, "WIRESHARK_CONFIG_DIR": profile},
            stdout=subprocess.PIPE,
            stderr=errors,
            encoding="utf-8",
            errors="replace",
        )
        interrupted = False
        with process:
            for line in process.stdout:
                try:
                    document = json.loads(line)
                except json.JSONDecodeError:  # lo cerraron a media línea
                    interrupted = True
                    break
                if "layers" in document:
                    yield document["layers"]
        if interrupted or process.returncode:
            errors.seek(0)
            reason = errors.read().decode("utf-8", "replace").strip()
            failures.append(reason or "se interrumpió antes de terminar")


def iter_packets(
    tshark: str, capture: Path, modbus_ports: Sequence[int], warnings: list[str]
) -> Iterator[dict]:
    """Devuelve las capas de cada paquete. Añade a `warnings` los fallos no fatales.

    Une dos lecturas simultáneas: unos pocos campos de todos los paquetes y las capas enteras
    de los que llevan Modbus o TLS. Las dos van en el orden de la captura.
    """
    failures: list[str] = []
    detail_failures: list[str] = []
    basic = build_fields_command(tshark, capture, ek.BASIC_FIELDS) + _decode_as(modbus_ports)
    details = _run(build_command(tshark, capture, modbus_ports), detail_failures)
    detail = None
    count = 0
    for fields in _run(basic, failures):
        # tshark también abre otros ficheros, como JSON, y los trata como un paquete sin hora.
        if "frame_time_epoch" not in fields:
            raise IngestError(f"'{capture}' no es una captura de red o no guarda la hora")
        if not count:
            detail = next(details, None)
        count += 1
        if detail and detail["frame"]["frame_frame_number"] == fields["frame_number"][0]:
            yield detail
            detail = next(details, None)
        else:
            yield ek.from_fields(fields)
    if failures:
        if not count:
            raise IngestError(f"tshark no pudo leer la captura: {failures[0]}")
        # El detalle de tshark incluye rutas locales: no va al JSON.
        warnings.append(DAMAGED)
    elif detail or detail_failures:
        # Sin este control se perdería el Modbus sin avisar.
        reason = "".join(detail_failures) or "las dos lecturas no coinciden"
        raise IngestError(f"tshark no pudo leer el detalle de la captura: {reason}")


def iter_fields(
    tshark: str, capture: Path, fields: Sequence[str], display_filter: str, failures: list[str]
) -> Iterator[dict]:
    """Solo los campos pedidos de los paquetes que pasan el filtro."""
    yield from _run(build_fields_command(tshark, capture, fields, display_filter), failures)
