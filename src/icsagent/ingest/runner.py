"""Ejecución de tshark. Solo lee ficheros: nunca captura ni resuelve nombres."""

import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterator, Sequence
from pathlib import Path

LAYERS = "frame eth ip ipv6 tcp udp mbtcp modbus tls"
WINDOWS_DEFAULT = Path(r"C:\Program Files\Wireshark\tshark.exe")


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


def build_command(tshark: str, capture: Path, modbus_ports: Sequence[int]) -> list[str]:
    # -n desactiva la resolución de nombres: sin ella tshark podría consultar el DNS.
    command = [tshark, "-n", "-r", str(capture), "-T", "ek", "-J", LAYERS]
    for port in modbus_ports:
        command += ["-d", f"tcp.port=={port},mbtcp"]
    return command


def iter_packets(
    tshark: str, capture: Path, modbus_ports: Sequence[int], warnings: list[str]
) -> Iterator[dict]:
    """Devuelve las capas de cada paquete. Añade a `warnings` los fallos no fatales."""
    # stderr va a un fichero para que tshark no se bloquee si escribe mucho.
    # El perfil vacío evita que los ajustes de Wireshark del usuario cambien el resultado.
    with tempfile.TemporaryFile() as errors, tempfile.TemporaryDirectory() as profile:
        process = subprocess.Popen(
            build_command(tshark, capture, modbus_ports),
            env={**os.environ, "WIRESHARK_CONFIG_DIR": profile},
            stdout=subprocess.PIPE,
            stderr=errors,
            encoding="utf-8",
            errors="replace",
        )
        count = 0
        with process:
            for line in process.stdout:
                document = json.loads(line)
                if "layers" in document:
                    count += 1
                    yield document["layers"]
        if process.returncode:
            errors.seek(0)
            detail = errors.read().decode("utf-8", "replace").strip()
            if not count:
                raise IngestError(f"tshark no pudo leer la captura: {detail}")
            # El detalle de tshark incluye rutas locales: no va al JSON.
            warnings.append("captura truncada o dañada: se procesó solo la parte legible")
