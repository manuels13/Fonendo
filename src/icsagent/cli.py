"""Punto de entrada de la línea de comandos."""

import argparse
import json
import sys
from pathlib import Path

from icsagent.ingest import ingest
from icsagent.ingest.runner import IngestError


def _port(text: str) -> int:
    port = int(text)
    if not 0 < port < 65536:
        raise argparse.ArgumentTypeError(f"puerto fuera de rango: {port}")
    return port


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="icsagent", description="Auditoría pasiva de redes ICS.")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("ingest", help="convierte una captura en JSON")
    command.add_argument("capture", type=Path, help="fichero .pcap o .pcapng")
    command.add_argument("--out", type=Path, help="fichero de salida (por defecto, pantalla)")
    command.add_argument("--tshark", help="ruta del ejecutable tshark")
    command.add_argument(
        "--modbus-port",
        type=_port,
        action="append",
        default=[],
        help="puerto Modbus adicional al 502 (se puede repetir)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.out and args.out.exists() and args.out.samefile(args.capture):
            raise IngestError("la salida no puede sobrescribir la captura")
        document = ingest(args.capture, tshark=args.tshark, modbus_ports=args.modbus_port)
        # En pantalla se escapan los caracteres que la consola podría no admitir.
        text = json.dumps(document, indent=2, ensure_ascii=not args.out) + "\n"
        if args.out:
            args.out.write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)
    except (IngestError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
