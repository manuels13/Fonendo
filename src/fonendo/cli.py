"""Punto de entrada de la línea de comandos."""

import argparse
import json
import sys
from pathlib import Path

from fonendo.detection import detect
from fonendo.documents import DocumentError
from fonendo.ingest import ingest
from fonendo.ingest.runner import IngestError
from fonendo.inventory import InventoryError, draft_assets, inventory
from fonendo.knowledge import explain, prepare
from fonendo.knowledge.request import DEFAULT_MODEL


def _port(text: str) -> int:
    port = int(text)
    if not 0 < port < 65536:
        raise argparse.ArgumentTypeError(f"puerto fuera de rango: {port}")
    return port


def _count(number: int, singular: str, plural: str) -> str:
    return f"{number} {singular if number == 1 else plural}"


def _ingest_summary(document: dict) -> str:
    return ", ".join(
        [
            _count(document["meta"]["packets"], "paquete", "paquetes"),
            _count(len(document["conversations"]), "conversación", "conversaciones"),
            _count(len(document["modbus"]), "mensaje Modbus", "mensajes Modbus"),
            _count(len(document["tls"]), "mensaje TLS", "mensajes TLS"),
        ]
    )


def _inventory_summary(document: dict) -> str:
    hosts = [host for host in document["hosts"] if host["seen_sending"]]
    silent = len(document["hosts"]) - len(hosts)

    def with_role(name: str) -> int:
        return sum(any(role["role"] == name for role in host["roles"]) for host in hosts)

    masters = _count(with_role("master"), "maestro Modbus", "maestros Modbus")
    slaves = _count(with_role("slave"), "esclavo Modbus", "esclavos Modbus")
    observations = _count(len(document["observations"]), "observación", "observaciones")
    summary = f"{_count(len(hosts), 'equipo', 'equipos')} ({masters}, {slaves}), {observations}"
    if silent:
        addresses = _count(silent, "dirección", "direcciones")
        summary += f", {addresses} que no {'respondió' if silent == 1 else 'respondieron'}"
    return summary


SEVERITY_NAMES = {
    "high": ("alto", "altos"),
    "medium": ("medio", "medios"),
    "low": ("bajo", "bajos"),
    "info": ("informativo", "informativos"),
}


def _detection_summary(document: dict) -> str:
    found = [item["severity"] for item in document["findings"]]
    summary = _count(len(found), "hallazgo", "hallazgos")
    if found:
        counts = [
            _count(found.count(severity), *names)
            for severity, names in SEVERITY_NAMES.items()
            if severity in found
        ]
        summary += f" ({', '.join(counts)})"
    # Sin esto, "0 hallazgos" se leería como "sin problemas".
    pending: dict[tuple[str, str], list[str]] = {}
    for item in document["coverage"]:
        if item["state"] != "checked":
            state = "comprobado en parte" if item["state"] == "partial" else "sin comprobar"
            pending.setdefault((state, item["reason"]), []).append(item["rule"])
    for (state, reason), rules in pending.items():
        summary += f"\n  {state}: {', '.join(rules)} ({reason})"
    return summary


def _explain(args: argparse.Namespace) -> dict:
    for option, given in (("--dry-run", args.dry_run), ("--model", args.model)):
        if given and not args.llm:
            raise DocumentError(f"{option} necesita --llm")
    model = (args.model or DEFAULT_MODEL) if args.llm else None
    if not args.dry_run:
        return explain(args.source, args.inventory, args.cve, model)
    if args.cve:
        raise DocumentError("--dry-run no se combina con --cve: los CVE no se envían al modelo")
    return prepare(args.source, args.inventory, model)


def _knowledge_summary(document: dict) -> str:
    if "requests" in document:
        requests = _count(len(document["requests"]), "petición preparada", "peticiones preparadas")
        return f"{requests}, ninguna enviada"
    findings = _count(len(document["findings"]), "hallazgo", "hallazgos")
    summary = f"{findings}, {_count(len(document['measures']), 'medida', 'medidas')}"
    known = [host["cves"] for host in document["vulnerabilities"] or [] if host["cves"] is not None]
    if known:
        found = {cve["id"]: cve["in_kev"] for cves in known for cve in cves}
        summary += f", {len(found)} CVE"
        exploited = sum(map(bool, found.values()))
        if exploited:
            summary += f" ({_count(exploited, 'ya explotado', 'ya explotados')})"
    if document["meta"]["model"]:
        explained = sum(item["explanation"] is not None for item in document["findings"])
        summary += f", {_count(explained, 'explicado', 'explicados')} por el modelo"
    return summary


def _report(summary: str, warnings: list[str], out: Path | None) -> None:
    """Muestra el resultado por stderr, para no mezclarlo con el JSON de la salida."""
    status = "Correcto, con avisos" if warnings else "Correcto"
    print(f"{status}: {summary}", file=sys.stderr)
    for warning in warnings:
        print(f"  aviso: {warning}", file=sys.stderr)
    if out:
        print(f"Guardado en {out}", file=sys.stderr)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="fonendo", description="Auditoría pasiva de redes ICS.")
    commands = parser.add_subparsers(dest="command", required=True)

    command = commands.add_parser("ingest", help="convierte una captura en JSON")
    command.add_argument("source", metavar="captura", type=Path, help="fichero .pcap o .pcapng")
    command.add_argument("--tshark", help="ruta del ejecutable tshark")
    command.add_argument(
        "--modbus-port",
        type=_port,
        action="append",
        default=[],
        help="puerto Modbus adicional al 502 (se puede repetir)",
    )
    command.set_defaults(
        run=lambda args: ingest(args.source, tshark=args.tshark, modbus_ports=args.modbus_port),
        summary=_ingest_summary,
    )

    command = commands.add_parser("inventory", help="lista los equipos y sus papeles")
    command.add_argument("source", metavar="json", type=Path, help="salida de 'fonendo ingest'")
    command.add_argument("--assets", type=Path, help="activos.toml con lo que declara el usuario")
    command.add_argument(
        "--draft-assets",
        metavar="FICHERO",
        type=Path,
        help="escribe un borrador de activos.toml con lo observado y termina",
    )
    command.set_defaults(
        run=lambda args: inventory(args.source, args.assets), summary=_inventory_summary
    )

    command = commands.add_parser("detect", help="aplica las reglas y lista los hallazgos")
    command.add_argument("source", metavar="captura", type=Path, help="salida de 'fonendo ingest'")
    command.add_argument(
        "inventory", metavar="inventario", type=Path, help="salida de 'fonendo inventory'"
    )
    command.set_defaults(
        run=lambda args: detect(args.source, args.inventory), summary=_detection_summary
    )

    command = commands.add_parser("explain", help="añade a cada hallazgo sus técnicas y medidas")
    command.add_argument(
        "source", metavar="hallazgos", type=Path, help="salida de 'fonendo detect'"
    )
    command.add_argument(
        "inventory", metavar="inventario", type=Path, help="salida de 'fonendo inventory'"
    )
    command.add_argument(
        "--cve",
        action="store_true",
        help="busca en Internet los CVE de los equipos con 'cpe'. Se envían el cpe a NVD y los "
        "números de los CVE a FIRST. Tarda unos 12 segundos por modelo",
    )
    command.add_argument(
        "--llm",
        action="store_true",
        help="pide a Gemini que explique cada hallazgo, con la clave de GEMINI_API_KEY. "
        "Mira antes lo que se envía con --dry-run",
    )
    command.add_argument(
        "--dry-run",
        action="store_true",
        help="con --llm, escribe lo que se enviaría al modelo y no envía nada",
    )
    command.add_argument("--model", help=f"modelo de Gemini (por defecto, {DEFAULT_MODEL})")
    command.set_defaults(run=_explain, summary=_knowledge_summary)

    parser.set_defaults(assets=None, draft_assets=None, inventory=None)
    for command in commands.choices.values():
        command.add_argument("--out", type=Path, help="fichero de salida (por defecto, pantalla)")
    return parser


def _same_file(first: Path, second: Path) -> bool:
    return first.exists() and second.exists() and first.samefile(second)


def _write_draft(args: argparse.Namespace) -> None:
    if args.assets or args.out:
        raise InventoryError("--draft-assets no se combina con --assets ni con --out")
    draft_assets(args.source, args.draft_assets)
    print(f"Borrador guardado en {args.draft_assets}", file=sys.stderr)
    print("Revísalo y úsalo con --assets: hasta entonces no declara nada", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.draft_assets:
            _write_draft(args)
            return 0
        inputs = [path for path in (args.source, args.assets, args.inventory) if path]
        if args.out and any(_same_file(args.out, path) for path in inputs):
            print("error: la salida no puede sobrescribir la entrada", file=sys.stderr)
            return 1
        # Antes de empezar: `explain --llm` tarda minutos y gasta cuota.
        if args.out and (args.out.is_dir() or not args.out.parent.is_dir()):
            print(f"error: no se puede escribir en '{args.out}'", file=sys.stderr)
            return 1
        document = args.run(args)
        # En pantalla se escapan los caracteres que la consola podría no admitir.
        text = json.dumps(document, indent=2, ensure_ascii=not args.out) + "\n"
        if args.out:
            args.out.write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)
        _report(args.summary(document), document["meta"]["warnings"], args.out)
        if document["meta"].get("nvd_notice"):
            print(document["meta"]["nvd_notice"], file=sys.stderr)
    except (IngestError, InventoryError, DocumentError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
