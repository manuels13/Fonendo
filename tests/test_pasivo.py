"""El paquete nunca debe poder enviar tráfico a la red."""

import ast
from pathlib import Path

SOURCE = Path(__file__).parents[1] / "src" / "icsagent"

# Funciones de Scapy y de socket que emiten paquetes o abren conexiones.
FORBIDDEN = {
    "send", "sendp", "sendto", "sendall", "sendpfast",
    "sr", "sr1", "srp", "srp1", "srloop", "srploop",
    "connect", "sniff", "AsyncSniffer",
}


def names_used(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            yield node.id
        elif isinstance(node, ast.Attribute):
            yield node.attr
        elif isinstance(node, ast.alias):
            yield node.name


def test_ningun_modulo_usa_funciones_de_envio():
    files = list(SOURCE.rglob("*.py"))
    assert files, "no se encontró el código fuente"
    for path in files:
        used = set(names_used(ast.parse(path.read_text(encoding="utf-8"))))
        assert not used & FORBIDDEN, f"{path.name}: {used & FORBIDDEN}"
