"""Lectura de los JSON que se pasan unos comandos a otros."""

import json
from pathlib import Path


class DocumentError(Exception):
    """Error esperado, con un mensaje apto para el usuario."""


def read(source: Path, command: str, version: int, blocks: set[str]) -> dict:
    """La salida de `command`, si es de esa versión y contiene esos bloques."""
    if not source.is_file():
        raise DocumentError(f"no existe el fichero '{source}'")
    invalid = f"'{source}' no es una salida válida de 'fonendo {command}'"
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
        found = document["meta"]["schema_version"]
        complete = blocks <= document.keys()
    except (ValueError, KeyError, TypeError) as error:
        raise DocumentError(invalid) from error
    if not complete:
        raise DocumentError(invalid)
    if found != version:
        raise DocumentError(
            f"'{source}' usa la versión {found} del esquema y hace falta la {version}: "
            f"vuelve a ejecutar 'fonendo {command}'"
        )
    return document
