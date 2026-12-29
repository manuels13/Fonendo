"""Limpieza de los textos que controla un equipo de la red."""


def clean(text: str, limit: int) -> str:
    """Quita los caracteres de control y limita el tamaño: el contenido no es fiable."""
    printable = "".join(c if c.isprintable() and c != "\ufffd" else " " for c in text)
    return " ".join(printable.split())[:limit]
