"""Punto de entrada de la línea de comandos."""

import typer

app = typer.Typer(
    help="Análisis pasivo de capturas de redes industriales.",
    no_args_is_help=True,
)


def _pending(command: str, milestone: str):
    typer.echo(f"'{command}' no está implementado todavía (llega en el hito {milestone}).")
    raise typer.Exit(code=1)


@app.command()
def analyze():
    """Analiza una captura .pcap o .pcapng."""
    _pending("analyze", "H3")


@app.command()
def chat():
    """Pregunta sobre una captura ya analizada."""
    _pending("chat", "H8")


@app.command()
def report():
    """Genera el informe de una captura analizada."""
    _pending("report", "H5")


@app.command()
def checklist():
    """Preguntas al operador para completar el diagnóstico."""
    _pending("checklist", "H10")
