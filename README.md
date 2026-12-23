# icsagent

Análisis **pasivo** de capturas de redes industriales. v1: Modbus/TCP.
Solo lee ficheros `.pcap`/`.pcapng`; nunca envía tráfico a la red.

## Instalación

    python -m venv .venv
    .venv\Scripts\activate
    pip install -e ".[dev]"
    icsagent --help
    pytest

## Estado

Hito H0 (base). Los comandos existen pero aún no hacen nada.
