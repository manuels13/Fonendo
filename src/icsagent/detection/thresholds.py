"""Umbrales de las reglas, por encima de lo medido en una planta real en marcha.

Es una sola planta: otra red puede necesitar otros valores.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Threshold:
    count: int
    seconds: int


# Medido: 11. Un autómata puede recibir la misma orden cada segundo durante años.
REPEATED_WRITES = Threshold(50, 10)
# Medido: 32.
REQUEST_FLOOD = Threshold(200, 1)
