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
# Conexiones sin respuesta a un mismo puerto. Medido: 1.
SYN_FLOOD = Threshold(100, 10)
# Medido: 24 en toda la captura.
ADDRESS_SWEEP = Threshold(50, 60)
# Direcciones distintas que el equipo dice no tener. Medido: 0.
ILLEGAL_ADDRESSES = 5
# Unit id a los que se pregunta una sola vez. Medido: 1, sin pasarelas en la captura.
UNIT_ID_SWEEP = Threshold(20, 60)
# Medido: 0.
PORT_SCAN = Threshold(10, 60)
# Para decir que un maestro numera de uno en uno: peticiones y porcentaje de pasos regulares.
SEQUENCE_REQUESTS = 20
SEQUENCE_REGULARITY = 90
