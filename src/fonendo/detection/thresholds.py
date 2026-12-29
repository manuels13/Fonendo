"""Umbrales de las reglas, por encima de lo medido en capturas sin ataques.

Son pocas instalaciones: otra red puede necesitar otros valores.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Threshold:
    count: int
    seconds: int


# Medido: 88. Un autómata puede recibir la misma orden nueve veces por segundo durante años.
REPEATED_WRITES = Threshold(200, 10)
# Medido: 32.
REQUEST_FLOOD = Threshold(200, 1)
# Conexiones sin respuesta a un mismo puerto. Medido: 1.
SYN_FLOOD = Threshold(100, 10)
# Medido: 24 en toda la captura.
ADDRESS_SWEEP = Threshold(50, 60)
# Direcciones distintas que el equipo dice no tener. Medido: 0.
ILLEGAL_ADDRESSES = 5
# Funciones distintas que el equipo dice no tener. Medido: 0 en tráfico normal.
ILLEGAL_FUNCTIONS = 5
# Unit id a los que se pregunta una sola vez. Medido: 1, sin pasarelas en la captura.
UNIT_ID_SWEEP = Threshold(20, 60)
# Medido: 4 en toda la captura. La ventana es larga porque hay escaneos lentos a propósito, de
# un puerto cada 15 segundos.
PORT_SCAN = Threshold(10, 600)
# IP por las que se pregunta y que no dan señales de vida. Medido: 4. Los barridos más lentos,
# de una IP cada 15 segundos, llegan a 22.
HOST_SWEEP = Threshold(10, 600)
# Para decir que un maestro numera de uno en uno: peticiones y porcentaje de pasos regulares.
SEQUENCE_REQUESTS = 20
SEQUENCE_REGULARITY = 90
