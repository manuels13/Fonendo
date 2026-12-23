# Plan de implementación: ingesta

Spec: `spec/SPEC-ingesta.md`. Tareas: `tasks/todo.md`.

## Enfoque

Cada tarea recorre el camino completo (pcap sintético → `tshark` → registro → JSON → prueba) para un tipo de tráfico. Primero va lo más incierto: la forma de la salida de `tshark`.

## Decisiones

- **Salida de `tshark` en `-T ek`** (un JSON por paquete): permite leer en flujo y conserva varias PDU Modbus dentro de un mismo segmento TCP, que con `-T fields` quedan mezcladas. Se confirma en la tarea 2; si no se cumple, se usa `-T json`.
- **Separar ejecución y normalización:** `runner.py` llama a `tshark`; los normalizadores reciben diccionarios y se prueban sin tenerlo instalado.
- **Pcaps generados en las pruebas** con Scapy, a partir de código. No se guardan binarios.
- **Determinismo:** `meta` no incluye fecha de ejecución ni rutas absolutas, y los registros salen ordenados por frame.

## Orden

1. Esqueleto y CLI con errores controlados.
2. Lecturas Modbus (mayor riesgo).
3. Escrituras, excepciones y emparejamiento.
4. Conversaciones, Telnet y FTP.
5. Handshakes TLS.
6. Robustez, rendimiento y README.

Las tareas 4 y 5 dependen de la 2, no de la 3.

## Riesgos

| Riesgo | Impacto | Mitigación |
|---|---|---|
| Los nombres y formatos de campo de `tshark` no son los esperados | Alto | Tarea 2 primero; guardar salida real como datos de prueba |
| Los pcaps sintéticos son demasiado limpios | Medio | Probar a mano con capturas públicas en la tarea 6 |
| TLS en puertos no habituales no se disecciona | Medio | Comprobarlo en la tarea 5 y, si falla, activar la detección heurística de `tshark` |
| 100 000 paquetes superan los 60 s | Medio | Filtrar campos, leer en flujo y medir en la tarea 6 |

## Preguntas abiertas

Ninguna.
