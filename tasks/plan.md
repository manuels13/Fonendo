# Planes de implementación

# Ingesta (terminado)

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

# Inventario

Spec: `spec/SPEC-inventario.md`. Motivos: `docs/ideas/attack-ics.md`.

## Enfoque

Primero se completa `ingesta`, porque todo lo demás depende de sus campos. Después `inventario` crece por partes que ya se pueden ejecutar: equipos, etiquetas, conexiones, activos y observaciones.

## Decisiones

- **`inventario` es una función pura** de JSON a JSON. Sus pruebas no necesitan `tshark` y son rápidas.
- **Las etiquetas salen de una tabla de datos**, no de condiciones repartidas por el código.
- **Orientar cliente y servidor se hace en un solo sitio**, porque de ello dependen roles, etiquetas y conexiones.
- **El esquema de `ingesta` pasa a la versión 2.** `inventario` rechaza las versiones que no conoce.

## Riesgos

| Riesgo | Impacto | Mitigación |
|---|---|---|
| Más de la mitad de las conversaciones de `Plant1` empiezan a medias, sin SYN | Alto | Orientar por puerto conocido; probarlo en la tarea 3 |
| Los campos nuevos ralentizan la ingesta (36,5 s medidos, límite 60) | Medio | Medir de nuevo en la tarea 1 |
| El texto de identidad trae caracteres de control o instrucciones para el LLM | Medio | Limpiarlo y limitar su longitud en la tarea 2 |
| Cámaras, impresoras y teléfonos solo se prueban con tráfico sintético | Bajo | Decirlo en el README |
