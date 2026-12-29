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

# Inventario (terminado)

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

# Detección (terminado)

Spec: `spec/SPEC-deteccion.md`. Técnicas: `docs/ideas/attack-ics.md`.

## Enfoque

La primera tarea monta el camino completo con dos reglas: comando, lectura, hallazgos ordenados, cobertura y resumen. Las demás añaden grupos de reglas sobre esa base, y cada una deja el comando funcionando.

## Decisiones

- **`deteccion` es una función pura**, como `inventario`: recibe dos JSON y devuelve otro.
- **Cada regla es una función** que devuelve hallazgos, reunidas en una lista. No hay motor de reglas ni configuración.
- **Cada regla declara qué datos necesita**, y de ahí sale `coverage`. Así no se puede añadir una regla y olvidar su cobertura.
- **Los identificadores `H001`… se asignan al final**, después de ordenar por gravedad, regla y equipos.
- **Los umbrales están en un solo fichero**, con la medida que los justifica.

## Riesgos

| Riesgo | Impacto | Mitigación |
|---|---|---|
| Falsos positivos en una planta normal | Alto | El criterio 1 se comprueba con `Plant1` en cada tarea, no solo al final |
| Una regla no salta y nadie lo nota | Alto | Dos pruebas por regla, y romper el código a propósito en la tarea 8 |
| Los umbrales salen de una sola planta | Medio | Guardar en cada hallazgo el umbral aplicado; revisarlos cuando haya otra captura |
| Contar en ventanas de tiempo es lento con muchas peticiones | Medio | Una sola pasada sobre datos ordenados; medir en la tarea 8 |

# Datos de red (terminado)

Spec: `spec/SPEC-datos-de-red.md`.

## Enfoque

Los datos avanzan en el orden en que se usan: `ingest`, `inventory` y `detect`. Primero va lo más incierto, que es decidir qué IP son mudas leyendo una sola vez y sin ralentizar la lectura.

## Decisiones

- **Un solo fichero nuevo en `ingest`, `network.py`**, con las tres listas. `conversations.py` no cambia.
- **Una IP muda se decide en una pasada**, con el conjunto de las IP que ya han recibido algo. Si una de ellas envía, deja de ser muda.
- **El umbral de IP inventadas está en `inventory`**, porque también decide qué equipos se apartan. `detect` solo lee `forged_addresses`, como hace con las observaciones.
- **`host_sweep` reutiliza `busiest`, `_judgement` y `goes_to_internet`**, igual que `port_scan`.

## Riesgos

| Riesgo | Impacto | Mitigación |
|---|---|---|
| Apartar del inventario un equipo real | Alto | Solo si es muda y todas sus MAC están señaladas; pruebas con router y con equipo declarado |
| Los campos nuevos ralentizan `ingest` | Medio | Medir en la tarea 1, antes de seguir |
| Más de 100 000 IP inventadas ocupan mucha memoria | Medio | Guardar solo la IP y la hora; medir con `Cyber4OT_096` |
| Un ICMP o un túnel lleva varias cabeceras IP y se cuenta la que no es | Medio | Para `senders` y ARP vale la cabecera externa; pruebas con ambos casos |

# Conocimiento

Spec: `spec/SPEC-conocimiento.md`.

## Enfoque

Tres capas independientes, de la más segura a la más incierta: tablas sin conexión, consulta de CVE y explicación del modelo. Cada una deja el comando funcionando. Antes de enviar nada a un modelo, el usuario ve qué se enviaría.

## Decisiones

- **Paquete `knowledge`**, con un comando `explain`. Lee los JSON de `detect` e `inventory`, y comprueba que son de la misma captura.
- **El extracto de ATT&CK se guarda en el paquete** (`knowledge/attack.json`) y lo genera `tools/extract_attack.py` a partir del fichero oficial. Una prueba comprueba que todas las técnicas y medidas de las reglas están en él.
- **Las medidas de una regla con técnica salen de ATT&CK.** Las de las 14 reglas sin técnica, de una tabla escrita a mano.
- **Todas las conexiones pasan por una sola función**, `knowledge/web.py`, con lista de servidores permitidos. Las pruebas la bloquean, y los módulos reciben sus respuestas ya leídas.
- **Lo que se envía al modelo se construye con una lista de campos permitidos**, no quitando los prohibidos: un campo nuevo no puede escaparse por olvido.
- **Un hallazgo por petición.** Un fallo afecta solo a uno, y así cabe en la capa gratuita: el máximo visto en una captura es de 9 hallazgos.

## Riesgos

| Riesgo | Impacto | Mitigación |
|---|---|---|
| Se envía al modelo un dato que identifica la planta | Alto | Lista de campos permitidos, prueba con una captura llena de datos y revisión del usuario con `--dry-run` |
| El modelo se inventa medidas o CVE | Alto | Solo elige de una lista; se rechaza cualquier identificador que no se le dio |
| El modelo razona mal con datos correctos | Medio | Texto marcado como generado y revisión a mano de 10 explicaciones |
| NVD devuelve CVE de otro producto o de equipos que solo lo acompañan | Medio | Exigir CPE con versión y contar solo las configuraciones marcadas como vulnerables |
| Cambian las condiciones, los modelos o la API de Gemini | Medio | Un solo fichero por proveedor y `--model` |
| La clave aparece en un error | Alto | Va en una cabecera, nunca en la URL, y hay una prueba que la busca en todas las salidas |
