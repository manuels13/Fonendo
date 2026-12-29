# Spec: deteccion — V1

Estado: aprobada el 2026-12-28. Hereda de `SPEC-ingesta.md` el stack, el estilo de código y los límites.

## Objetivo

Aplicar reglas fijas a la captura y al inventario, y decir qué merece atención, con qué gravedad y con qué pruebas. Sin LLM: la misma entrada da siempre la misma salida. No explica normas, CVE ni soluciones: eso es de `conocimiento`.

Quien lo usa es un auditor que tiene una captura y quizá, no siempre, la lista de equipos autorizados.

## Comando

```bash
fonendo detect captura.json inventario.json --out hallazgos.json
```

Los dos ficheros deben venir de la misma captura: se comprueba con el SHA-256. `activos.toml` no se vuelve a leer, porque ya va dentro del inventario (`declared`).

Por stderr sale un resumen con los hallazgos de cada gravedad y las reglas que no se han podido comprobar. El código de salida es 0 aunque haya hallazgos: indica que el programa funcionó, no que la red sea segura.

## Salida

| Bloque | Contenido |
|---|---|
| `meta` | versión del esquema, fichero y SHA-256 de la captura, avisos heredados |
| `findings` | hallazgos, de mayor a menor gravedad |
| `writes` | todas las escrituras, agrupadas por origen, destino, unit id, función y dirección: cuántas, cuántas con excepción, primer y último frame, cuántos valores distintos y si el origen está autorizado (`true`, `false` o `null`) |
| `coverage` | cada regla, con `checked`, `partial` o `not_checked`, y el motivo |

### Un hallazgo

| Campo | Contenido |
|---|---|
| `id` | `H001`, `H002`…, para citarlo desde el informe y el chat |
| `rule` | nombre de la regla |
| `severity` | `high`, `medium`, `low` o `info` |
| `status` | `confirmed`: el hecho contradice lo declarado o no depende de ello. `unconfirmed`: se ha visto, pero falta información para saber si es indebido |
| `techniques` | identificadores de ATT&CK for ICS, o `[]` |
| `source_ip`, `target_ips` | equipos implicados |
| `details` | datos propios de la regla: función, dirección, umbral superado |
| `count` | cuántos hay, según la regla: órdenes, conexiones, direcciones… |
| `evidence` | hasta 10 frames de la captura que lo prueban |

Lo que se repite se agrupa: mil órdenes iguales son un hallazgo con `count: 1000`, y un acceso a varios equipos es uno por origen y servicio. Si no se sabe quién inició la conexión, `source_ip` es `null` y `target_ips` lleva los dos extremos. Una misma orden puede dar dos hallazgos si cumple dos reglas.

## Reglas

"Autorizado" es estar en `[maestros] autorizados` o en `[ingenieria] estaciones`. **Si `activos.toml` no declara los maestros, ninguna regla acusa a un equipo de no estar autorizado.**

### Quién manda

| Regla | Salta cuando | Gravedad | Técnica |
|---|---|---|---|
| `rogue_master` | un equipo no autorizado envía peticiones Modbus | `high`, `confirmed` | T0848 |
| `masters_not_declared` | hay maestros, pero no una lista con la que compararlos. Un solo hallazgo, que los enumera con sus peticiones, sus escrituras y la hora de la primera | `info`, `unconfirmed` | — |
| `unauthorized_write` | un equipo no autorizado escribe | `high`, `confirmed` | T1692.001, y T0836 si escribe registros |
| `multiple_writers` | dos o más equipos escriben en el mismo esclavo y unit id. Un hallazgo por grupo de equipos | `medium` si alguno no está autorizado; si no, `low`: puede ser un maestro de respaldo | — |
| `slave_as_master` | un equipo que responde a peticiones Modbus también las envía. No salta si está autorizado | `medium`, `unconfirmed` | T0848 |

### Qué se ordena

| Regla | Salta cuando | Gravedad | Técnica |
|---|---|---|---|
| `device_restart` | función 8, subfunción 1 | `high`; `medium` desde una estación de ingeniería | T0816 |
| `listen_only` | función 8, subfunción 4: el equipo deja de responder | `high` | T0814 |
| `repeated_writes` | 200 o más escrituras al mismo punto en 10 s | `medium` | T0806 |
| `request_flood` | 200 o más peticiones por segundo a un mismo esclavo | `medium` | T0814 |
| `syn_flood` | 100 o más conexiones sin respuesta al mismo equipo y puerto en 10 s | `medium` | T0814 |

Una orden que el equipo rechaza con una excepción baja un nivel, y `details` lo indica: el intento existe, pero no tuvo efecto. No cuentan como rechazo la excepción 5 (aceptada, en curso) ni la 11, que envía una pasarela cuando el equipo calla: tras `listen_only` ese silencio es lo esperado. Tampoco se aplica a `request_flood`, donde lo que importa es la carga.

### Quién explora

| Regla | Salta cuando | Gravedad | Técnica |
|---|---|---|---|
| `device_identification` | funciones 17 o 43/14. No salta desde una estación de ingeniería | `low` | T0888 |
| `address_sweep` | 50 o más rangos distintos leídos una sola vez en 60 s, o 5 o más direcciones rechazadas con la excepción 2 | `medium` | T0861 |
| `function_scan` | el equipo rechaza 5 o más funciones distintas con la excepción 1 | `medium` | T0888 |
| `port_scan` | 10 o más destinos TCP (IP y puerto) distintos en 10 min, con SYN y sin datos de respuesta. No cuentan los destinos de Internet si el origen tiene una IP privada | `medium` | T0846.001 |
| `unit_id_sweep` | 20 o más unit id de un mismo equipo a los que se pregunta una sola vez en 60 s | `medium` | T0846 |
| `host_sweep` | en 10 min, un equipo pregunta por 10 o más IP que nunca envían nada en la captura, con ARP dentro de su subred o con ping. No cuentan los pings a Internet si el origen tiene una IP privada | `medium` | T0846 |

`address_sweep`, `function_scan`, `port_scan`, `unit_id_sweep` y `host_sweep` bajan a `low`, `unconfirmed`, si el origen está autorizado: un maestro que llama a equipos apagados o una estación que lee un equipo entero hacen lo mismo que quien explora.

### Qué no encaja en la red

| Regla | Salta cuando | Gravedad | Técnica |
|---|---|---|---|
| `mac_change` | una IP usa dos o más MAC en conversaciones dentro de su subred | `medium`, `unconfirmed` | T0830 |
| `shared_mac` | varias IPv4 de la misma subred comparten una MAC en conversaciones dentro de ella | `low`, `unconfirmed` | T0830 |
| `forged_addresses` | tras una MAC aparecen 100 o más IP nuevas en 10 s que nunca contestan. `source_ip` es `null`: la MAC puede estar copiada | `medium`, `unconfirmed` | — |
| `unsolicited_response` | respuesta sin petición, después de la primera pareja completa de esa conexión y sin tráfico sin interpretar en ella | `low`, `unconfirmed` | — |
| `transaction_id_jump` | en una conexión que suma siempre 1 (20 peticiones o más, 90 % de los pasos) y sin tráfico sin interpretar, la cuenta retrocede. Si solo avanza de más, puede ser un contador compartido entre conexiones | `low`, `unconfirmed` | — |
| `control_from_other_subnet` | un protocolo industrial llega desde otra subred. No salta si el origen está autorizado, ni entre zonas distintas, que ya señala `cross_zone_control` | `medium`; `low` si las subredes se suponen | — |
| `remote_access_to_supervisory` | observación de `inventario` | `medium`, `unconfirmed` | T0886 |
| `remote_access_to_control_device` | escritorio remoto, SSH, Telnet o VNC, con respuesta, hacia un `control_device` que no es `supervisory` | `medium`, `unconfirmed` | T0886 |
| `unexpected_control_client` | observación de `inventario` | `high` | — |
| `cross_zone_control` | observación de `inventario` | `medium`; `high` si el origen está en `IT` | — |
| `it_ot_direct` | observación de `inventario`. Un solo hallazgo, con todos los orígenes en `details` | `high` | — |

### Qué va sin proteger

| Regla | Salta cuando | Gravedad | Técnica |
|---|---|---|---|
| `cleartext_control` | hay protocolos industriales sin cifrar. Un hallazgo por protocolo | `low` | — |
| `cleartext_login` | Telnet o FTP, con respuesta. Un hallazgo por servidor | `medium` | — |
| `old_tls` | versión negociada SSL 3.0, TLS 1.0 o TLS 1.1. Un hallazgo por servidor, puerto y versión | `medium` | — |
| `malformed_modbus` | un extremo envía datos que no cumplen el formato de Modbus/TCP, sin que falten paquetes. Uno por destino; `source_ip` es quien los envía | `medium`, `unconfirmed` | — |
| `incomplete_audit` | hay conexiones hacia un equipo con Modbus sin interpretar: pudo haber órdenes que no se ven. Uno por destino. No repite las de `malformed_modbus` | `low` | — |

`malformed_modbus` no se confirma porque hay causas legítimas: un equipo defectuoso, Modbus RTU enviado sobre TCP u otro protocolo en ese puerto.

El tráfico industrial en claro es lo normal en estas redes, así que lleva gravedad `low`. Su remedio suele ser segmentar.

## De dónde salen los umbrales

Son constantes en un solo fichero, medidas sobre capturas reales y puestas por encima del tráfico normal:

| Medida | `Plant1.pcap` | Umbral |
|---|---|---|
| Escrituras al mismo punto en 10 s | 11: órdenes cíclicas, una por segundo y con el mismo valor; 88 en Zero-SWARM, sin ataque | 200 |
| Peticiones por segundo a un esclavo | 32 | 200 |
| Conexiones sin respuesta al mismo puerto en 10 s | 0; 1 en otras capturas sin ataque | 100 |
| Rangos leídos una sola vez en toda la captura | 24 | 50 en 60 s |
| Funciones distintas rechazadas por un equipo | 0; 1 en otra captura | 5 |
| Destinos TCP con SYN y sin datos | 0; 4 como mucho en otras capturas sin ataque, en total | 10 en 10 min |
| Unit id por equipo | 1: no hay pasarelas, así que este umbral es una estimación | 20 en 60 s |
| IP sin señales de vida por las que pregunta un equipo | 4 | 10 en 10 min |
| IP nuevas de una MAC que nunca contestan | 1 | 100 en 10 s |

`request_flood` guarda en `requests_by_source` cuántas peticiones envía cada equipo en el momento de más carga, de más a menos: el maestro legítimo puede aparecer junto a quien satura.

`request_flood` no salta con saturaciones lentas: en las capturas públicas de Coímbra, dos ataques llegan a 91 y 105 peticiones por segundo. No se baja el umbral para aprobar ese examen: con los maestros declarados salta `rogue_master`. La saturación por ping desde una sola IP tampoco se ve: no hay regla para ella.

`repeated_writes` empezó en 50, y una segunda instalación sin ataques lo superaba. Los ataques medidos llegan a 740, 2738 y 11 854 escrituras en 10 s.

`port_scan` empezó con una ventana de 60 s y no veía el modo lento de Nmap, de un puerto cada 15 s. Un escaneo de menos de un puerto por minuto sigue sin verse. En 10 min un PC que navega acumula muchas conexiones sin respuesta, y por eso no cuentan los destinos de Internet. A cambio, no se ve a un equipo de la planta que explore Internet, ni a uno con IP privada que explore una red interna con direcciones públicas. Con IPv6 un PC suele salir con una dirección pública, y ahí la exclusión no actúa.

`syn_flood` puede saltar con sondas legítimas muy frecuentes, como las de un balanceador que abre y cierra conexiones sin recibir datos.

Son pocas instalaciones: otra red puede necesitar otros valores. Cada hallazgo guarda el umbral aplicado en `details`.

## Cobertura

`coverage` evita que "sin hallazgos" se lea como "sin problemas":

- `not_checked`: falta un dato. Por ejemplo, `rogue_master` sin maestros declarados, `it_ot_direct` sin zonas o cualquier regla de Modbus si no hay Modbus.
- `partial`: las reglas de Modbus, si hay conexiones con tráfico sin interpretar.
- En los demás casos, `checked`.

## Estructura

```
src/fonendo/detection/__init__.py   Lee, comprueba y monta la salida
src/fonendo/detection/rules/        Reglas, un fichero por grupo
src/fonendo/detection/thresholds.py Umbrales
src/fonendo/detection/windows.py    Ventanas de tiempo
src/fonendo/detection/writes.py     Resumen de escrituras
```

Cada regla es una función que recibe la captura y el inventario, y devuelve sus hallazgos. Una lista las reúne: no hace falta un motor de reglas.

## Pruebas

- Por cada regla, una prueba que la haga saltar y otra parecida que no. En las que llevan umbral, justo por debajo y justo en él.
- Unitarias, con JSON escrito a mano. Una prueba de principio a fin con Scapy y `tshark`.
- `Plant1.pcap` y `MODBUS-TestDataPart1.pcap`, como prueba manual.

## Límites

- **Siempre:** cada hallazgo lleva al menos un frame. El texto que declaran los equipos se trata como no fiable.
- **Preguntar antes:** cambiar la gravedad de una regla o el esquema de `ingest` o `inventory`.
- **Nunca:** decir que un ataque ha ocurrido. Se describe el hecho y se asocia a una técnica.

## Criterios de éxito

1. `Plant1.pcap` sin `activos.toml`: ningún hallazgo `high`; ni `repeated_writes`, ni `request_flood`, ni `address_sweep`, ni `unsolicited_response`.
2. `Plant1.pcap`: aparecen `masters_not_declared` con `141.81.0.10`, `remote_access_to_supervisory` desde `192.168.113.4` y `cleartext_control` para Modbus, S7, EtherNet/IP y SICK.
3. `Plant1.pcap` con otro maestro declarado: `rogue_master` y `unauthorized_write` para `141.81.0.10`. Con `141.81.0.10` declarado, ninguno de los dos.
4. `MODBUS-TestDataPart1.pcap`: aparecen `device_restart`, `listen_only` y `device_identification` desde `10.0.0.57`, `shared_mac` entre `10.0.0.8` y `10.0.0.9`, y `malformed_modbus` en las conexiones 4 y 5, que anuncian longitudes imposibles.
5. Las 11 técnicas de `docs/ideas/attack-ics.md` se provocan con tráfico sintético.
6. Sin maestros declarados, `rogue_master` y `unauthorized_write` figuran en `coverage` como `not_checked`, con el motivo.
7. `writes` suma todas las peticiones de escritura de la captura.
8. Dos ficheros de capturas distintas, una versión de esquema que no toca o un JSON dañado terminan con un mensaje claro, sin traza.
9. La misma entrada produce siempre el mismo JSON.

## Fuera de alcance

- Suplantar al router: entre subredes, la MAC que se ve es la suya, y varía por motivos normales.
- Órdenes de S7, EtherNet/IP y demás: solo se detecta su presencia. T0843 y T0858 quedan para después de la V1.
- Saturación con pings desde una sola IP: solo hay una captura, y sus IP son inventadas.
- Datos escondidos en lecturas que parecen normales: haría falta saber qué lee cada maestro.
- Respuestas falsas pero bien construidas, enviadas por un equipo comprometido: su formato es correcto.
- Aprender el comportamiento normal de una red y avisar de lo que cambie: necesita varias capturas.
- Decir si el valor escrito es peligroso: haría falta conocer el proceso.
- Umbrales o reglas configurables por el usuario: cuando una captura real lo pida.
- `critical` como gravedad: depende del proceso físico, que la captura no muestra.

## Preguntas abiertas

Ninguna.
