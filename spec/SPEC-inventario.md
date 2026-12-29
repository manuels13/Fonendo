# Spec: inventario — V1

Estado: aprobada el 2026-12-23, con los añadidos de la revisión previa al plan. Hereda de `SPEC-ingesta.md` el stack, el estilo de código y los límites.

## Objetivo

A partir del JSON de `ingesta`, decir qué equipos hay, qué papel tiene cada uno, con quién habla y qué va sin cifrar. No asigna gravedad: eso es de `deteccion`. No lee la captura ni necesita `tshark`.

## Comandos

```bash
fonendo inventory captura.json --out inventario.json
fonendo inventory captura.json --assets activos.toml --out inventario.json
fonendo inventory captura.json --draft-assets activos.toml
```

`--draft-assets` escribe un borrador con las subredes y los maestros observados, comentados, para que el usuario los revise. No sobrescribe un fichero existente.

## Cambios previos en `ingesta`

| Campo nuevo en `conversations` | Motivo |
|---|---|
| `protocols`: todos los protocolos vistos sobre el transporte | `protocol` da `tpkt` tanto para S7 como para MMS y escritorio remoto |
| `src_payload_bytes`, `dst_payload_bytes` | Saber si el servidor respondió. Sin esto, un escaneo del puerto 502 parecería un PLC |
| `first_time`, `last_time` | Reconocer escaneos (T0846.001) y ordenar los hechos |
| `src_packets`, `dst_packets` | Distinguir un equipo de una dirección a la que solo se ha llamado, como en un escaneo |
| `src_macs`, `dst_macs` | Reconocer suplantaciones (T0830) y maestros nuevos |
| `undissected` | `true` si hubo tráfico Modbus que `tshark` no interpretó. Hoy solo consta en el texto de un aviso |

Se añade también el bloque `systems`: sistema que un equipo declara en NTLM, en SMB o en LLDP, con IP o MAC, origen del dato y frame. Es texto no fiable, igual que `identity`.

En `modbus` se añade `identity`: lo que el equipo dice de sí mismo al responder a las funciones 17 y 43 (fabricante, modelo, versión). `conocimiento` lo necesita para buscar CVE. Es texto que controla el equipo, así que se trata como no fiable, también al enviarlo al LLM.

Las técnicas que justifican estos campos están en `docs/ideas/attack-ics.md`.

## Salida

| Bloque | Contenido |
|---|---|
| `meta` | versión del esquema, SHA-256 de la captura, avisos heredados de `ingesta` |
| `declared` | lo que dice `activos.toml`, o `null` si no se usa. En las listas, `null` es "no declarado" y `[]`, "ninguno" |
| `hosts` | IP, si se le ha visto enviar algo (`seen_sending`), MAC vistas, subred, zona declarada o `null`, nombre, sistema y `cpe` según `activos.toml` o `null`, sistemas que declara el propio equipo, roles, etiquetas con su prueba, unit id que responden, identidad que declara cada unit id (detrás de una pasarela hay varios equipos con la misma IP) |
| `shared_macs` | MAC que comparten varias IP |
| `forged_addresses` | MAC tras las que aparecen 100 o más IP nuevas en 10 s que nunca contestan. Esas IP parecen inventadas y no salen en `hosts`, `links` ni `shared_macs`; un aviso en `meta` dice cuántas son. Ver `SPEC-datos-de-red.md` |
| `other_systems` | equipos que declaran un sistema pero no aparecen en ninguna conversación, como los switches; la IP, si la hay, es la que ellos anuncian |
| `links` | extremos, si se sabe cuál es el servidor (`oriented`), servicio, puerto, número de conversaciones, si hubo respuesta, cifrado (`true`, `false` o `null`), si cruza de subred o de zona |
| `tls` | por conversación: versión negociada y estado del handshake |
| `observations` | combinaciones llamativas, con los equipos y frames que las prueban |

### Roles

- `master`: envía peticiones Modbus. `slave`: las responde. Un equipo puede tener ambos.
- En otros protocolos, `client` y `server`. El servidor es quien recibe el SYN; si no se vio, quien usa el puerto conocido; si tampoco, no se asigna.

### Etiquetas

Solo cuentan los servidores que responden con datos y los protocolos que `tshark` reconoce: el puerto por sí solo no basta, salvo el 9100 de las impresoras. `recognized_by` distingue en cada papel si se vio el protocolo o solo el puerto. Un equipo puede tener varias etiquetas o ninguna.

| Etiqueta | Prueba |
|---|---|
| `control_device` | sirve Modbus, S7, EtherNet/IP, DNP3, IEC 104, MMS, BACnet, Omron FINS, HART-IP o SICK CoLa; o ISO-TSAP en el puerto 102 |
| `supervisory` | es cliente de alguno de los anteriores |
| `camera` | sirve RTSP |
| `printer` | sirve IPP, o responde en el puerto 9100 |
| `voip` | habla SIP |
| `domain_controller` | sirve Kerberos y LDAP |
| `database` | sirve TDS |
| `windows` | sirve SMB o escritorio remoto |

### Observaciones de la V1

1. `remote_access_to_supervisory`: escritorio remoto, SSH, Telnet o VNC hacia un equipo `supervisory`.
2. `unexpected_control_client`: un equipo `camera`, `printer` o `voip` que actúa como cliente de un protocolo industrial.
3. `cross_zone_control`: protocolo industrial entre zonas declaradas distintas.
4. `it_ot_direct`: cualquier conversación con respuesta entre un equipo de IT y uno de OT, sin pasar por la DMZ.

Solo cuentan los servicios cuyo protocolo se ha reconocido, salvo en `it_ot_direct`, que vale para cualquiera. Una orden industrial cuenta aunque no se vea la respuesta; `answered` lo indica.

Una observación describe lo que se ve; no dice si es indebido. Un acceso remoto puede venir de un servidor de salto legítimo.

### TLS

La versión negociada sale del ServerHello. El handshake está `complete` si hay ChangeCipherSpec en ambos sentidos, `failed` si hay alerta sin haberse completado, `incomplete` en otro caso, `unknown` en TLS 1.3, donde el final va cifrado, y `not_seen` si la captura empezó después.

### `activos.toml`

```toml
[zonas]
IT = ["192.168.1.0/24"]
DMZ = ["172.16.0.0/24"]
OT = ["10.0.0.0/24"]

[maestros]
autorizados = ["10.0.0.9"]

[ingenieria]
estaciones = ["10.0.0.15"]

[[activos]]
ip = "10.0.0.20"
nombre = "PLC bombeo"
sistema = "Windows XP"
cpe = "cpe:2.3:o:microsoft:windows_xp:5.1"
```

`cpe` tiene que llevar una versión concreta. Se rechazan `*` y `-`, porque sin versión saldrían las vulnerabilidades de todas.

Se lee con `tomllib`. `IT`, `DMZ` y `OT` tienen significado propio; se admiten otras zonas, que solo cuentan para `cross_zone_control`. El inventario avisa de que no ver tráfico entre IT y OT no demuestra que estén separadas. Si dos zonas contienen la misma IP, vale la subred más pequeña. Una dirección suelta asigna una zona, pero no define la subred. Una clave desconocida es un error, para que una errata no pase inadvertida. Los maestros autorizados y las estaciones de ingeniería pasan a la salida para que los use `deteccion`. Sin este fichero, las subredes se suponen `/24` (`/64` en IPv6) y `meta` lo indica.

## Pruebas

- Unitarias, con JSON de `ingesta` escrito a mano: no necesitan `tshark`.
- `Plant1.pcap` como prueba manual; no se sube al repositorio.

## Criterios de éxito

1. En `Plant1.pcap`, 32 equipos salen como `control_device`: 13 por Modbus, 12 por S7, 4 por EtherNet/IP y 3 por SICK. `141.81.0.41` queda sin clasificar: usa el puerto de SICK, pero en la captura no llega a responder.
2. En `Plant1.pcap`, `141.81.0.10` es el único maestro Modbus y tiene las etiquetas `supervisory` y `windows`.
3. En `Plant1.pcap` aparece `remote_access_to_supervisory` desde `192.168.113.4` hacia `141.81.0.10`.
4. Un SYN al puerto 502 sin respuesta no crea ningún `control_device`.
5. Una conversación capturada a medias, sin SYN, asigna bien cliente y servidor.
6. Sin `activos.toml`, ninguna zona aparece asignada. Un fichero con errores termina con un mensaje claro, sin traza.
7. Un handshake TLS 1.0 completo, uno interrumpido por alerta y uno TLS 1.3 se distinguen.
8. Una IP vista con dos MAC distintas aparece con ambas en `hosts`. Si varias IP comparten una MAC, `shared_macs` las enumera: entre subredes suele ser un router; en la misma, un equipo con varias IP o una suplantación.
9. Un equipo que responde a la función 43 aparece con su fabricante, modelo y versión.
10. En `Plant1.pcap`, `141.81.0.10` declara Windows Server 2008 SP2 y `141.81.0.182`, Windows XP (5.1.2600).
11. Con IT, DMZ y OT declaradas, IT → OT produce `it_ot_direct`; IT → DMZ y DMZ → OT, no.
12. La misma entrada produce siempre el mismo JSON.

## Fuera de alcance

- Leer las órdenes de S7, EtherNet/IP y demás: solo se detecta su presencia.
- Profinet y otros protocolos sin IP: `ingesta` solo registra ARP.
- Equipos que solo se ven en ARP o ICMP: no se añaden a `hosts`.
- Protocolos que `tshark` no reconoce, como S7comm-plus sin el puerto 102, MELSEC o Fox: el equipo queda sin clasificar.
- Alertar por un cambio de MAC: `inventario` lo registra y `deteccion` lo valora.
- BACnet cuando ambos equipos usan el puerto 47808, que es lo habitual: no se sabe cuál es el servidor y quedan sin clasificar.
- Análisis a fondo de la DMZ y huellas de equipos IT: ver `docs/ideas/dmz-it.md`.
- Fabricante por MAC, deducción de zonas y dibujo del mapa. `links` ya contiene los datos para dibujarlo.

## Preguntas abiertas

Ninguna.
