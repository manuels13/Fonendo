# Spec: datos de red — cambio sobre `ingesta`, `inventario` y `deteccion`

Estado: implementada el 2026-12-28.

## Objetivo

Ver tres cosas que hoy se escapan:

1. Quién barre la red con ARP o ping para saber qué equipos hay.
2. Quién inunda la red con paquetes de IP inventadas.
3. Qué equipos del inventario no existen, porque su IP es una de esas.

## Situación actual

`ingest` solo guarda conversaciones TCP y UDP. Descarta ARP, ICMP y los paquetes IP sin transporte, y no avisa.

- Barridos con ping de Cyber4OT: se detectan 0 de 10. En la misma subred, Nmap los hace con ARP.
- `macof` en Cyber4OT: en una captura hay más de 24 000 IP inventadas con la MAC de un PLC. El JSON recoge 3 IP.
- Inundación SYN de Coímbra: el inventario lista 11 306 equipos. Solo existen 4.

## Lo medido

166 capturas para las IP inventadas (se saltaron las de más de 25 MB) y todas las guardadas para ARP e ICMP.

| Señal | Con ataque | Sin ataque |
|---|---|---|
| IP de su subred por las que pregunta un equipo con ARP en 10 min | 127 en ocho barridos de Cyber4OT; 24 en los dos más lentos; 30 en el incidente de CybICS | 19 como máximo |
| De ellas, las que nunca envían nada en la captura | 116 o más en los ocho; 22 y 23 en los lentos; 27 en CybICS | 4 como máximo |
| Destinos de ping de un equipo en 10 min | sin capturas para medirlo | 4 como máximo |
| IP mudas nuevas de una MAC en 10 s | 2000 o más, en 16 capturas | 1 como máximo |

**IP muda:** envía paquetes a equipos concretos, pero nunca envía nada después de recibir algo. Quien inventa una IP no recibe lo que le envían, así que no puede contestarlo. No cuentan los paquetes de difusión ni de multidifusión, que nadie contesta.

Dos trampas vistas en los datos:

- **La MAC también se falsifica.** `macof` usa la del PLC atacado. El hallazgo no puede acusar al dueño de la MAC.
- **Una víctima parece barrer la red.** Durante `macof`, un equipo legítimo pregunta por cientos de IP inventadas. Todas están fuera de su subred: solo cuentan las de dentro.

## Comportamiento nuevo

### `ingest`, esquema 6

Tres listas nuevas. Lo que ya existe no cambia.

| Lista | Una entrada por | Campos |
|---|---|---|
| `arp` | MAC e IP de origen, IP buscada, y pregunta o respuesta | `src_mac`, `src_ip`, `dst_ip`, `is_request`, `packets`, `first_frame`, `first_time`, `last_time` |
| `icmp` | IP de origen y destino, tipo y código | `src_ip`, `dst_ip`, `type`, `code`, `packets`, `first_frame`, `first_time`, `last_time` |
| `senders` | MAC que envía paquetes IPv4 | `mac`, `first_frame`, `packets`, `ips`, `silent_ips`, `silent_peak`, `silent_frames` |

- En `senders`, `ips` son las IP que mantienen un diálogo. De las mudas solo se guarda cuántas son (`silent_ips`), el máximo de nuevas en 10 s (`silent_peak`) y los primeros 10 frames: pueden ser más de 100 000.
- `senders` cuenta todos los paquetes IPv4, también los que no llevan TCP ni UDP.
- La cabecera que cita un error ICMP no es tráfico nuevo y no cuenta.
- Los campos se piden en la lectura que ya existe. No se añade otra pasada de `tshark`.

### `inventory`, esquema 2

- `forged_addresses`: las MAC con `silent_peak` de 100 o más, con `silent_ips`, `silent_peak`, los frames y las IP que dialogan con esa MAC (`ips`).
- Una IP muda vista solo con esas MAC, y que no envía más de un paquete en ninguna conversación, sale de `hosts`, `links` y `shared_macs`. Un aviso en `meta` dice cuántas se han apartado.
- También sale un destino que nunca envía nada y al que solo llama una vez una de esas IP: `macof` inventa los dos extremos.
- Si la IP está declarada en `activos.toml`, no se aparta.
- Las IP vistas solo en ARP o ICMP no se añaden a `hosts`.

### `detect`, dos reglas nuevas (32 en total)

| Regla | Salta cuando | Gravedad | Técnica |
|---|---|---|---|
| `host_sweep` | en 10 min, un equipo pregunta por 10 o más IP que nunca dan señales de vida, con ARP dentro de su subred o con ping | `medium`; `low`, `unconfirmed` si el origen está autorizado | T0846 |
| `forged_addresses` | una MAC aparece en `forged_addresses` del inventario | `medium`, `unconfirmed` | — |

- `host_sweep` solo cuenta las IP que no envían nada en toda la captura. Un router pregunta cada pocos minutos por todos sus equipos; quien explora, sobre todo por IP sin dueño. `details` guarda también el total en `asked`.
- `forged_addresses` no rellena `source_ip`. `details` lleva la MAC, las IP que dialogan con ella, el máximo en 10 s y el umbral, y el texto de la spec y del README explica que la MAC puede estar copiada.
- Como en `port_scan`, los pings a Internet desde una IP privada no cuentan.
- La subred es la declarada en `activos.toml` o, si no la hay, la supuesta (/24).

## Criterios de éxito

1. Los 10 barridos con ping de Cyber4OT y el incidente de CybICS dan `host_sweep`, con el atacante como origen.
2. Ninguna captura normal da `host_sweep` ni `forged_addresses`.
3. Las 14 capturas de Cyber4OT con tramas falsas (082 a 093, 095 y 096) y las de Coímbra `syn` y `ping` dan `forged_addresses`. Ninguna acusa al PLC ni a 192.168.127.31.
4. El inventario de `syn` pasa de 11 306 equipos a los 4 reales.
5. Un router con muchas IP que sí conversan no da `forged_addresses` ni pierde equipos del inventario.
6. En las capturas sin IP inventadas, los hallazgos y equipos actuales no cambian.
7. `ingest` tarda como mucho un 15 % más, y 100 000 paquetes siguen por debajo de 60 s.
8. Un JSON de un esquema anterior se rechaza con el mensaje de siempre.

Resultado, con 171 capturas pasadas por la versión anterior y por esta: se cumplen los ocho. `host_sweep` sale en las 11 con barrido y `forged_addresses` en las 16 con IP inventadas, y ninguna de las dos en el resto. En 170 no cambian ni los equipos ni los demás hallazgos; la otra es `syn`. `ingest` gasta la misma CPU que antes en `syn` y lee 133 070 paquetes en 17 s.

Estos exámenes no son a ciegas: los umbrales salen de las mismas capturas. Hará falta otro con capturas nuevas.

## Límites conocidos

- Un maestro que llame a 10 equipos apagados puede hacer saltar `host_sweep`; declararlo lo baja a `low`.
- Si alguien explora la subred desde fuera, quien pregunta con ARP es el router, y `host_sweep` lo señala a él.
- Un barrido de una subred casi llena, con menos de 10 IP libres, no se ve.
- El barrido por ping no se ha podido medir con un ataque real. Usa el mismo umbral que ARP por prudencia.
- Las preguntas ARP solo se ven si la captura recibe la difusión de esa subred.
- Si la captura solo recoge un sentido del tráfico, ninguna IP parece dialogar. Detrás de un router, eso podría dar una falsa alarma, aunque los equipos que envían más de un paquete siguen en el inventario.
- Si el atacante repite un grupo pequeño de IP inventadas y la víctima les contesta, parecen dialogar y no se ven. `syn_flood` sí señala ese ataque.
- Entre decenas de miles de IP al azar, alguna sale primero como destino y después como origen, y parece dialogar. En 4 de las 16 capturas hay entre una y tres así en `ips`.
- Una inundación lenta, de menos de 100 IP nuevas en 10 s, no se ve.
- Solo IPv4: IPv6 usa ICMPv6 en lugar de ARP.

## Límites de actuación

Los de las tres specs originales. En especial: no enviar paquetes, no añadir dependencias y no decir que un ataque ha ocurrido.

## Fuera de alcance

- Suplantación por ARP: `mac_change` ya señala la captura `mitm` de Coímbra. Con la lista `arp` se podría afinar más adelante.
- Saturación con pings desde una sola IP: solo hay una captura, y sus IP son inventadas.
- Añadir al inventario equipos que solo se ven en ARP.
- ICMPv6.

## Preguntas abiertas

Ninguna.
