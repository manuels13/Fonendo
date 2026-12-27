# icsagent

Auditoría pasiva de redes industriales (ICS/OT) a partir de capturas de tráfico. Proyecto de portfolio en desarrollo.

Solo lee ficheros: no envía paquetes, no captura en vivo y no resuelve nombres.

## Estado

| Módulo | Estado |
|---|---|
| `ingesta`: captura → JSON (Modbus/TCP, conversaciones, TLS) | hecho |
| `inventario`: qué equipos hay, qué hacen y con quién hablan | hecho |
| `deteccion`: reglas que buscan problemas | pendiente |
| `conocimiento`: MITRE ATT&CK for ICS, NIST 800-82 y CVE, con un LLM que explica | pendiente |
| `informe`: resumen ejecutivo, detalle técnico y lista para el operador | pendiente |
| `analista`: preguntas sobre la captura | pendiente |

El diseño está en [`spec/`](spec/capability-map.md).

## Instalación

Requiere Python 3.11 o superior y Wireshark 4.x, que incluye `tshark`.

```powershell
python -m venv .venv
.venv\Scripts\pip install -e ".[dev]"
```

`tshark` se busca en `--tshark`, en la variable `ICSAGENT_TSHARK`, en el PATH y en `C:\Program Files\Wireshark`.

## Uso

```powershell
.venv\Scripts\icsagent ingest captura.pcap --out captura.json
.venv\Scripts\icsagent inventory captura.json --out inventario.json
```

Al terminar, cada comando resume el resultado y sus avisos. "Correcto" significa que el programa ha funcionado, no que la red sea segura.

### `ingest`

Convierte la captura en JSON. Con `--modbus-port 5020` interpreta también ese puerto como Modbus.

- `meta`: fichero, SHA-256, versión de tshark, número de paquetes, duración y avisos.
- `conversations`: un registro por conexión TCP o UDP, con los protocolos detectados, las MAC y los bytes en cada sentido.
- `modbus`: un registro por mensaje, con el nombre de la función y el frame de la petición a la que responde.
- `tls`: mensajes de handshake en claro, ChangeCipherSpec y alertas.
- `systems`: sistema que cada equipo declara en NTLM, SMB o LLDP.

Un campo que no aparece en la captura vale `null`.

Revisa siempre `meta.warnings`: avisa de paquetes cortados o mal formados y de conexiones con tráfico Modbus que `tshark` no pudo interpretar.

### `inventory`

Trabaja sobre el JSON anterior, sin volver a leer la captura.

- `hosts`: cada equipo con sus papeles (maestro, esclavo, cliente, servidor) y etiquetas como `control_device` o `supervisory`. Cada etiqueta lleva su prueba, con el número de frame para localizarla en Wireshark.
- `links`: quién habla con quién, por qué servicio, si va cifrado y si cruza de subred o de zona.
- `tls`: versión negociada y estado del handshake.
- `observations`: accesos remotos al equipo que controla la planta, cámaras o impresoras que envían órdenes, y cruces de zona.
- `other_systems`: equipos que se anuncian pero no conversan, como los switches.

Ante la duda, un equipo queda sin clasificar. Una observación describe lo que se ve; no dice si es indebido.

### Zonas y equipos conocidos

Qué es IT, DMZ u OT y qué maestros están autorizados no se puede saber por el tráfico: se declara en `activos.toml`. El programa prepara un borrador con lo observado, todo comentado:

```powershell
.venv\Scripts\icsagent inventory captura.json --draft-assets activos.toml
.venv\Scripts\icsagent inventory captura.json --assets activos.toml --out inventario.json
```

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
```

## Límites

- Solo se interpretan las órdenes de Modbus/TCP. De S7, EtherNet/IP, DNP3, IEC 104 y otros se detecta su presencia.
- No se ve Profinet ni otros protocolos sin IP.
- La identidad y el sistema de un equipo son lo que él declara: pueden ser falsos.
- Que no se vea tráfico entre IT y OT no demuestra que estén separadas: depende de dónde se capturó.

## Pruebas

```powershell
.venv\Scripts\pytest
.venv\Scripts\ruff check .
```

Sin `tshark` instalado, las pruebas de integración se saltan. Las capturas de prueba son sintéticas. No subas al repositorio capturas reales ni tu `activos.toml`.
