# Fonendo

Auditoría pasiva de redes industriales (ICS/OT) a partir de capturas de tráfico. Proyecto de portfolio en desarrollo.

Solo lee ficheros: no envía paquetes, no captura en vivo y no resuelve nombres.

## Estado

| Módulo | Estado |
|---|---|
| `ingesta`: captura → JSON (Modbus/TCP, conversaciones, TLS) | hecho |
| `inventario`: qué equipos hay, qué hacen y con quién hablan | hecho |
| `deteccion`: reglas que buscan problemas | hecho |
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

`tshark` se busca en `--tshark`, en la variable `FONENDO_TSHARK`, en el PATH y en `C:\Program Files\Wireshark`.

## Uso

```powershell
.venv\Scripts\fonendo ingest captura.pcap --out captura.json
.venv\Scripts\fonendo inventory captura.json --out inventario.json
.venv\Scripts\fonendo detect captura.json inventario.json --out hallazgos.json
.venv\Scripts\fonendo explain hallazgos.json inventario.json --out explicado.json
```

Al terminar, cada comando resume el resultado y sus avisos. "Correcto" significa que el programa ha funcionado, no que la red sea segura.

### `ingest`

Convierte la captura en JSON. Con `--modbus-port 5020` interpreta también ese puerto como Modbus.

- `meta`: fichero, SHA-256, versión de tshark, número de paquetes, duración y avisos.
- `conversations`: un registro por conexión TCP o UDP, con los protocolos detectados, las MAC y los bytes en cada sentido.
- `modbus`: un registro por mensaje, con el nombre de la función y el frame de la petición a la que responde.
- `tls`: mensajes de handshake en claro, ChangeCipherSpec y alertas.
- `systems`: sistema que cada equipo declara en NTLM, SMB o LLDP.
- `arp` e `icmp`: quién pregunta por quién, y los pings.
- `senders`: qué IP usa cada MAC y cuántas de ellas nunca contestan.

Un campo que no aparece en la captura vale `null`.

Revisa siempre `meta.warnings`: avisa de paquetes cortados o mal formados y de conexiones con tráfico Modbus que `tshark` no pudo interpretar.

### `inventory`

Trabaja sobre el JSON anterior, sin volver a leer la captura.

- `hosts`: cada equipo con sus papeles (maestro, esclavo, cliente, servidor) y etiquetas como `control_device` o `supervisory`. Cada etiqueta lleva su prueba, con el número de frame para localizarla en Wireshark.
- `links`: quién habla con quién, por qué servicio, si va cifrado y si cruza de subred o de zona.
- `tls`: versión negociada y estado del handshake.
- `observations`: accesos remotos al equipo que controla la planta, cámaras o impresoras que envían órdenes, y cruces de zona.
- `other_systems`: equipos que se anuncian pero no conversan, como los switches.
- `forged_addresses`: MAC tras las que aparecen cientos de IP que nunca contestan. Esas IP parecen inventadas y no se cuentan como equipos.

Ante la duda, un equipo queda sin clasificar. Una observación describe lo que se ve; no dice si es indebido.

### `detect`

Aplica 32 reglas fijas a los dos JSON anteriores. No usa ningún modelo de lenguaje: la misma entrada da siempre la misma salida.

- `findings`: los hallazgos, de mayor a menor gravedad (`high`, `medium`, `low`, `info`). Cada uno lleva los frames que lo prueban y, si corresponde, su técnica de MITRE ATT&CK for ICS.
- `writes`: todas las escrituras Modbus, agrupadas: quién escribe, dónde, cuántas veces y si está autorizado.
- `coverage`: qué reglas no se pudieron comprobar, y por qué.

| Grupo | Qué busca |
|---|---|
| Quién manda | maestros y escrituras no autorizados, varios equipos que escriben en el mismo sitio, esclavos que dan órdenes |
| Qué se ordena | reinicios, órdenes de dejar de responder, escrituras repetidas, exceso de peticiones o de conexiones |
| Quién explora | barridos de la red con ARP o ping, escaneos de puertos, barridos de direcciones, de unit id y de funciones, preguntas de identificación |
| Quién suplanta | IP que cambian de MAC o la comparten, avalanchas de IP inventadas, respuestas sin petición, saltos de secuencia |
| Quién entra | accesos remotos, cruces de subred y de zona, tráfico directo entre IT y OT |
| Qué va sin proteger | protocolos industriales y contraseñas en claro, TLS antiguo, mensajes que no cumplen el formato de Modbus, tráfico que no se pudo leer |

Un hallazgo dice que algo ha ocurrido y merece revisión, no que haya un ataque. Con `status: unconfirmed` falta información para saber si es indebido. Sin maestros ni zonas declarados, las reglas que dependen de ellos no se aplican.

`forged_addresses` da la MAC desde la que salen las IP inventadas, pero no acusa a su dueño: herramientas como `macof` copian la MAC de otro equipo, por ejemplo la del PLC atacado.

### `explain`

Añade a cada hallazgo qué significa en MITRE ATT&CK for ICS y cómo frenarlo.

- `findings`: los de `detect`, con el nombre y el enlace de su técnica y las medidas que la frenan. `source` dice si cada medida la propone ATT&CK o la añade Fonendo.
- `measures`: la descripción de cada medida y los controles de IEC 62443 y NIST SP 800-53 que la piden.
- `vulnerabilities`: con `--cve`, los CVE de los equipos cuyo modelo y versión declaraste con `cpe`. Primero los que ya se han explotado, según el catálogo KEV de CISA, y después los más probables según EPSS. Con `version_confirmed: false`, NVD no dice a qué versiones afecta: compruébalo con el fabricante.

Sin `--cve` ni `--llm` no se conecta a Internet. Con `--cve` pregunta a NVD, la base de vulnerabilidades del Gobierno de EE. UU.: solo le envía el `cpe`, nunca direcciones ni nombres. Después envía los números de los CVE a FIRST, que publica [EPSS](https://www.first.org/epss), y descarga el catálogo de CISA. Las respuestas se guardan un día en tu carpeta de usuario.

Con `--llm`, Gemini explica cada hallazgo: qué se ha visto, qué podría pasar, qué causas normales conviene descartar y qué medidas aplicar. `explanation` lleva el modelo que la escribió. Fonendo rechaza las respuestas que citan medidas, CVE, normas o direcciones que no se le dieron, pero no puede detectar un razonamiento equivocado: **contrástalas siempre con los datos del hallazgo**.

Hace falta una clave de [Google AI Studio](https://aistudio.google.com). En PowerShell, así no queda en el historial:

```powershell
$env:GEMINI_API_KEY = Read-Host "Clave"
.venv\Scripts\fonendo explain hallazgos.json inventario.json --llm --out explicado.json
```

**Usa la capa gratuita solo con capturas públicas o sintéticas:** Google puede usar lo que recibe para mejorar sus productos.

Con `--llm --dry-run` escribe las peticiones que se harían al modelo, sin enviarlas. Los equipos van como `equipo-1`, `equipo-2`…: no se envían direcciones, nombres, valores escritos ni lo que declaran los equipos.

**Que no salgan CVE no significa que un equipo sea seguro.** NVD ya no indica a qué productos afectan todos los CVE.

This product uses the NVD API but is not endorsed or certified by the NVD.

### Zonas y equipos conocidos

Qué es IT, DMZ u OT y qué maestros están autorizados no se puede saber por el tráfico: se declara en `activos.toml`. El programa prepara un borrador con lo observado, todo comentado:

```powershell
.venv\Scripts\fonendo inventory captura.json --draft-assets activos.toml
.venv\Scripts\fonendo inventory captura.json --assets activos.toml --out inventario.json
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
cpe = "cpe:2.3:o:schneider-electric:modicon_m340_firmware:2.7"
```

`cpe` es opcional: dice el modelo y la versión exactos del equipo, con el nombre que les da [NVD](https://nvd.nist.gov).

## Límites

- Solo se interpretan las órdenes de Modbus/TCP. De S7, EtherNet/IP, DNP3, IEC 104 y otros se detecta su presencia.
- No se ve Profinet ni otros protocolos sin IP, salvo ARP.
- Los barridos con ARP solo se ven si la captura recibe la difusión de esa subred. La detección de barridos con ping solo se ha probado con tráfico sintético.
- Los umbrales de `detect` se ajustaron con pocas instalaciones: en otra red pueden sobrar o faltar avisos. Cada hallazgo indica el umbral aplicado.
- El reconocimiento de cámaras, impresoras y teléfonos solo se ha probado con tráfico sintético.
- La identidad y el sistema de un equipo son lo que él declara: pueden ser falsos.
- Que no se vea tráfico entre IT y OT no demuestra que estén separadas: depende de dónde se capturó.

## Pruebas

```powershell
.venv\Scripts\pytest
.venv\Scripts\ruff check .
```

Sin `tshark` instalado, las pruebas de integración se saltan. Las capturas de prueba son sintéticas. No subas al repositorio capturas reales, sus resultados ni tu `activos.toml`.

## Licencia

[MIT](LICENSE). `src/fonendo/knowledge/attack.json` procede de MITRE ATT&CK® y tiene [su propia licencia](src/fonendo/knowledge/ATTACK-LICENSE.txt): © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
