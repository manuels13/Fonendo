# Manual de usuario

Fonendo lee una captura de tráfico de una red industrial y dice qué equipos hay, qué problemas se ven y cómo frenarlos. Este manual va desde la instalación hasta la lectura de los resultados.

- [Antes de empezar](#antes-de-empezar)
- [Instalación](#instalación)
- [Tu primera auditoría](#tu-primera-auditoría)
- [Declarar tu red](#declarar-tu-red)
- [Cómo leer un hallazgo](#cómo-leer-un-hallazgo)
- [Qué hacer con cada regla](#qué-hacer-con-cada-regla)
- [Buscar vulnerabilidades conocidas](#buscar-vulnerabilidades-conocidas)
- [Explicaciones con Gemini](#explicaciones-con-gemini)
- [Errores y avisos frecuentes](#errores-y-avisos-frecuentes)
- [Referencia de los comandos](#referencia-de-los-comandos)
- [Límites](#límites)

## Antes de empezar

- **Fonendo no toca la red.** Solo lee ficheros `.pcap` o `.pcapng` que ya tengas. La captura la haces tú con otra herramienta, como Wireshark, desde un puerto espejo o un TAP.
- **Captura solo redes para las que tengas permiso.** Una captura puede contener contraseñas, nombres y órdenes de la planta.
- **Trata los resultados como la captura.** Los JSON llevan direcciones IP, MAC y nombres de equipos.
- **Lo que no está en la captura no se ve.** Cuanto más tiempo cubra y mejor situado esté el punto de captura, más completa será la auditoría.

## Instalación

Hace falta Python 3.11 o superior y Wireshark 4.x, que incluye `tshark`. Está probado en Windows 11.

```powershell
git clone https://github.com/manuels13/fonendo.git
cd fonendo
python -m venv .venv
.venv\Scripts\pip install -e .
.venv\Scripts\fonendo --help
```

Los ejemplos escriben `fonendo` a secas. Para que funcione así, activa antes el entorno en cada ventana nueva:

```powershell
.venv\Scripts\Activate.ps1
```

`tshark` se busca en `--tshark`, en la variable `FONENDO_TSHARK`, en el PATH y en `C:\Program Files\Wireshark`.

## Tu primera auditoría

Los ejemplos usan una captura pública de 118 paquetes: descarga [`MODBUS-TestDataPart1.pcap`](https://github.com/ITI/ICS-Security-Tools/blob/master/pcaps/openics/MODBUS-TestDataPart1.pcap) y guárdala como `planta.pcap`.

Son cuatro pasos. Cada uno lee lo que escribió el anterior:

| Paso | Comando | Pregunta que responde |
|---|---|---|
| 1 | `ingest` | ¿Qué contiene la captura? |
| 2 | `inventory` | ¿Qué equipos hay y qué hacen? |
| 3 | `detect` | ¿Qué merece revisión? |
| 4 | `explain` | ¿Qué significa y cómo se frena? |

```powershell
fonendo ingest planta.pcap --out captura.json
fonendo inventory captura.json --out inventario.json
fonendo detect captura.json inventario.json --out hallazgos.json
fonendo explain hallazgos.json inventario.json --out explicado.json
```

Cada comando resume lo que ha encontrado. El tercero, por ejemplo:

```text
Correcto, con avisos: 8 hallazgos (2 altos, 2 medios, 3 bajos, 1 informativo)
  sin comprobar: rogue_master, unauthorized_write (no se declararon los maestros autorizados)
  sin comprobar: host_sweep (la captura no recoge ARP ni pings)
  ...
  aviso: tráfico Modbus sin interpretar en los streams TCP: 4, 5
Guardado en hallazgos.json
```

- **«Correcto» habla del programa, no de la red.** Significa que ha terminado bien, no que la red sea segura.
- **Lee siempre las líneas `sin comprobar` y `aviso`.** Cero hallazgos con diez reglas sin comprobar no es una buena noticia.

Los resultados son ficheros JSON: ábrelos con un editor como VS Code o con el navegador. Sin `--out`, salen por pantalla.

## Declarar tu red

El tráfico no dice qué maestros están autorizados ni qué subred es de oficina o de planta. Si no lo declaras, hay reglas que no se pueden aplicar.

**1. Pide un borrador con lo observado:**

```powershell
fonendo inventory captura.json --draft-assets activos.toml
```

**2. Edítalo.** Todo viene comentado: quita la almohadilla (`#`) solo de lo que puedas confirmar con la gente de la planta. Que un maestro aparezca en la captura no significa que esté autorizado.

```toml
[zonas]
OT = ["10.0.0.0/24"]

[maestros]
autorizados = ["10.0.0.9"]
```

**3. Repite el inventario con ese fichero, y después los pasos 3 y 4:**

```powershell
fonendo inventory captura.json --assets activos.toml --out inventario.json
fonendo detect captura.json inventario.json --out hallazgos.json
```

Con la captura de ejemplo aparece un hallazgo alto nuevo, `rogue_master`: `10.0.0.57` da órdenes y no está en la lista.

| Sección | Qué declara | Para qué sirve |
|---|---|---|
| `[zonas]` | subredes de `IT`, `DMZ`, `OT` u otros nombres | ver qué cruza de una zona a otra |
| `[maestros]` | `autorizados`: IP que pueden dar órdenes | `rogue_master` y `unauthorized_write` |
| `[ingenieria]` | `estaciones`: equipos desde los que se programan los PLC | rebajar o no señalar lo que es normal en ellos |
| `[[activos]]` | `ip`, `nombre`, `sistema` y `cpe` de un equipo; un bloque por equipo | poner nombres y buscar vulnerabilidades |

Una lista vacía también dice algo: `autorizados = []` significa que ningún maestro lo está. No subas `activos.toml` a un repositorio público.

## Cómo leer un hallazgo

Este es el primero de la captura de ejemplo, resumido:

```json
{
  "id": "H001",
  "rule": "device_restart",
  "severity": "high",
  "status": "confirmed",
  "techniques": [{"id": "T0816", "name": "Device Restart/Shutdown"}],
  "source_ip": "10.0.0.57",
  "target_ips": ["10.0.0.3"],
  "count": 3,
  "evidence": [15, 17, 20]
}
```

Se lee así: `10.0.0.57` ha ordenado tres veces a `10.0.0.3` que reinicie sus comunicaciones.

| Campo | Qué dice |
|---|---|
| `rule` | la regla que ha saltado; están todas [más abajo](#qué-hacer-con-cada-regla) |
| `severity` | la gravedad: `high`, `medium`, `low` o `info` |
| `status` | `confirmed`: el hecho es seguro. `unconfirmed`: falta información para saber si es indebido |
| `source_ip`, `target_ips` | quién lo hace y sobre quién |
| `count` | cuántos hay, según la regla: órdenes, conexiones, direcciones… En `mac_change`, por ejemplo, son las MAC distintas |
| `evidence` | números de los paquetes que lo prueban |
| `measures` | qué lo frena; solo en la salida de `explain` |

**Compruébalo tú.** Abre la captura en Wireshark y escribe los números de `evidence` en el filtro:

```text
frame.number in {15, 17, 20}
```

**Un hallazgo no es un ataque.** Dice que algo ha ocurrido y merece revisión. Una parada programada, una prueba o un equipo recién cambiado producen los mismos hallazgos. Pregunta en la planta antes de sacar conclusiones y no toques un equipo en marcha para comprobarlo.

Un orden que funciona: primero los `high` confirmados, después los `medium`, y luego las reglas sin comprobar que puedas resolver declarando tu red.

## Qué hacer con cada regla

La gravedad es la habitual: algunas reglas la suben o la bajan según el caso, por ejemplo si el equipo rechazó las órdenes.

### Quién manda

| Regla | Gravedad | Qué se ha visto | Qué mirar primero |
|---|---|---|---|
| `rogue_master` | alta | un equipo que no está autorizado envía peticiones Modbus | si falta en `activos.toml` o nadie lo conoce |
| `unauthorized_write` | alta | ese equipo, además, escribe | qué cambió, en `writes` de `hallazgos.json` |
| `masters_not_declared` | informativa | hay maestros, pero no has dicho cuáles valen | declara `[maestros]` y repite |
| `multiple_writers` | baja o media | varios equipos escriben en el mismo esclavo | si uno es el maestro de respaldo |
| `slave_as_master` | media | un equipo que recibe órdenes también las da | si es una pasarela o un PLC que coordina a otros |

### Qué se ordena

| Regla | Gravedad | Qué se ha visto | Qué mirar primero |
|---|---|---|---|
| `device_restart` | alta | la orden de reiniciar las comunicaciones | si había mantenimiento a esa hora |
| `listen_only` | alta | la orden que hace que un equipo deje de responder | si el equipo sigue contestando |
| `repeated_writes` | media | muchas escrituras seguidas en el mismo punto | si es un ciclo normal del proceso |
| `request_flood` | media | muchas peticiones por segundo a un esclavo | la configuración del maestro |
| `syn_flood` | media | muchas conexiones sin respuesta al mismo puerto | si el equipo de destino está caído |

### Quién explora

| Regla | Gravedad | Qué se ha visto | Qué mirar primero |
|---|---|---|---|
| `device_identification` | baja | se pregunta a un equipo qué es | si es una herramienta de inventario |
| `address_sweep` | media | se leen muchos rangos una sola vez | si es un equipo nuevo o mal configurado |
| `function_scan` | media | se prueban muchas funciones que el equipo no admite | qué programa lo hace |
| `port_scan` | media | se prueban muchos puertos sin conseguir datos | si hay un escáner autorizado |
| `unit_id_sweep` | media | se pregunta a muchos esclavos una sola vez | si alguien busca equipos tras una pasarela |
| `host_sweep` | media | se pregunta por muchas direcciones que no contestan | si es una herramienta de gestión de red |

### Quién suplanta

| Regla | Gravedad | Qué se ha visto | Qué mirar primero |
|---|---|---|---|
| `mac_change` | media | una IP usa varias MAC | si se cambió el equipo o hay alta disponibilidad |
| `shared_mac` | baja | varias IP usan la misma MAC | si es un equipo con varias IP o un router |
| `forged_addresses` | media | muchas IP que nunca contestan, tras una sola MAC | el puerto del switch; la MAC puede ser copiada |
| `unsolicited_response` | baja | una respuesta que nadie había pedido | si la captura perdió paquetes |
| `transaction_id_jump` | baja | la cuenta de mensajes de una conexión retrocede | si el maestro se reinició |

### Quién entra

| Regla | Gravedad | Qué se ha visto | Qué mirar primero |
|---|---|---|---|
| `control_from_other_subnet` | media; baja si la subred se ha supuesto | un protocolo industrial llega desde otra subred | si las subredes son correctas en `[zonas]` |
| `remote_access_to_supervisory` | media | acceso remoto a un equipo que controla la planta | quién era y si estaba previsto |
| `remote_access_to_control_device` | media | acceso remoto a un PLC | lo mismo, y si ese servicio hace falta |
| `unexpected_control_client` | alta | una cámara, impresora o teléfono usa un protocolo industrial | qué es ese equipo en realidad |
| `cross_zone_control` | media; alta desde IT | un protocolo industrial cruza de zona | la regla del cortafuegos que lo permite |
| `it_ot_direct` | alta | tráfico directo entre oficina y planta | por qué no pasa por la DMZ |

### Qué va sin proteger

| Regla | Gravedad | Qué se ha visto | Qué mirar primero |
|---|---|---|---|
| `cleartext_control` | baja | un protocolo industrial sin cifrar | es lo normal en estas redes: segmenta |
| `cleartext_login` | media | contraseñas en claro, por Telnet o FTP | si se puede usar SSH o SFTP, y cambia la contraseña |
| `old_tls` | media | un servidor acepta una versión antigua de TLS | si el fabricante tiene una actualización |
| `malformed_modbus` | media | datos que no cumplen el formato de Modbus | qué programa los envía |
| `incomplete_audit` | baja | conexiones Modbus que no se han podido leer | repite la captura: pudo haber órdenes que no se ven |

## Buscar vulnerabilidades conocidas

Con `--cve`, Fonendo busca los CVE de los equipos cuyo modelo y versión exactos hayas declarado. No los deduce del tráfico.

**1.** Mira la versión del firmware en el propio equipo o en su documentación.

**2.** Busca su nombre CPE en [NVD](https://nvd.nist.gov) y añádelo a `activos.toml`. La versión es obligatoria: sin ella saldrían los CVE de todas.

```toml
[[activos]]
ip = "10.0.0.3"
nombre = "PLC bombeo"
cpe = "cpe:2.3:o:schneider-electric:modicon_m340_firmware:2.7"
```

**3.** Repite `inventory` y `detect`, y después:

```powershell
fonendo explain hallazgos.json inventario.json --cve --out explicado.json
```

Tarda unos 12 segundos por modelo. En `vulnerabilities` salen primero los CVE que más urgen:

| Campo | Qué dice |
|---|---|
| `in_kev` | `true`: ya se ha explotado, según CISA. Empieza por estos |
| `epss` | probabilidad de que se explote en los próximos 30 días, de 0 a 1 |
| `cvss` | la gravedad técnica |
| `version_confirmed` | `false`: NVD no dice a qué versiones afecta. Pregunta al fabricante |

Si `cves` es `null`, no se pudo preguntar. Si es `[]`, NVD no conoce ninguno, que no es lo mismo que estar a salvo.

## Explicaciones con Gemini

Con `--llm`, un modelo de Google redacta cada hallazgo en lenguaje llano: qué se ha visto, qué podría pasar, qué causas normales descartar y cómo aplicar las medidas. Es opcional: lo demás funciona sin él.

**1. Mira antes lo que se enviaría.** Este comando no se conecta a nada:

```powershell
fonendo explain hallazgos.json inventario.json --llm --dry-run --out peticiones.json
```

No se envían direcciones, nombres, valores escritos ni lo que declaran los equipos: van como `equipo-1`, `equipo-2`… Sí se envía qué regla ha saltado, cuántas veces y qué tipo de equipos son.

**2. Pon tu clave.** Se crea en [Google AI Studio](https://aistudio.google.com). Escríbela solo cuando la pida, y desaparecerá al cerrar la ventana:

```powershell
$env:GEMINI_API_KEY = Read-Host "Clave"
```

**3. Pide las explicaciones:**

```powershell
fonendo explain hallazgos.json inventario.json --llm --out explicado.json
```

Tarda varios minutos y no muestra nada hasta el final. Gasta una petición por hallazgo, o dos si la primera respuesta no vale, y la capa gratuita admite unas 20 al día: con más hallazgos, algunos se quedarán sin explicación.

- **Usa la capa gratuita solo con capturas públicas o sintéticas.** Google puede usar lo que recibe en ella para mejorar sus productos.
- **Contrasta siempre lo que dice.** Fonendo rechaza las respuestas que citan datos que no se le dieron, pero no detecta un razonamiento equivocado.
- **No compartas la clave** ni la guardes en un fichero del proyecto. Si se te escapa, bórrala en AI Studio y crea otra.

## Errores y avisos frecuentes

| Mensaje | Qué hacer |
|---|---|
| `no se encuentra tshark` | instala Wireshark o indica la ruta con `--tshark` |
| `no es una captura de red o no guarda la hora` | comprueba que Wireshark abre el fichero |
| `no es una salida válida de 'fonendo …'` | has cambiado el orden de los ficheros, o falta un paso anterior |
| `vienen de capturas distintas` | repite todos los pasos con la misma captura |
| `faltan datos en …: vuelve a generarlos` | el JSON está dañado o editado: repite el paso que lo crea |
| `no se puede escribir en …` | la carpeta de `--out` no existe |
| `tráfico Modbus sin interpretar en los streams TCP: 4, 5` | esas conexiones no se pudieron leer. Míralas en Wireshark con `tcp.stream == 4` |
| `falta la clave en la variable GEMINI_API_KEY` | ponla en la misma ventana en la que lanzas el comando |
| `error 400 (API_KEY_INVALID)` | la clave está incompleta o borrada: cópiala otra vez con el botón de AI Studio |
| `error 429 (too_many_requests)` | has agotado la cuota: el aviso dice cuánto falta para que se renueve |
| `error 503 (service_unavailable)` | el modelo está saturado. Prueba más tarde o elige otro con `--model` |
| `hallazgos sin explicación: …` | los hallazgos y sus medidas están bien; solo falta el texto del modelo |

Si Modbus usa otro puerto en tu planta, indícalo en el primer paso: `fonendo ingest planta.pcap --modbus-port 5020 --out captura.json`.

## Referencia de los comandos

Todos admiten `--help` y `--out FICHERO`.

| Comando | Opciones |
|---|---|
| `ingest CAPTURA` | `--tshark RUTA`, `--modbus-port PUERTO` (se puede repetir) |
| `inventory CAPTURA.json` | `--assets activos.toml`, `--draft-assets FICHERO` |
| `detect CAPTURA.json INVENTARIO.json` | |
| `explain HALLAZGOS.json INVENTARIO.json` | `--cve`, `--llm`, `--dry-run`, `--model MODELO` |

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

## Límites

- Solo se interpretan las órdenes de Modbus/TCP. De S7, EtherNet/IP, DNP3, IEC 104 y otros se detecta su presencia.
- No se ve Profinet ni otros protocolos sin IP, salvo ARP.
- Los barridos con ARP solo se ven si la captura recibe la difusión de esa subred. La detección de barridos con ping solo se ha probado con tráfico sintético.
- Los umbrales de `detect` se ajustaron con pocas instalaciones: en otra red pueden sobrar o faltar avisos. Cada hallazgo indica el umbral aplicado.
- El reconocimiento de cámaras, impresoras y teléfonos solo se ha probado con tráfico sintético.
- La identidad y el sistema de un equipo son lo que él declara: pueden ser falsos.
- Que no se vea tráfico entre IT y OT no demuestra que estén separadas: depende de dónde se capturó.
