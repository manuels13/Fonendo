# Fonendo

Auditoría pasiva de redes industriales (ICS/OT) a partir de capturas de tráfico. Proyecto de portfolio en desarrollo.

Solo lee ficheros: no envía paquetes, no captura en vivo y no resuelve nombres.

## Estado

| Módulo | Estado |
|---|---|
| `ingesta`: captura → JSON (Modbus/TCP, conversaciones, TLS) | hecho |
| `inventario`: qué equipos hay, qué hacen y con quién hablan | hecho |
| `deteccion`: reglas que buscan problemas | hecho |
| `conocimiento`: MITRE ATT&CK for ICS, NIST 800-82 y CVE, con un LLM que explica | hecho; las explicaciones con Gemini, en pruebas |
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
.venv\Scripts\fonendo ingest planta.pcap --out captura.json
.venv\Scripts\fonendo inventory captura.json --out inventario.json
.venv\Scripts\fonendo detect captura.json inventario.json --out hallazgos.json
.venv\Scripts\fonendo explain hallazgos.json inventario.json --out explicado.json
```

Con una [captura pública](https://github.com/ITI/ICS-Security-Tools/blob/master/pcaps/openics/MODBUS-TestDataPart1.pcap) de 118 paquetes encuentra 8 hallazgos. El primero, resumido:

```json
{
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

`evidence` son los números de los paquetes que lo prueban, para comprobarlo en Wireshark. Un hallazgo dice que algo ha ocurrido y merece revisión, no que haya un ataque.

El **[manual de usuario](docs/manual.md)** explica cada paso, las 32 reglas, cómo declarar tu red y los errores frecuentes.

## Cómo funciona

- **Las reglas detectan.** Son 32, fijas: la misma entrada da siempre la misma salida.
- **Las tablas relacionan** cada hallazgo con MITRE ATT&CK for ICS y con las medidas que lo frenan, con sus controles de IEC 62443 y NIST SP 800-53.
- **El modelo de lenguaje solo redacta**, y es opcional. Recibe los equipos como `equipo-1`, `equipo-2`…, sin direcciones ni nombres, y se rechaza lo que cite datos que no se le dieron.

Sin `--cve` ni `--llm` no se conecta a Internet. `--cve` envía a NVD el modelo de los equipos que declares, y a FIRST los números de los CVE. `--llm` envía a Gemini los hallazgos sin direcciones ni nombres: usa la capa gratuita solo con capturas públicas o sintéticas, porque Google puede usar lo que recibe para mejorar sus productos.

This product uses the NVD API but is not endorsed or certified by the NVD.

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

## Capturas usadas

Ninguna está en el repositorio. Las que citan los documentos, `Plant1.pcap` y `MODBUS-TestDataPart1.pcap`, son públicas: proceden de [ITI/ICS-Security-Tools](https://github.com/ITI/ICS-Security-Tools), con licencia CC BY 4.0.

## Licencia

[MIT](LICENSE). `src/fonendo/knowledge/attack.json` procede de MITRE ATT&CK® y tiene [su propia licencia](src/fonendo/knowledge/ATTACK-LICENSE.txt): © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
