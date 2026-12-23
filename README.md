# icsagent

Auditoría pasiva de redes industriales (ICS/OT) a partir de capturas de tráfico. Proyecto de portfolio en desarrollo.

Solo lee ficheros: no envía paquetes, no captura en vivo y no resuelve nombres.

## Estado

| Módulo | Estado |
|---|---|
| `ingesta`: captura → JSON (Modbus/TCP, conversaciones, TLS) | hecho |
| `inventario`, `deteccion`, `conocimiento`, `informe`, `analista` | pendiente |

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
.venv\Scripts\icsagent ingest captura.pcap --modbus-port 5020
```

El JSON contiene:

- `meta`: fichero, SHA-256, versión de tshark, número de paquetes, duración y avisos.
- `conversations`: un registro por conexión TCP o UDP, con el protocolo detectado.
- `modbus`: un registro por mensaje, con el nombre de la función y el frame de la petición a la que responde.
- `tls`: mensajes de handshake en claro, ChangeCipherSpec y alertas.

Un campo que no aparece en la captura vale `null`.

Revisa siempre `meta.warnings`: avisa de paquetes cortados o mal formados y de conexiones con tráfico Modbus que `tshark` no pudo interpretar.

La versión TLS negociada está en el ServerHello (`handshake_type` 2): `supported_versions` si existe y, si no, `handshake_version`. `record_version` no sirve para esto, porque un cliente TLS 1.3 también puede enviar `0x0301`.

## Pruebas

```powershell
.venv\Scripts\pytest
.venv\Scripts\ruff check .
```

Sin `tshark` instalado, las pruebas de integración se saltan. Las capturas de prueba son sintéticas. No subas capturas reales al repositorio.
