# Tareas: ingesta

## 1. Esqueleto y CLI
- [x] `icsagent ingest <pcap> --out <json>` localiza `tshark` y escribe el bloque `meta`
- Acepta: fichero inexistente, corrupto o falta de `tshark` dan código distinto de 0 y mensaje claro, sin traza (criterio 5)
- Verifica: `pytest tests/test_cli.py` y `ruff check .`
- Ficheros: `pyproject.toml`, `cli.py`, `ingest/runner.py`, `models.py`, `tests/test_cli.py`
- Depende de: nada

## 2. Lecturas Modbus
- [x] Un pcap con lecturas produce un registro por PDU
- Acepta: frame, extremos, stream, transaction id, unit id, función, dirección y cantidad correctos; dos PDU en un segmento dan dos registros
- Verifica: `pytest tests/test_modbus.py`
- Ficheros: `ingest/runner.py`, `ingest/modbus.py`, `tests/fixtures/pcaps.py`, `tests/test_modbus.py`
- Depende de: 1

## 3. Escrituras, excepciones y emparejamiento
- [x] Funciones 5, 6, 15 y 16 con sus valores, excepciones y `--modbus-port`
- Acepta: criterios 1 y 2 de la spec
- Verifica: `pytest tests/test_modbus.py`
- Ficheros: `ingest/modbus.py`, `cli.py`, `tests/fixtures/pcaps.py`, `tests/test_modbus.py`
- Depende de: 2

### Punto de control A
- [x] Todas las pruebas pasan y el usuario revisa un JSON de ejemplo

## 4. Conversaciones, Telnet y FTP
- [x] Registro `conversaciones` por stream TCP y UDP
- Acepta: protocolo, extremos, contadores y SYN/SYN-ACK correctos (criterio 4)
- Verifica: `pytest tests/test_conversations.py`
- Ficheros: `ingest/conversations.py`, `ingest/runner.py`, `models.py`, `tests/fixtures/pcaps.py`, `tests/test_conversations.py`
- Depende de: 2

## 5. Handshakes TLS
- [x] Registro `tls` por mensaje de handshake
- Acepta: TLS 1.0 y 1.3 se distinguen por la versión negociada (criterio 3), también en un puerto no habitual
- Verifica: `pytest tests/test_tls.py`
- Ficheros: `ingest/tls.py`, `ingest/runner.py`, `models.py`, `tests/fixtures/pcaps.py`, `tests/test_tls.py`
- Depende de: 2

## 6. Robustez, rendimiento y README
- [x] Avisos de paquetes truncados, determinismo, medición y documentación
- Acepta: criterios 6 y 7; prueba manual con una captura pública
- Verifica: `pytest`, `ruff check .` y medición con 100 000 paquetes
- Ficheros: `ingest/runner.py`, `tests/test_robustness.py`, `README.md`, `.gitignore`
- Depende de: 3, 4 y 5

### Punto de control B
- [ ] Los siete criterios de la spec se cumplen y el usuario lo revisa
