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
- [x] Los siete criterios de la spec se cumplen y el usuario lo revisa

# Tareas: inventario

Una rama (`inventario`) y un commit por tarea.

## 1. Campos nuevos en las conversaciones
- [x] `protocols`, bytes de datos por sentido, horas, MAC y `undissected`; esquema versión 2
- Acepta: S7 y MMS se distinguen; un SYN sin respuesta deja `dst_payload_bytes` a 0; 100 000 paquetes en menos de 60 s
- Verifica: `pytest tests/test_conversations.py tests/test_robustness.py`
- Ficheros: `ingest/conversations.py`, `ingest/ek.py`, `ingest/runner.py`, `models.py`, pruebas
- Depende de: nada

## 2. Identidad de los equipos
- [x] `identity` en las respuestas de las funciones 17 y 43
- Acepta: fabricante, modelo y versión de un equipo sintético; el nombre "Wingpath Limited" de la captura pública; texto limpio y acotado
- Verifica: `pytest tests/test_modbus.py`
- Ficheros: `ingest/modbus.py`, `models.py`, `tests/test_modbus.py`
- Depende de: 1

### Punto de control C
- [x] Todas las pruebas pasan y `SPEC-ingesta.md` describe el esquema 2

## 3. Equipos y roles
- [x] `icsagent inventory` escribe `meta` y `hosts` con roles, subredes, MAC e identidad
- Acepta: criterios 2 (maestro), 5, 8 y 9 de la spec; un JSON no válido o de otra versión da un mensaje claro
- Verifica: `pytest tests/test_inventory.py`
- Ficheros: `cli.py`, `inventory/__init__.py`, `inventory/hosts.py`, `tests/test_inventory.py`
- Depende de: 2

## 4. Etiquetas con pruebas
- [x] Tabla de protocolos y etiquetas
- Acepta: criterios 1, 2 y 4
- Verifica: `pytest tests/test_labels.py`
- Ficheros: `inventory/labels.py`, `inventory/__init__.py`, `tests/test_labels.py`
- Depende de: 3

## 5. Conexiones, cifrado y TLS
- [x] Bloques `links` y `tls`
- Acepta: criterio 7; cada conexión dice si va cifrada, en claro o no se sabe
- Verifica: `pytest tests/test_links.py`
- Ficheros: `inventory/links.py`, `inventory/tls.py`, `inventory/__init__.py`, `tests/test_links.py`
- Depende de: 3

### Punto de control D
- [x] El usuario revisa el inventario de `Plant1`

## 6. Sistema declarado
- [x] Bloque `systems` en `ingesta` y su paso a `hosts`
- Acepta: criterio 10; texto limpio y acotado; el switch SCALANCE de `Plant1` aparece; 100 000 paquetes en menos de 60 s
- Verifica: `pytest tests/test_systems.py tests/test_inventory.py`
- Ficheros: `ingest/systems.py`, `ingest/__init__.py`, `ingest/runner.py`, `inventory/hosts.py`, `tests/test_systems.py`
- Depende de: 3

## 7. `activos.toml`
- [x] Lectura con `--assets` y borrador con `--draft-assets`
- Acepta: criterio 6; zonas IT, DMZ y OT; el borrador no autoriza a nadie ni sobrescribe un fichero
- Verifica: `pytest tests/test_assets.py`
- Ficheros: `cli.py`, `inventory/assets.py`, `inventory/hosts.py`, `tests/test_assets.py`
- Depende de: 3

## 8. Observaciones
- [x] Las cuatro combinaciones de la spec
- Acepta: criterios 3 y 11
- Verifica: `pytest tests/test_observations.py`
- Ficheros: `inventory/observations.py`, `inventory/__init__.py`, `tests/test_observations.py`
- Depende de: 4, 5 y 7

## 9. Rendimiento de `ingesta`
- [x] Pedir a `tshark` el detalle completo solo de los paquetes Modbus y TLS, y unos pocos campos del resto
- Punto de partida: 57,7 s con 100 000 paquetes de `Plant1`; casi todo es el volcado de `tshark`
- Acepta: 100 000 paquetes en menos de 40 s; el JSON de `Plant1`, de la captura Modbus y de las 21 del repositorio ITI no cambia
- Verifica: todas las pruebas, comparación de los JSON de antes y después, y medición con 100 000 paquetes
- Ficheros: `ingest/runner.py`, `ingest/__init__.py`, `ingest/conversations.py`, `ingest/ek.py`
- Depende de: 6

## 10. Comprobación final
- [x] Los doce criterios comprobados, con `Plant1` incluida, y README al día
- Verifica: `pytest`, `ruff check .` y ejecución sobre `Plant1`
- Ficheros: `README.md`, `tasks/todo.md`
- Depende de: 8 y 9

### Punto de control E
- [x] El usuario revisa el módulo antes de unirlo a `main`

# Tareas: deteccion

Cada tarea termina con todas las pruebas y `ruff` en verde.

## 1. Comando y primeras reglas
- [x] `icsagent detect` de principio a fin, con `rogue_master`, `masters_not_declared` y `coverage`
- Acepta: criterios 6 y 8; el SHA-256 de los dos ficheros coincide; el resumen sale por stderr; `--out` no puede pisar una entrada
- Verifica: `pytest tests/test_detection.py tests/test_cli.py`
- Ficheros: `cli.py`, `detection/__init__.py`, `detection/findings.py`, `detection/rules/masters.py`, `tests/test_detection.py`
- Depende de: —

## 2. Escrituras
- [x] Bloque `writes`, `unauthorized_write` y `multiple_writers`
- Acepta: criterios 3 y 7
- Verifica: `pytest tests/test_detection_writes.py`
- Ficheros: `detection/writes.py`, `detection/rules/masters.py`, `tests/test_detection_writes.py`
- Depende de: 1

## 3. Órdenes peligrosas
- [x] `device_restart`, `listen_only`, `repeated_writes` y `request_flood`
- Acepta: las órdenes de `10.0.0.57` aparecen en `MODBUS-TestDataPart1`; `Plant1` no da ningún hallazgo; una orden rechazada baja un nivel
- Verifica: `pytest tests/test_detection_orders.py`
- Ficheros: `detection/rules/orders.py`, `detection/thresholds.py`, `tests/test_detection_orders.py`
- Depende de: 1

## 4. Exploración
- [x] `device_identification`, `address_sweep` y `port_scan`
- Acepta: `Plant1` no da ningún hallazgo; cada umbral se prueba justo por debajo y justo en él
- Verifica: `pytest tests/test_detection_discovery.py`
- Ficheros: `detection/rules/discovery.py`, `detection/thresholds.py`, `tests/test_detection_discovery.py`
- Depende de: 3

### Punto de control F
- [x] El usuario revisa los hallazgos de las dos capturas reales

## 5. Suplantación y secuencia
- [x] `mac_change`, `shared_mac`, `unsolicited_response` y `transaction_id_jump`
- Acepta: las 3 respuestas del arranque de `Plant1` no son hallazgos; `shared_mac` aparece entre `10.0.0.8` y `10.0.0.9`
- Verifica: `pytest tests/test_detection_spoofing.py`
- Ficheros: `detection/rules/spoofing.py`, `tests/test_detection_spoofing.py`
- Depende de: 1

## 6. Accesos y zonas
- [x] Las seis reglas de accesos remotos, subredes, zonas y clientes inesperados
- Acepta: `Plant1` da `remote_access_to_supervisory` desde `192.168.113.4`; sin zonas, las reglas de zona figuran como no comprobadas
- Verifica: `pytest tests/test_detection_access.py`
- Ficheros: `detection/rules/access.py`, `tests/test_detection_access.py`
- Depende de: 1

## 7. Tráfico sin proteger
- [x] `cleartext_control`, `cleartext_login`, `old_tls` e `incomplete_audit`
- Acepta: criterios 2 y 4
- Verifica: `pytest tests/test_detection_exposure.py`
- Ficheros: `detection/rules/exposure.py`, `tests/test_detection_exposure.py`
- Depende de: 1

## 8. Comprobación final
- [x] Los nueve criterios, las 11 técnicas con tráfico sintético y README al día
- Acepta: criterios 1, 5 y 9; romper cada regla a propósito hace fallar alguna prueba; `Plant1` en menos de 5 s
- Verifica: `pytest`, `ruff check .` y ejecución sobre las dos capturas reales
- Ficheros: `README.md`, `tests/test_detection_techniques.py`, `tasks/todo.md`
- Depende de: 2 a 7

### Punto de control G
- [x] El usuario revisa el módulo antes de unirlo a `main`

# Tareas: datos de red

Una rama (`datos-de-red`) y un commit por tarea.

## 1. IP que usa cada MAC
- [x] Lista `senders` en `ingest`, con las IP mudas contadas; esquema versión 6
- Acepta: criterio 7; una IP que envía algo después de recibir no es muda; no cuentan la difusión ni la multidifusión; los paquetes IP sin transporte sí cuentan
- Verifica: `pytest tests/test_network.py tests/test_two_reads.py` y medición con `Cyber4OT_096`
- Ficheros: `ingest/network.py`, `ingest/ek.py`, `ingest/__init__.py`, `models.py`, `tests/test_network.py`
- Depende de: nada

## 2. ARP e ICMP
- [x] Listas `arp` e `icmp` en `ingest`
- Acepta: una entrada por origen, destino y tipo, con su número de paquetes; un error ICMP no cuenta la cabecera que cita; una cabecera cortada no rompe la lectura
- Verifica: `pytest tests/test_network.py tests/test_robustness.py`
- Ficheros: `ingest/network.py`, `ingest/ek.py`, `models.py`, `tests/test_network.py`
- Depende de: 1

### Punto de control H
- [x] Las cifras de las tres listas coinciden con las medidas en la spec, y el usuario ve un JSON de ejemplo

## 3. Inventario sin IP inventadas
- [x] `forged_addresses` en `inventory`, y esas IP fuera de `hosts`, `links` y `shared_macs`; esquema versión 2
- Acepta: criterios 4, 5 y 8; un equipo declarado en `activos.toml` no se aparta; `meta` avisa de cuántas IP se apartan
- Verifica: `pytest tests/test_inventory*.py`
- Ficheros: `inventory/forged.py`, `inventory/__init__.py`, `tests/fixtures/captures.py`, pruebas
- Depende de: 1

## 4. Barridos con ARP o ping
- [x] Regla `host_sweep`
- Acepta: criterio 1; no cuentan las IP de fuera de la subred por ARP ni los pings a Internet; un origen autorizado baja a `low`
- Verifica: `pytest tests/test_detection_discovery.py`
- Ficheros: `detection/rules/discovery.py`, `detection/thresholds.py`, `detection/audit.py`, pruebas
- Depende de: 2

## 5. IP inventadas
- [x] Regla `forged_addresses`
- Acepta: criterio 3; `source_ip` queda vacío y `details` lleva la MAC y las IP que dialogan con ella
- Verifica: `pytest tests/test_detection_spoofing.py`
- Ficheros: `detection/rules/spoofing.py`, pruebas
- Depende de: 3

## 6. Comprobación final
- [x] Los ocho criterios sobre las capturas guardadas, README y las tres specs al día
- Acepta: criterios 2 y 6; romper cada regla a propósito hace fallar alguna prueba
- Verifica: `pytest`, `ruff check .` y ejecución sobre las capturas de `ejemplos/`
- Ficheros: `README.md`, `spec/`, `tests/test_detection_techniques.py`, `tasks/todo.md`
- Depende de: 4 y 5

### Punto de control I
- [ ] El usuario revisa los cambios antes de unirlos a `main`
