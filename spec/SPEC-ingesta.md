# Spec: ingesta — V1

Estado: aprobada el 2026-12-23.

## Objetivo

Convertir un fichero `.pcap` o `.pcapng` en un JSON estable que consuman los demás módulos. Es el único módulo que lee la captura. No interpreta riesgos.

Los tres registros principales de la salida son:

| Registro | Campos | Lo usa |
|---|---|---|
| `modbus` | frame, timestamp, stream TCP, IP y puerto de origen y destino, transaction id, unit id, código, nombre y subfunción de la función, petición o respuesta, frame de la petición asociada, dirección, cantidad, valores escritos, código de excepción, identidad declarada por el equipo | `inventario`, `deteccion` |
| `conversations` | stream, protocolo de transporte, extremos, protocolos detectados, primer y último frame y hora, MAC de cada extremo, paquetes, bytes, bytes de datos en cada sentido, si se vio el SYN y el SYN-ACK, si quedó Modbus sin interpretar, y el frame en que cada extremo rompe el formato | `inventario`, `deteccion` |
| `tls` | frame, stream, extremos, tipo de mensaje de handshake, versión de la capa de registro, versión del handshake, `supported_versions` | `inventario` |

`tls` incluye también los ChangeCipherSpec y las alertas (`content_type` 20 y 21), necesarios para saber si el handshake se completó.

`function_name` y `subfunction_name` siguen la nomenclatura oficial de Modbus, en inglés, y valen `null` si el código no está en ella. Las reglas usan los códigos, no los nombres. `subfunction` es el código de diagnóstico en la función 8 y el tipo MEI en la 43.

`tshark` no interpreta las órdenes que llegan partidas dentro de su cabecera (hay equipos que envían byte a byte) ni las desordenadas. Si quedan conexiones Modbus incompletas, se leen otra vez solo sus bytes, se recomponen las órdenes y `tshark` interpreta el resultado. El `frame` de una orden recompuesta es el del segmento que la completa.

La recomposición se detiene en el primer hueco o dato que no sea Modbus, y no se aplica a una conexión empezada a medias salvo que todo encaje. Lo que quede sin leer se avisa en `meta.warnings` y con `undissected`. Al recomponer también se ve si un extremo rompe el formato de Modbus/TCP: una cabecera imposible, bytes de más o un mensaje más corto de lo que anuncia. `src_malformed_frame` y `dst_malformed_frame` guardan el primer paquete en que ocurre. Solo se rellenan si se vio abrir la conexión y no falta ningún dato antes; si el mensaje queda a medias, además, el emisor tuvo que cerrar la conexión sin terminarlo. Así no se confunde con una captura con pérdidas. Un mensaje más largo que el máximo del estándar no cuenta como error hasta los 4096 bytes: algunos fabricantes, como Schneider, negocian su propio tamaño.

No se usa `tcp.reassemble_out_of_order`: si falta un paquete de verdad deja sin interpretar lo que viene detrás (en una prueba con 40 órdenes, de 39 leídas a 2).

`request_frame` puede ser incorrecto si un cliente tiene varias peticiones pendientes con el mismo transaction id.

`identity` recoge lo que el equipo dice de sí mismo al responder a las funciones 17 (`server_id`) y 43/14 (`vendor_name`, `product_code`, `revision`…). Es texto no fiable: se quitan los caracteres de control y se limita a 100 caracteres por campo.

En la función Modbus 22, `values` son las máscaras AND y OR. En la 23, `address`, `quantity` y `values` describen la parte de escritura; la de lectura no se registra.

`systems` recoge el sistema que cada equipo declara en NTLM, SMB o LLDP: `ip`, `mac` (solo en LLDP), `source`, `declared`, `product` y `frame`. `product` traduce la versión de NTLM a un nombre de Windows; escritorio y servidor comparten versión. Es texto no fiable, limitado a 255 caracteres. Sale de una segunda lectura de la captura, filtrada, porque NTLM viaja dentro de muchos protocolos.

`arp`, `icmp` y `senders` recogen lo que queda por debajo de las conversaciones: quién pregunta por quién, los mensajes ICMP y qué IP usa cada MAC. Los campos están en `SPEC-datos-de-red.md`.

El esquema de salida es la versión 6.

Un campo que no aparece en la captura vale `null`. No se deduce ni se rellena.

Además: un bloque `meta` con versión del esquema, nombre y SHA-256 del fichero, versión de tshark, número de paquetes, duración y avisos (paquetes truncados o mal formados).

Si `tshark` se interrumpe a media lectura, se trata como una captura dañada: queda lo leído y un aviso. Si lo interrumpido es la lectura del detalle o de las conexiones incompletas, `ingest` termina con un error, porque se perderían órdenes Modbus sin que se notara.

## Stack

- Python 3.11 o superior (instalado: 3.13).
- `tshark` 4.x como disector (instalado: 4.6.2, en `C:\Program Files\Wireshark`, fuera del PATH).
- En ejecución, solo la biblioteca estándar.
- En desarrollo: `pytest`, `ruff`, `scapy` (para generar pcaps de prueba).

## Comandos

```bash
python -m venv .venv
.venv/Scripts/pip install -e ".[dev]"
.venv/Scripts/icsagent ingest captura.pcap --out captura.json
.venv/Scripts/icsagent ingest captura.pcap --modbus-port 5020
.venv/Scripts/pytest
.venv/Scripts/ruff check .
.venv/Scripts/ruff format .
```

`tshark` se busca en `--tshark`, después en la variable `ICSAGENT_TSHARK`, en el PATH y en la ruta de instalación habitual.

## Estructura

```
src/icsagent/cli.py       Punto de entrada
src/icsagent/ingest/      Ejecución de tshark y normalización
src/icsagent/models.py    Dataclasses de los registros
tests/                    Pruebas
tests/fixtures/           Generadores Scapy y pcaps sintéticos
spec/                     Especificaciones
```

## Estilo de código

```python
@dataclass(frozen=True)
class ModbusRecord:
    frame: int
    unit_id: int
    function_code: int
    is_request: bool
    address: int | None = None
```

Identificadores en inglés; documentación y mensajes al usuario en español. Anotaciones de tipo en todo el código. `ruff` para formato y lint.

## Pruebas

- Unitarias: normalización a partir de salida de `tshark` guardada, sin necesidad de tenerlo instalado.
- Integración: pcaps sintéticos generados con Scapy y procesados con `tshark`. Se saltan con un aviso si no está.
- Los pcaps públicos sirven para probar a mano y no se suben al repositorio.

## Límites

- **Siempre:** ejecutar `tshark` con `-n` (sin resolución de nombres, para no generar tráfico) y con lista de argumentos, sin shell. Tratar el pcap como entrada no fiable.
- **Preguntar antes:** añadir dependencias o cambiar el esquema de salida una vez que otro módulo lo use.
- **Nunca:** enviar paquetes a la red, capturar en vivo, subir capturas reales al repositorio, hacer commits o push.

## Criterios de éxito

1. Un pcap sintético con lecturas y escrituras (funciones 3, 5, 6, 15 y 16) y una excepción produce un registro por PDU Modbus, con frame, extremos, unit id, función y dirección correctos.
2. Cada respuesta apunta al frame de su petición; una respuesta sin petición queda con `null`.
3. Un handshake TLS 1.0 y uno TLS 1.3 se distinguen por la versión negociada, aunque ambos lleven `0x0301` en la capa de registro.
4. Las conexiones Telnet y FTP aparecen en `conversations` con su protocolo.
5. Ante un fichero inexistente, corrupto o la falta de `tshark`, la CLI termina con código distinto de 0 y un mensaje claro, sin traza.
6. La misma captura produce siempre el mismo JSON.
7. 100 000 paquetes se procesan en menos de 60 segundos.

## Fuera de alcance

- DNP3, IEC 104, S7 y OPC UA: después de completar Modbus de principio a fin.
- Captura en vivo desde SPAN: se captura con otra herramienta y se pasa el fichero.
- Zeek: `tshark` cubre la V1.
- Conexiones con un puerto Modbus en los dos extremos: `tshark` no distingue petición de respuesta, y las órdenes salen sin dirección ni valores.
- Seudonimización: corresponde a los módulos que envían datos al modelo.

## Preguntas abiertas

Ninguna.
