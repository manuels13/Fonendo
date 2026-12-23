# Qué necesitamos según MITRE ATT&CK for ICS

Fuente: `ics-attack.json` de `mitre-attack/attack-stix-data`, versión 20.1, consultado el 2026-12-23.

## Problema

¿Cómo podríamos asegurarnos de que guardamos los datos necesarios para reconocer técnicas reales, sin prometer más de lo que se ve en una captura?

## Dirección elegida

De las 104 técnicas y subtécnicas, MITRE da alguna fuente de detección de red para 79. Muchas exigen además registros de los equipos o leer protocolos que no interpretamos. La V1 cubre 11:

| Técnica | Señal en la captura | Datos |
|---|---|---|
| T0848 Rogue Master | maestro no autorizado | `modbus`, `activos.toml` |
| T1692.001 Unauthorized Message: Command Message | escrituras de un origen no autorizado | `modbus`, `activos.toml` |
| T0836 Modify Parameter | escritura en registros | `modbus` |
| T0806 Brute Force I/O | escrituras repetidas al mismo punto | `modbus` |
| T0816 Device Restart/Shutdown | función 8, subfunción 1 | `modbus` |
| T0814 Denial of Service | función 8, subfunción 4; exceso de mensajes | `modbus` |
| T0888 Remote System Information Discovery | funciones 17 y 43 | `modbus` |
| T0861 Point & Tag Identification | barrido de direcciones | `modbus` |
| T0846.001 Port Scan | conexiones seguidas sin respuesta | `conversations`, con hora |
| T0886 Remote Services | escritorio remoto o similar a un equipo de control | `conversations` |
| T0830 Adversary-in-the-Middle | una IP que cambia de MAC | `conversations`, con MAC |

## Consecuencias para el diseño

- **Autorización:** MITRE pide no alertar solo por novedad o volumen, sino por orígenes no autorizados. Sin `activos.toml`, un hallazgo es "observado, sin confirmar".
- **Impactos:** T0813, T0829, T0831 y el resto de la táctica Impact no tienen detección en MITRE. Se presentan como consecuencia posible, nunca como detectados.
- **Identificadores:** se validan contra el fichero oficial. Varios han cambiado: T0855 es ahora T1692.001 y T0856 es T1692.002.
- **Cobertura:** el informe indica qué técnicas no se han podido comprobar.

## Supuestos por validar

- [ ] Las 11 técnicas se pueden provocar con tráfico sintético, y al menos T0816, T0814, T0888 y T0886 aparecen en capturas públicas.
- [ ] La MAC sirve en las capturas disponibles. Si el tráfico pasa por un router, se ve la MAC del router y no la del equipo.

## Qué no se hace, y por qué

- **T0843 Program Download y T0858 Change Operating Mode:** exigen leer las órdenes de S7 o EtherNet/IP. Primera ampliación después de la V1.
- **Técnicas visibles solo dentro de los equipos:** una captura no las muestra.
- **Cubrir las 79:** muchas serían coincidencias débiles que llenarían el informe de falsos positivos.
