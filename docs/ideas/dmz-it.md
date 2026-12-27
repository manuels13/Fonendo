# Sistemas declarados, DMZ e IT

## Problema

¿Cómo podemos saber qué sistemas hay y por dónde se cruza de IT a OT, solo escuchando y sin convertir el proyecto en un escáner de redes de oficina?

## Dirección elegida

**En `inventario` V1**

- **Sistema declarado:** la versión de Windows que aparece en NTLM y SMB, y la descripción de los switches en LLDP.
- **DMZ básica:** `activos.toml` da significado propio a las zonas IT, DMZ y OT, y se señala el tráfico directo entre IT y OT.

En `Plant1.pcap` se ve Windows Server 2008 SP2 en `141.81.0.10` y `141.81.0.11`, Windows XP en `.181`, `.182`, `.183` y `.187`, y un switch Siemens SCALANCE X212-2 con firmware V4.02.

**A futuro**

- **DMZ a fondo:** qué entra y sale de cada equipo, cuáles hacen de puente entre IT y OT y cuáles salen a internet.
- **Huellas de equipos IT:** TLS (JA4), DHCP, HTTP y SSH.

## Supuestos por validar

- [ ] La versión declarada es útil aunque pueda falsearse. Se guarda como declarada, con su frame. Hay programas que no son Windows y envían una versión de Windows.
- [ ] Existe una captura pública con una DMZ identificada. Sin ella, el análisis a fondo no se puede probar.

## Qué no se hace, y por qué

- **Interpretar la ausencia:** no ver tráfico entre IT y OT no demuestra que estén separadas; depende de dónde se capturó.
- **Decidir si un acceso es indebido:** un equipo de otra red puede ser un servidor de salto legítimo en la DMZ.
- **Sondeo activo:** contradice el principio de no enviar nada a la red.
- **Competir con las herramientas de IT:** lo que distingue al proyecto es la parte industrial.
