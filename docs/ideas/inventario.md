# Clasificar los equipos de una captura

## Problema

¿Cómo podríamos decir qué es cada equipo de una red industrial sin pedir datos y sin presentar suposiciones como hechos?

## Dirección elegida

Cada equipo recibe etiquetas según los protocolos que sirve o usa, y cada etiqueta lleva su prueba. Un equipo sin pruebas claras queda sin clasificar.

El protocolo dice qué es un equipo, no en qué zona está. En `Plant1.pcap`, el equipo que controla la planta es un Windows con SMB y escritorio remoto: por protocolo parecería de oficina. La zona solo se declara, nunca se deduce.

Lo más útil para un auditor son las combinaciones: en esa misma captura, un equipo de otra red entra por escritorio remoto al maestro que escribe en los 13 equipos Modbus.

## Supuestos por validar

- [ ] Los protocolos que reconoce `tshark` bastan para etiquetar la mayoría de equipos. Se comprueba con `Plant1.pcap`.
- [ ] Las reglas de cámaras, impresoras y teléfonos funcionan con tráfico real. Falta una captura: de momento solo se prueban con tráfico sintético.

## Qué no se hace, y por qué

- **Deducir IT u OT:** el protocolo no lo demuestra.
- **Autorizar maestros automáticamente:** daría por bueno a un atacante presente en la captura.
- **Fabricante por MAC:** se guarda la MAC, pero no se deduce el fabricante, porque solo vale en la red local del equipo. Segunda versión.
- **Clasificar con el LLM:** el resultado debe ser repetible y comprobable.
