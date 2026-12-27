# Mapa de capacidades: agente auditor de ICS

Aprobado el 2026-12-23. Proyecto de portfolio, sin fecha de entrega.

| Id | Responsabilidad | Depende de |
|---|---|---|
| `ingesta` | Lee el pcap y lo convierte en registros de protocolo | — |
| `inventario` | Maestros, esclavos, Unit ID, topología, tráfico en claro y TLS | `ingesta` |
| `deteccion` | Reglas deterministas y JSON de hallazgos | `ingesta`, `inventario` |
| `conocimiento` | ATT&CK for ICS, NIST SP 800-82r3, CVE/EPSS, controles compensatorios | `deteccion` |
| `informe` | Resumen ejecutivo, informe técnico y checklist del operador | `conocimiento` |
| `analista` | Modo conversacional sobre los datos de la captura | `conocimiento` |

Orden: `ingesta` → `inventario` → `deteccion` → `conocimiento` → `informe` → `analista`.

## Decisiones

- Modelo: API en la nube con capa gratuita (Gemini u otra), no un modelo local. El proveedor debe poder cambiarse.

## Requisitos asignados a módulos pendientes

| Requisito | Módulo |
|---|---|
| Alertar de TLS 1.0 y de tráfico en claro | `deteccion` |
| Varios maestros sobre un mismo esclavo | `deteccion` |
| Saltos de transaction id, con gravedad baja | `deteccion` |
| Conexiones desde subredes no habituales y protocolos que un equipo no debería hablar | `deteccion` |
| Dibujo del mapa de red a partir de `links` | `informe` |
| Validar los identificadores de ATT&CK contra el fichero oficial | `conocimiento` |
| Seudonimizar lo que se envía al modelo | `conocimiento`, `analista` |
| Otros protocolos industriales: DNP3, IEC 104, S7, OPC UA | después de la V1 |

## Añadidos para cuando los seis módulos estén terminados

- **Interfaz HTML para ver los informes.** Punto de partida: un solo fichero por informe, sin recursos externos, con avisos, mapa de red y tabla de equipos. El texto que declaran los equipos se muestra como texto, nunca como HTML. Queda por decidir si además hace falta una aplicación web para el chat de `analista`.
- **Análisis a fondo de la DMZ y huellas de equipos IT.** Ver `docs/ideas/dmz-it.md`. Antes hace falta una captura con una DMZ identificada.
