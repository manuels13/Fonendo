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
