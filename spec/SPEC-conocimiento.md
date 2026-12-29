# Spec: conocimiento — V1

Estado: aprobada el 2026-12-28, con dos decisiones del usuario: el modelo de cada equipo se declara con `cpe` en `activos.toml`, y `--cve` consulta a NVD en lugar de descargar la base completa. Hereda de `SPEC-ingesta.md` el stack, el estilo de código y los límites.

## Objetivo

Decir qué significa cada hallazgo de `deteccion` y qué se puede hacer: su técnica de MITRE ATT&CK for ICS, las medidas que la frenan, las normas que las piden y, si se conoce el modelo del equipo, sus vulnerabilidades publicadas. Un LLM lo explica en lenguaje claro.

**Las reglas detectan y las tablas relacionan. El LLM solo redacta:** no añade hallazgos, no cambia gravedades y no aporta identificadores.

## Comandos

```bash
fonendo explain hallazgos.json inventario.json --out explicado.json
fonendo explain hallazgos.json inventario.json --cve --out explicado.json
fonendo explain hallazgos.json inventario.json --llm --out explicado.json
fonendo explain hallazgos.json inventario.json --llm --dry-run
```

**Sin `--cve` ni `--llm` no se conecta a Internet.** `--dry-run` escribe lo que se enviaría al modelo y no envía nada.

## Tres partes

Cada una funciona sin las siguientes.

### 1. Tablas, sin conexión

- De ATT&CK for ICS (versión 20.2) salen el nombre y la descripción de cada técnica, y las medidas que la mitigan. Las 12 técnicas que usa `deteccion` existen en esa versión y todas tienen alguna medida.
- 47 de las 53 medidas de ATT&CK indican su control en IEC 62443 y NIST SP 800-53. Se copian tal cual.
- NIST SP 800-82r3 no publica una tabla que un programa pueda leer. Se enlaza por los controles de SP 800-53, que son los que adapta a OT en su apéndice F.
- 14 reglas no tienen técnica, como `cleartext_control` u `old_tls`. Sus medidas van en una tabla propia, escrita a mano y con identificadores de ATT&CK.
- Contra algunas técnicas, ATT&CK propone una sola medida y no la más directa: para `listen_only`, un temporizador. Siete reglas llevan por eso medidas añadidas a mano. `source` dice si cada una viene de `attack` o la añade `fonendo`.
- El repositorio guarda un extracto de 132 KB, no el fichero de 5 MB: las 104 técnicas vigentes, 52 medidas y cómo se aplica cada una a cada técnica. Lo genera `tools/extract_attack.py` a partir del oficial. Lleva la licencia y el aviso de copyright que exige MITRE.
- Se deja fuera `M0816`, que no es una medida: dice que mitigar es difícil o no sirve.
- `masters_not_declared` e `incomplete_audit` son informativas y no llevan medidas.

### 2. CVE, con `--cve`

En 171 capturas solo dos equipos dicen por Modbus qué son. Buscar CVE con lo que se ve en la red casi nunca daría resultado, así que el modelo lo declara el usuario en `activos.toml`:

```toml
[[activos]]
ip = "10.0.0.20"
nombre = "PLC bombeo"
cpe = "cpe:2.3:o:schneider-electric:modicon_m340_firmware:2.7"
```

- Solo se buscan los equipos con `cpe`. Si un equipo declara su modelo por Modbus, se avisa para que el usuario busque su CPE. No se adivina: un modelo parecido daría CVE falsos.
- Un `cpe` sin versión se rechaza: devolvería los CVE de todas las versiones.
- Solo cuentan los CVE en los que ese producto consta como vulnerable (`isVulnerable`), y no aquellos en los que solo acompaña a otro.
- Se pregunta con `cpeName`, que tiene en cuenta los rangos de versiones. `virtualMatchString` no los mira, y con él se perdían CVE como los que afectan a las versiones anteriores a la 4.5.
- Algunos CVE no dicen a qué versiones afectan. Se piden aparte y llevan `version_confirmed: false`.
- EPSS y KEV solo se consultan si hay CVE. A FIRST se le envían sus números; de CISA se descarga el catálogo entero. `in_kev` es `null` si no se pudo consultar.
- Se muestra la puntuación CVSS de NVD; si no la hay, la de un tercero.
- Entre dos peticiones a NVD pasan 6 segundos: sin clave admite 5 cada 30. Una redirección a otro servidor no se sigue.
- `cves` es `null` si no se pudo preguntar, y `[]` si NVD no conoce ninguno. `vulnerabilities` es `null` sin `--cve`.
- La salida y la pantalla llevan el aviso que exigen las condiciones de NVD.
- NVD da los CVE de esa versión y su CVSS; EPSS, la probabilidad de que se exploten; y el catálogo KEV de CISA, si ya se han explotado.
- Orden: primero los de KEV, después por EPSS y por último por CVSS.
- Las respuestas se guardan un día en una caché local, fuera del repositorio. Las caducadas se borran en la siguiente consulta.
- **Que no salgan CVE no significa que el equipo sea seguro.** Desde abril de 2026, NVD ya no asigna productos a todos los CVE. La salida lo dice siempre.

### 3. Explicación, con `--llm`

Para cada hallazgo, el modelo recibe los datos y las medidas de la parte 1, y devuelve un JSON con:

| Campo | Contenido |
|---|---|
| `meaning` | qué se ha visto, en lenguaje llano |
| `consequence` | qué podría pasar en la planta, dicho como posibilidad |
| `legitimate_causes` | explicaciones normales que conviene descartar |
| `measures` | medidas elegidas de la lista que se le da, en orden, y cómo aplicarlas sin parar la planta |

**Antes de aceptar la respuesta** se comprueba que:

- cumple el esquema;
- todas las medidas estaban en la lista enviada;
- no menciona técnicas, CVE, normas ni direcciones que no se le dieron.

También se rechaza si afirma que ha habido un ataque, en sus formas más directas. «No se sabe si ha habido un ataque» sí se admite.

Si no lo cumple, se pide una segunda vez. Si vuelve a fallar, no hay cuota o el servicio no responde, ese hallazgo queda sin explicación del modelo, con sus tablas y el motivo. El comando termina bien.

Estas comprobaciones detectan identificadores inventados, no un razonamiento equivocado. El texto se marca siempre como generado por un modelo.

## Qué sale del equipo

| Destino | Qué recibe | Cuándo |
|---|---|---|
| API del modelo | regla, gravedad, papeles de los equipos, servicios, cifras y medidas. Cada cifra dice qué cuenta: órdenes, conexiones, direcciones… Los equipos van como `equipo-1`, `equipo-2` | `--llm` |
| NVD (Gobierno de EE. UU.) | el CPE de cada equipo: fabricante, modelo y versión | `--cve` |
| EPSS (FIRST) | los identificadores de los CVE | `--cve` |
| CISA | nada: se descarga el catálogo KEV entero | `--cve` |

**Nunca se envían** IP, MAC, nombres de equipos, nombre o huella de la captura, valores escritos ni el contenido de `activos.toml`, salvo el CPE.

Tampoco se envían direcciones de registros, unit id ni las zonas y maestros declarados. Los textos que salen pertenecen a listas cerradas de Fonendo: reglas, servicios, etiquetas y versiones de TLS. Las peticiones llevan `store: false`: si no, Google las guarda un día en la capa gratuita y 55 en la de pago.

Tampoco se envía al modelo el texto que declaran los equipos. Lo controla el equipo y podría llevar instrucciones para el LLM.

## Modelo

- Gemini, por HTTP y con la biblioteca estándar. El proveedor está detrás de una sola función, para poder cambiarlo.
- El modelo se elige con `--model`. Por defecto, `gemini-helium`, uno de los que Google recomienda para proyectos nuevos (leído el 2026-12-29).
- Se usa la versión `v1` de la API, la estable. Con la cuota agotada o un fallo del servicio se reintenta a los 30, 60 y 120 segundos, salvo que el servidor pida esperar más. La capa gratuita admite 20 peticiones al día con `gemini-helium` (visto el 2026-12-29), una por hallazgo. Si sigue igual, no se insiste con los demás hallazgos.
- `explanation` lleva `generated_by` con el modelo y `devices` con la IP de cada `equipo-N`, que no sale del ordenador. `explanation_error` dice por qué falta.
- La clave se lee de la variable `GEMINI_API_KEY`. Nunca se escribe en la salida, los avisos ni los errores.

Condiciones de Gemini, leídas el 2026-12-28 (vigentes desde el 23 de marzo de 2026):

- La página de precios dice que lo enviado en la capa gratuita se usa para mejorar los productos de Google (leído el 2026-12-29).
- Piden no enviar información sensible ni confidencial a la capa gratuita. Fuera del EEE, Suiza y Reino Unido, Google puede usar lo enviado para mejorar sus productos, y pueden leerlo personas.
- En el EEE, Suiza y Reino Unido se aplican las condiciones de datos de la capa de pago también a la gratuita.
- Quien ofrezca a usuarios de esas zonas una aplicación que use la API debe usar la capa de pago. Aquí cada usuario pone su propia clave.

**Por eso el README recomendará la capa gratuita solo con capturas públicas o sintéticas**, aunque los datos vayan seudonimizados.

## Salida

| Bloque | Contenido |
|---|---|
| `meta` | versión del esquema, SHA-256 de la captura, versión de ATT&CK, modelo usado, fechas de NVD, EPSS y KEV, y avisos |
| `findings` | los de `deteccion`, sin cambios, con `techniques` ampliadas, sus `measures` con el consejo para esa técnica, y `explanation` o el motivo por el que falta |
| `measures` | cada medida usada, una sola vez: descripción y controles de IEC 62443 y NIST SP 800-53 |
| `vulnerabilities` | por equipo: CPE, CVE, CVSS, EPSS y si está en KEV |
| `coverage` | la de `deteccion`, sin cambios |

## Cambios previos

`activos.toml` admite `cpe`, e `inventory` lo copia en `hosts`: su esquema pasa a la versión 3.

## Pruebas

- Unitarias, con respuestas guardadas. **Ninguna prueba se conecta a Internet**: una barrera hace fallar a la que lo intente.
- Un modelo falso que responde bien, mal, con medidas inventadas, con instrucciones y con cortes.
- A mano, con clave: las capturas públicas de `ejemplos/`.

## Límites de actuación

- **Preguntar antes:** añadir dependencias, otro proveedor o cualquier dato nuevo que salga del equipo.
- **Nunca:** conectarse sin `--cve` o `--llm`, enviar datos de la lista de prohibidos, guardar la clave, decir que un ataque ha ocurrido.

## Criterios de éxito

1. Sin `--cve` ni `--llm`, no se abre ninguna conexión y la misma entrada da siempre el mismo JSON.
2. Las 32 reglas tienen al menos una medida, o constan como informativas.
3. Todos los identificadores de ATT&CK que usan las reglas y las tablas existen en el fichero oficial y siguen vigentes.
4. Con una captura que contiene IP, MAC, nombres e identidades, ninguno aparece en lo que se envía al modelo.
5. Una respuesta con una medida, técnica, CVE o IP que no se dio se rechaza.
6. Sin clave, sin red, sin cuota o con un JSON roto, el comando termina bien, con las tablas y un aviso.
7. Los hallazgos conservan regla, gravedad, estado y evidencia.
8. Un equipo con el CPE del ejemplo devuelve sus CVE con CVSS, EPSS y KEV. El 2026-12-29 NVD daba 39. Otros dos casos, para comprobar los rangos: `unitronics:vision230_firmware` 1.0 da CVE-2023-6448, que está en KEV, y la 13.0 no lo da.
9. La clave no aparece en ninguna salida.
10. En 10 hallazgos explicados por el modelo y revisados a mano, ninguna afirmación contradice los datos.

## Fuera de alcance

- Preguntas sobre la captura: módulo `analista`. Resumen ejecutivo y checklist: módulo `informe`.
- Mitigaciones de los avisos de CISA para cada producto. Son la mejor ampliación: son 4066 avisos, unos 90 MB, y 46 de los 60 mirados traen mitigación. Falta aclarar su licencia y comparar versiones escritas de muchas formas.
- Deducir el CPE a partir de la marca y el modelo.
- CVE de Windows a partir del sistema que declaran los equipos: no se ve qué parches tienen.
- Modelos locales.

## Preguntas abiertas

Ninguna.
