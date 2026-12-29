"""Prepara lo que se envía al modelo.

Se construye con una lista de campos permitidos: un dato nuevo no sale si nadie lo añade aquí.
Los equipos van como `equipo-1`, `equipo-2`… Nunca se envían direcciones, nombres, valores
escritos, lo que declara el usuario ni texto que controle un equipo de la red.
"""

import json

from fonendo.detection.rules.exposure import OLD_VERSIONS
from fonendo.inventory.services import DISSECTORS, PORTS
from fonendo.knowledge.tables import attack, measures_for

SERVER = "generativelanguage.googleapis.com"
DEFAULT_MODEL = "gemini-helium"
MAX_DEVICES = 10
MAX_MEASURES = 3

SERVICES = frozenset(PORTS.values()) | frozenset(DISSECTORS.values())
# Detalles que se envían. Los de texto, solo si están en una lista cerrada.
NUMBERS = frozenset(
    {
        "asked",
        "assumed_subnets",
        "function_code",
        "functions",
        "gateway_timeouts",
        "hosts",
        "illegal_addresses",
        "illegal_addresses_threshold",
        "illegal_functions",
        "illegal_functions_threshold",
        "peak",
        "port",
        "ports",
        "rejected",
        "source_count",
        "threshold",
        "window_seconds",
    }
)
TEXTS = {"service": SERVICES, "services": SERVICES, "version": OLD_VERSIONS}

MEANINGS = {
    "rogue_master": "Un equipo que no está en la lista de maestros autorizados envía peticiones "
    "Modbus.",
    "masters_not_declared": "Hay maestros Modbus, pero el auditor no ha dicho cuáles están "
    "autorizados. No se puede saber si sobra alguno.",
    "unauthorized_write": "Un equipo que no está en la lista de maestros autorizados envía "
    "órdenes de escritura Modbus.",
    "multiple_writers": "Varios equipos escriben en el mismo esclavo Modbus. Puede ser un "
    "maestro de respaldo.",
    "slave_as_master": "Un equipo que responde a peticiones Modbus también las envía.",
    "device_restart": "Se envía la orden Modbus de reiniciar las comunicaciones (función 8, "
    "subfunción 1).",
    "listen_only": "Se envía la orden Modbus que hace que un equipo deje de responder (función "
    "8, subfunción 4).",
    "repeated_writes": "Se escribe muchas veces seguidas en el mismo punto de un equipo Modbus.",
    "request_flood": "Un esclavo Modbus recibe muchas peticiones por segundo.",
    "syn_flood": "Muchas conexiones al mismo equipo y puerto quedan sin respuesta en poco tiempo.",
    "device_identification": "Se pregunta a un equipo Modbus qué es (funciones 17 o 43).",
    "address_sweep": "Un equipo lee muchos rangos distintos una sola vez, o pide direcciones "
    "que no existen: parece explorar qué datos tiene el esclavo.",
    "function_scan": "Un equipo prueba muchas funciones Modbus que el esclavo no admite.",
    "port_scan": "Un equipo prueba muchos puertos o equipos y no consigue intercambiar datos.",
    "unit_id_sweep": "Un equipo pregunta una sola vez a muchos identificadores de esclavo "
    "distintos.",
    "host_sweep": "Un equipo pregunta por muchas direcciones que no contestan.",
    "mac_change": "Una misma dirección IP usa varias direcciones físicas (MAC).",
    "shared_mac": "Varias direcciones IP de la misma subred usan la misma dirección física "
    "(MAC). Un equipo con varias IP o un router también lo hacen.",
    "forged_addresses": "Desde una misma dirección física (MAC) aparecen en segundos muchas IP "
    "que nunca contestan: parecen inventadas. La MAC puede estar copiada de otro equipo.",
    "unsolicited_response": "Llega una respuesta Modbus que nadie había pedido.",
    "transaction_id_jump": "La cuenta de mensajes de una conexión Modbus, que siempre sumaba "
    "uno, retrocede.",
    "control_from_other_subnet": "Un protocolo industrial llega desde otra subred. Con "
    "assumed_subnets, las subredes se han supuesto y puede no ser cierto.",
    "remote_access_to_supervisory": "Hay una conexión de acceso remoto a un equipo que controla "
    "la planta.",
    "remote_access_to_control_device": "Hay una conexión de acceso remoto a un PLC u otro equipo "
    "de control.",
    "unexpected_control_client": "Un equipo que parece una cámara, una impresora o un teléfono "
    "usa un protocolo industrial.",
    "cross_zone_control": "Un protocolo industrial cruza de una zona de la red a otra.",
    "it_ot_direct": "Hay tráfico directo entre la red de oficina (IT) y la de planta (OT), sin "
    "una zona intermedia.",
    "cleartext_control": "Un protocolo industrial viaja sin cifrar ni autenticar.",
    "cleartext_login": "Se usa un servicio de acceso que envía la contraseña sin cifrar.",
    "old_tls": "Un servidor acepta una versión antigua e insegura de TLS.",
    "malformed_modbus": "Un equipo envía al puerto de Modbus datos que no cumplen su formato.",
    "incomplete_audit": "Hay conexiones Modbus que no se han podido leer: pudo haber órdenes que "
    "no se ven.",
}

# Qué cuenta `count` en cada regla: casi nunca son "veces".
COUNTED = {
    "rogue_master": "peticiones enviadas",
    "masters_not_declared": "maestros vistos",
    "unauthorized_write": "órdenes de escritura",
    "multiple_writers": "esclavos en los que escriben varios equipos",
    "slave_as_master": "peticiones enviadas",
    "device_restart": "órdenes enviadas",
    "listen_only": "órdenes enviadas",
    "repeated_writes": "escrituras en ese punto en toda la captura",
    "request_flood": "peticiones recibidas en toda la captura",
    "syn_flood": "conexiones sin respuesta en toda la captura",
    "device_identification": "preguntas enviadas",
    "address_sweep": "lecturas que parecen exploración",
    "function_scan": "peticiones rechazadas",
    "port_scan": "destinos distintos (equipo y puerto) probados",
    "unit_id_sweep": "identificadores de esclavo distintos por los que se pregunta",
    "host_sweep": "direcciones distintas que no contestan",
    "mac_change": "direcciones MAC distintas de la misma IP",
    "shared_mac": "direcciones IP distintas con la misma MAC",
    "forged_addresses": "direcciones IP que nunca contestan",
    "unsolicited_response": "respuestas sin petición",
    "transaction_id_jump": "retrocesos de la cuenta",
    "control_from_other_subnet": "parejas de equipos que se comunican así",
    "remote_access_to_supervisory": "parejas de equipos que se comunican así",
    "remote_access_to_control_device": "parejas de equipos que se comunican así",
    "unexpected_control_client": "parejas de equipos que se comunican así",
    "cross_zone_control": "parejas de equipos que se comunican así",
    "it_ot_direct": "parejas de equipos que se comunican así",
    "cleartext_control": "conversaciones de red",
    "cleartext_login": "conversaciones de red",
    "old_tls": "sesiones TLS",
    "malformed_modbus": "conexiones con datos incorrectos",
    "incomplete_audit": "conexiones sin leer",
}

INSTRUCTIONS = f"""\
Ayudas a explicar una auditoría pasiva de una red industrial a quien trabaja en la planta. \
Recibes un hallazgo en JSON, detectado con reglas fijas a partir de tráfico capturado.

Cómo leer los datos:
- `meaning` dice qué detecta la regla. `count` es un número y `counted`, de qué: por ejemplo, 2 \
direcciones. No lo conviertas en "veces" ni "ocasiones".
- `status`: `confirmed`, el hecho es seguro; `unconfirmed`, falta información para saber si es \
indebido. Ninguno de los dos significa que haya un ataque.
- `peak` es lo máximo visto en `window_seconds` segundos y `threshold`, el umbral de la regla.
- `rejected`: peticiones que el destino rechazó. `gateway_timeouts`: peticiones a las que una \
pasarela contestó que el equipo de detrás no responde.
- `devices` son los equipos, con nombres ficticios. `part`: `source` es el origen, `target` el \
destino y `client` quien usa el servicio. `devices_total` cuenta también los que no se detallan.

Cómo responder:
- En español, con frases cortas y sin dar por sabida la jerga.
- Usa solo los datos recibidos. No añadas direcciones, nombres, CVE, técnicas ni normas.
- No digas que ha habido un ataque ni acuses a nadie. Las consecuencias son posibilidades.
- `meaning`: qué se ha visto. `consequence`: qué podría pasar en la planta.
- `legitimate_causes`: explicaciones normales que conviene descartar antes de alarmarse.
- `measures`: hasta {MAX_MEASURES} medidas de la lista recibida, de más a menos útil para este \
caso. En `how`, cómo aplicarla sin parar la planta. No propongas probar nada sobre los equipos \
en marcha.
"""


def _is_number(value: object) -> bool:
    return isinstance(value, int | float)


def _details(details: dict) -> dict:
    sent = {}
    for name, value in details.items():
        values = value if isinstance(value, list) else [value]
        if name in NUMBERS:
            allowed = all(map(_is_number, values))
        elif name in TEXTS:
            allowed = all(isinstance(item, str) and item in TEXTS[name] for item in values)
        else:
            allowed = False
        if allowed:
            sent[name] = value
    return sent


def _parts(finding: dict) -> dict[str, str]:
    """Los equipos del hallazgo y el papel de cada uno en él, sin repetir."""
    details = finding["details"]
    source = [finding["source_ip"]] if finding["source_ip"] else []
    sources = [*details.get("sources", []), *details.get("writers", [])]
    sources += [master["ip"] for master in details.get("masters", [])]
    parts: dict[str, str] = {}
    for part, ips in (
        ("source", source),
        ("target", finding["target_ips"]),
        ("source", sources),
        ("client", details.get("clients", [])),
    ):
        for ip in ips:
            parts.setdefault(ip, part)
    return parts


def _amounts(details: dict) -> dict[str, dict]:
    """Cuánto ha enviado cada equipo, en las reglas que lo cuentan."""
    amounts = {
        ip: {"requests": count} for ip, count in details.get("requests_by_source", {}).items()
    }
    for master in details.get("masters", []):
        amounts[master["ip"]] = {name: master[name] for name in ("requests", "writes")}
    return amounts


def aliases(finding: dict) -> dict[str, str]:
    """Qué equipo es cada `equipo-N`. No sale del ordenador: sirve para leer la explicación."""
    return {f"equipo-{number}": ip for number, ip in enumerate(_parts(finding), 1)}


def _devices(finding: dict, inventory: dict) -> list[dict]:
    hosts = {host["ip"]: host for host in inventory["hosts"]}
    amounts, parts = _amounts(finding["details"]), _parts(finding)
    devices = []
    for alias, ip in aliases(finding).items():
        host = hosts.get(ip, {"labels": [], "roles": []})
        services = [
            f"{role['role']} {role['protocol'] if role['protocol'] in SERVICES else 'unknown'}"
            for role in host["roles"]
        ]
        devices.append(
            {
                "id": alias,
                "part": parts[ip],
                "labels": [entry["label"] for entry in host["labels"]],
                "services": sorted(set(services)),
                **amounts.get(ip, {}),
            }
        )
    return devices


def _schema(measures: list[str]) -> dict:
    text = {"type": "string"}
    properties: dict[str, dict] = {
        "meaning": text,
        "consequence": text,
        "legitimate_causes": {"type": "array", "items": text},
    }
    if measures:
        properties["measures"] = {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_MEASURES,
            "items": {
                "type": "object",
                "properties": {"id": {"type": "string", "enum": measures}, "how": text},
                "required": ["id", "how"],
                "additionalProperties": False,
            },
        }
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


def build_request(finding: dict, inventory: dict, model: str) -> dict:
    """El cuerpo exacto de la petición para un hallazgo de `detect`."""
    devices = _devices(finding, inventory)
    measures = measures_for(finding["rule"], finding["techniques"])
    data = {
        "finding": {
            "rule": finding["rule"],
            "meaning": MEANINGS[finding["rule"]],
            "severity": finding["severity"],
            "status": finding["status"],
            "count": finding["count"],
            "counted": COUNTED[finding["rule"]],
            "details": _details(finding["details"]),
        },
        "devices": devices[:MAX_DEVICES],
        "devices_total": len(devices),
        "techniques": [
            {"id": number, "name": attack()["techniques"][number]["name"]}
            for number in finding["techniques"]
        ],
        "measures": [
            {name: measure[name] for name in ("id", "name", "description", "advice")}
            for measure in measures
        ],
    }
    return {
        "model": model,
        # Sin esto, Google guarda la petición y la respuesta.
        "store": False,
        "system_instruction": INSTRUCTIONS,
        "input": json.dumps(data, ensure_ascii=False),
        "response_format": {
            "type": "text",
            "mime_type": "application/json",
            "schema": _schema([measure["id"] for measure in measures]),
        },
    }
