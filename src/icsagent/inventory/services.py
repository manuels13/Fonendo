"""Decide quién es el cliente, quién el servidor y qué servicio usan."""

from collections.abc import Iterable
from dataclasses import dataclass

from icsagent.inventory.addresses import sort_key

# Servicio que se espera en cada puerto. Orienta las conversaciones capturadas a medias y da
# nombre a las que tshark no reconoce.
PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    53: "dns",
    80: "http",
    88: "kerberos",
    102: "iso-tsap",
    135: "msrpc",
    139: "smb",
    389: "ldap",
    443: "https",
    445: "smb",
    502: "modbus",
    554: "rtsp",
    631: "ipp",
    1433: "mssql",
    1883: "mqtt",
    2111: "sick-cola",
    2222: "enip",
    2404: "iec104",
    3389: "rdp",
    4840: "opcua",
    5060: "sip",
    5094: "hart-ip",
    5900: "vnc",
    9100: "printer-raw",
    9600: "omron-fins",
    20000: "dnp3",
    44818: "enip",
    47808: "bacnet",
}

# Nombre del protocolo en tshark -> servicio. Tiene prioridad sobre el puerto.
DISSECTORS = {
    "bacapp": "bacnet",
    "bacnet": "bacnet",
    "dcerpc": "msrpc",
    "dnp3": "dnp3",
    "dns": "dns",
    "enip": "enip",
    "ftp": "ftp",
    "hart_ip": "hart-ip",
    "http": "http",
    "iec60870_104": "iec104",
    "ipp": "ipp",
    "kerberos": "kerberos",
    "ldap": "ldap",
    "mms": "mms",
    "nbss": "smb",
    "modbus": "modbus",
    "mqtt": "mqtt",
    "omron": "omron-fins",
    "opcua": "opcua",
    "rdp": "rdp",
    "rtsp": "rtsp",
    "s7comm": "s7comm",
    "sick_cola.ascii": "sick-cola",
    "sip": "sip",
    "smb": "smb",
    "smb2": "smb",
    "ssh": "ssh",
    "tds": "mssql",
    "telnet": "telnet",
    "vnc": "vnc",
}

# Transportes que comparten varios servicios: confirman el que se espera en ese puerto.
CARRIERS = {102: {"tpkt"}, 3389: {"tpkt", "tls"}}


@dataclass(frozen=True)
class Service:
    """Uso de un servicio, ya orientado.

    `recognized_by` es "protocol" si se vio el protocolo y "port" si solo se supone por el
    puerto. Los dos campos son None si no se reconoce el servicio. Con `oriented` a False, cliente
    y servidor son solo los dos extremos, sin orden.
    """

    client_ip: str
    server_ip: str
    port: int | None
    service: str | None
    recognized_by: str | None
    client_sent_data: bool
    server_answered: bool
    oriented: bool
    conversation: dict


def _recognize(protocols: list[str], port: int) -> tuple[str | None, str | None]:
    # El más interno es el más concreto: tpkt/cotp/s7comm es S7.
    for protocol in reversed(protocols):
        if protocol in DISSECTORS:
            return DISSECTORS[protocol], "protocol"
    if port not in PORTS:
        return None, None
    confirmed = CARRIERS.get(port, set()) & set(protocols)
    return PORTS[port], "protocol" if confirmed else "port"


def _source_is_client(conversation: dict, modbus_ports: dict[int, int]) -> bool | None:
    if conversation["syn_seen"] or conversation["syn_ack_seen"]:
        return True
    source, target = conversation["src_port"], conversation["dst_port"]
    if conversation["transport"] == "tcp" and conversation["stream"] in modbus_ports:
        return target == modbus_ports[conversation["stream"]]
    if (source in PORTS) != (target in PORTS):
        return target in PORTS
    return None


def orient(capture: dict) -> Iterable[Service]:
    """Servicio de cada conversación, con su cliente y su servidor si se pueden saber."""
    # Los registros Modbus dicen el puerto del servidor aunque no sea el 502.
    modbus_ports = {
        record["tcp_stream"]: record["dst_port" if record["is_request"] else "src_port"]
        for record in capture["modbus"]
    }
    for item in capture["conversations"]:
        source_is_client = _source_is_client(item, modbus_ports)
        if source_is_client is None:
            yield _unoriented(item)
            continue
        client, server = ("src", "dst") if source_is_client else ("dst", "src")
        port = item[f"{server}_port"]
        service, recognized_by = _recognize(item["protocols"], port)
        yield Service(
            client_ip=item[f"{client}_ip"],
            server_ip=item[f"{server}_ip"],
            port=port,
            service=service,
            recognized_by=recognized_by,
            client_sent_data=item[f"{client}_payload_bytes"] > 0,
            server_answered=item[f"{server}_payload_bytes"] > 0,
            oriented=True,
            conversation=item,
        )


def _unoriented(item: dict) -> Service:
    """No se sabe quién sirve a quién: se ordena por dirección y se omite el puerto."""
    first, second = sorted((item["src_ip"], item["dst_ip"]), key=sort_key)
    same_port = item["src_port"] == item["dst_port"]
    service, recognized_by = _recognize(item["protocols"], item["dst_port"] if same_port else 0)
    return Service(
        client_ip=first,
        server_ip=second,
        port=None,
        service=service,
        recognized_by=recognized_by,
        client_sent_data=item["src_payload_bytes"] > 0,
        server_answered=item["src_payload_bytes"] > 0 and item["dst_payload_bytes"] > 0,
        oriented=False,
        conversation=item,
    )
