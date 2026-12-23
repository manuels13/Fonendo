"""Decide quién es el cliente, quién el servidor y qué servicio usan."""

from collections.abc import Iterable
from dataclasses import dataclass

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
    "modbus": "modbus",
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


@dataclass(frozen=True)
class Service:
    """Uso de un servicio, ya orientado. `service` es None si no se reconoce."""

    client_ip: str
    server_ip: str
    port: int
    service: str | None
    client_sent_data: bool
    server_answered: bool
    conversation: dict


def _name(protocols: list[str], port: int) -> str | None:
    # El más interno es el más concreto: tpkt/cotp/s7comm es S7.
    for protocol in reversed(protocols):
        if protocol in DISSECTORS:
            return DISSECTORS[protocol]
    return PORTS.get(port)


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
    """Servicios de la captura. Omite las conversaciones que no se pueden orientar."""
    # Los registros Modbus dicen el puerto del servidor aunque no sea el 502.
    modbus_ports = {
        record["tcp_stream"]: record["dst_port" if record["is_request"] else "src_port"]
        for record in capture["modbus"]
    }
    for item in capture["conversations"]:
        source_is_client = _source_is_client(item, modbus_ports)
        if source_is_client is None:
            continue
        client, server = ("src", "dst") if source_is_client else ("dst", "src")
        port = item[f"{server}_port"]
        yield Service(
            client_ip=item[f"{client}_ip"],
            server_ip=item[f"{server}_ip"],
            port=port,
            service=_name(item["protocols"], port),
            client_sent_data=item[f"{client}_payload_bytes"] > 0,
            server_answered=item[f"{server}_payload_bytes"] > 0,
            conversation=item,
        )
