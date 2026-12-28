"""JSON de ingesta escrito a mano para probar el inventario sin tshark."""


def conversation(src: str, dst: str, **changes) -> dict:
    """Conversación TCP completa entre dos extremos 'ip:puerto', con respuesta del servidor."""
    src_ip, src_port = src.rsplit(":", 1)
    dst_ip, dst_port = dst.rsplit(":", 1)
    record = {
        "transport": "tcp",
        "stream": 0,
        "src_ip": src_ip,
        "src_port": int(src_port),
        "dst_ip": dst_ip,
        "dst_port": int(dst_port),
        "protocol": None,
        "protocols": [],
        "first_frame": 1,
        "last_frame": 9,
        "first_time": "2023-11-14T22:13:20.000000000Z",
        "last_time": "2023-11-14T22:13:21.000000000Z",
        "src_macs": [],
        "dst_macs": [],
        "packets": 9,
        "src_packets": 5,
        "dst_packets": 4,
        "bytes": 900,
        "src_payload_bytes": 100,
        "dst_payload_bytes": 100,
        "syn_seen": True,
        "syn_ack_seen": True,
        "undissected": None,
        "src_malformed_frame": None,
        "dst_malformed_frame": None,
    }
    record.update(changes)
    if record["protocols"]:
        record["protocol"] = record["protocols"][0]
    return record


def modbus(src: str, dst: str, *, request: bool, **changes) -> dict:
    src_ip, src_port = src.rsplit(":", 1)
    dst_ip, dst_port = dst.rsplit(":", 1)
    record = {
        "frame": 4,
        "timestamp": "2023-11-14T22:13:20.000000000Z",
        "tcp_stream": 0,
        "src_ip": src_ip,
        "src_port": int(src_port),
        "dst_ip": dst_ip,
        "dst_port": int(dst_port),
        "transaction_id": 1,
        "unit_id": 1,
        "function_code": 3,
        "function_name": "Read Holding Registers",
        "is_request": request,
        "subfunction": None,
        "subfunction_name": None,
        "request_frame": None,
        "address": None,
        "quantity": None,
        "values": None,
        "exception_code": None,
        "identity": None,
    }
    record.update(changes)
    return record


def _exchange(changes: dict) -> dict:
    time = "2023-11-14T22:13:20.000000000Z"
    return {"packets": 1, "first_frame": 1, "first_time": time, "last_time": time} | changes


def arp(src_ip: str, dst_ip: str, *, request: bool = True, **changes) -> dict:
    ends = {"src_mac": "02:00:00:00:00:66", "src_ip": src_ip, "dst_ip": dst_ip}
    return ends | {"is_request": request} | _exchange(changes)


def icmp(src_ip: str, dst_ip: str, kind: int = 8, **changes) -> dict:
    return {"src_ip": src_ip, "dst_ip": dst_ip, "type": kind, "code": 0} | _exchange(changes)


def sender(mac: str, ips=(), silent: int = 0) -> dict:
    """Una MAC con las IP que dialogan y el número de IP mudas."""
    return {
        "mac": mac,
        "first_frame": 1,
        "packets": 9,
        "ips": list(ips),
        "silent_ips": silent,
        "silent_peak": silent,
        "silent_frames": list(range(1, min(silent, 10) + 1)),
    }


def capture(
    conversations=(), modbus=(), tls=(), systems=(), arp=(), icmp=(), senders=(), warnings=()
) -> dict:
    return {
        "meta": {
            "schema_version": 6,
            "file_name": "c.pcap",
            "sha256": "0" * 64,
            "tshark_version": "4.6.2",
            "packets": 9,
            "duration_seconds": 1.0,
            "warnings": list(warnings),
        },
        "conversations": list(conversations),
        "modbus": list(modbus),
        "tls": list(tls),
        "systems": list(systems),
        "arp": list(arp),
        "icmp": list(icmp),
        "senders": list(senders),
    }
