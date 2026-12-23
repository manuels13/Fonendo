"""Acceso común a las capas de la salida `-T ek` de tshark."""


def as_list(value) -> list:
    """tshark da un valor suelto si hay un elemento y una lista si hay varios."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def protocols(layers: dict) -> list[str]:
    return layers["frame"]["frame_frame_protocols"].split(":")


# Campos sin los que la cabecera está cortada y no se puede usar.
REQUIRED = {"tcp": ("tcp_tcp_stream", "tcp_tcp_flags_syn"), "udp": ("udp_udp_stream",)}


def transport(layers: dict) -> str | None:
    """'tcp', 'udp' o None si no hay una cabecera de transporte completa.

    Los paquetes citados dentro de un error ICMP no cuentan.
    """
    names = protocols(layers)
    if "icmp" in names or "icmpv6" in names:
        return None
    for name, fields in REQUIRED.items():
        if name in names and name in layers:
            layer = as_list(layers[name])[-1]
            return name if all(field in layer for field in fields) else None
    return None


def endpoints(layers: dict, transport_name: str) -> dict:
    """IP y puertos. En un túnel hay varias cabeceras IP y vale la más interna."""
    version = [name for name in protocols(layers) if name in ("ip", "ipv6")][-1]
    ip = as_list(layers[version])[-1]
    ports = as_list(layers[transport_name])[-1]
    prefix = f"{transport_name}_{transport_name}"
    return {
        "src_ip": ip[f"{version}_{version}_src"],
        "src_port": int(ports[f"{prefix}_srcport"]),
        "dst_ip": ip[f"{version}_{version}_dst"],
        "dst_port": int(ports[f"{prefix}_dstport"]),
    }


def stream(layers: dict, transport_name: str) -> int:
    layer = as_list(layers[transport_name])[-1]
    return int(layer[f"{transport_name}_{transport_name}_stream"])


def frame_number(layers: dict) -> int:
    return int(layers["frame"]["frame_frame_number"])


def macs(layers: dict) -> tuple[str | None, str | None]:
    """MAC de origen y destino, o None si el enlace no es Ethernet."""
    ethernet = (as_list(layers.get("eth")) or [{}])[0]
    return ethernet.get("eth_eth_src"), ethernet.get("eth_eth_dst")


def payload_bytes(layers: dict, transport_name: str) -> int:
    layer = as_list(layers[transport_name])[-1]
    if transport_name == "tcp":
        return int(layer.get("tcp_tcp_len", 0))
    return max(int(layer.get("udp_udp_length", 8)) - 8, 0)  # la cabecera UDP ocupa 8
