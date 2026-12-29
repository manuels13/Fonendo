"""Acceso común a las capas de la salida `-T ek` de tshark."""

from datetime import UTC, datetime, timedelta

# Campos que se piden de todos los paquetes, por capa.
_BASIC = {
    "frame": ("number", "time_relative", "time_epoch", "cap_len", "len", "protocols"),
    "eth": ("src", "dst"),
    "ip": ("src", "dst"),
    "ipv6": ("src", "dst"),
    "tcp": ("stream", "srcport", "dstport", "len", "seq", "flags.syn", "flags.ack"),
    "udp": ("stream", "srcport", "dstport", "length"),
    "arp": ("opcode", "src.proto_ipv4", "dst.proto_ipv4"),
    "icmp": ("type", "code"),
}
# Si estas cabeceras se repiten vale la más externa: la MAC es la del enlace capturado, y un
# error ICMP cita dentro otro paquete.
_OUTERMOST = {"eth", "icmp"}
BASIC_FIELDS = [f"{layer}.{name}" for layer, names in _BASIC.items() for name in names]
BASIC_FIELDS.append("_ws.malformed")


def _utc(epoch: str) -> str | None:
    """'1700000000.123456789' -> '2023-11-14T22:13:20.123456789Z', como en las capas enteras.

    None si la fecha es imposible: un paquete dañado no debe detener la lectura.
    """
    seconds, _, fraction = epoch.partition(".")
    if fraction and not fraction.isdecimal():  # tshark pone un texto si pasa de un segundo
        return None
    try:
        moment = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(seconds=int(seconds))
    except (OverflowError, ValueError):
        return None
    return f"{moment:%Y-%m-%dT%H:%M:%S}.{fraction:0<9}Z"


def from_fields(fields: dict) -> dict:
    """Da a los campos sueltos la forma de las capas enteras.

    Si una cabecera se repite, como en un túnel, se conserva la más interna, salvo en las de
    `_OUTERMOST`. Las direcciones IPv4 se guardan además todas, en `ipv4`.
    """
    layers: dict = {}
    for layer, names in _BASIC.items():
        found = {}
        for name in names:
            key = f"{layer}_{name.replace('.', '_')}"
            if key in fields:
                found[f"{layer}_{key}"] = fields[key][0 if layer in _OUTERMOST else -1]
        if found:
            layers[layer] = found
    # En una cabecera cortada puede faltar el destino.
    pairs = zip(fields.get("ip_src", []), fields.get("ip_dst", []), strict=False)
    layers["ipv4"] = list(pairs)
    layers["frame"]["frame_frame_time_epoch"] = _utc(layers["frame"]["frame_frame_time_epoch"])
    for flag in ("tcp_tcp_flags_syn", "tcp_tcp_flags_ack"):
        if flag in layers.get("tcp", {}):
            layers["tcp"][flag] = layers["tcp"][flag] in ("True", "1")
    if "_ws_malformed" in fields:
        layers["_ws_malformed"] = {}
    return layers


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


def _ipv4(layers: dict) -> list[tuple[str, str]]:
    """Origen y destino de cada cabecera IPv4 completa, de fuera adentro."""
    if "ipv4" in layers:
        return layers["ipv4"]
    return [
        (header["ip_ip_src"], header["ip_ip_dst"])
        for header in as_list(layers.get("ip"))
        if "ip_ip_dst" in header
    ]


def outer_ipv4(layers: dict) -> tuple[str, str] | None:
    """La cabecera IPv4 más externa, que es la que corresponde a las MAC."""
    names = protocols(layers)
    if "ip" not in names or "ipv6" in names[: names.index("ip")]:
        return None
    return next(iter(_ipv4(layers)), None)


def icmp_ipv4(layers: dict) -> tuple[str, str] | None:
    """La cabecera IPv4 que lleva el ICMP: fuera puede haber un túnel, y dentro, una cita."""
    names = protocols(layers)
    outside = names[: names.index("icmp")].count("ip")
    return (_ipv4(layers)[:outside] or [None])[-1]


def payload_bytes(layers: dict, transport_name: str) -> int:
    layer = as_list(layers[transport_name])[-1]
    if transport_name == "tcp":
        return int(layer.get("tcp_tcp_len", 0))
    return max(int(layer.get("udp_udp_length", 8)) - 8, 0)  # la cabecera UDP ocupa 8
