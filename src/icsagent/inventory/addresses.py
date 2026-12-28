"""Reglas sobre direcciones que comparten equipos y conexiones."""

from collections.abc import Iterable
from ipaddress import ip_address, ip_interface

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
ASSUMED_PREFIX = {4: 24, 6: 64}


def sort_key(ip: str) -> tuple:
    address = ip_address(ip)
    return address.version, address


def is_host(ip: str, macs: Iterable[str]) -> bool:
    """Falso para las direcciones de difusión y multidifusión."""
    address = ip_address(ip)
    return not (
        address.is_multicast
        or address.is_unspecified
        or ip == "255.255.255.255"
        or BROADCAST_MAC in macs
    )


def goes_to_internet(source: str, target: str) -> bool:
    """Un equipo con IP privada llama a una pública."""
    return ip_address(source).is_private and ip_address(target).is_global


def subnet(ip: str) -> str:
    """Subred supuesta: la captura no dice la máscara."""
    return str(ip_interface(f"{ip}/{ASSUMED_PREFIX[ip_address(ip).version]}").network)
