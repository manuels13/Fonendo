"""Sistema que cada equipo declara al autenticarse (NTLM, SMB) o al anunciarse (LLDP).

Es lo que el equipo dice de sí mismo: puede ser falso.
"""

from collections.abc import Iterable, Iterator

from icsagent.ingest.text import clean
from icsagent.models import DeclaredSystem

# Van en una lectura aparte: NTLM viaja dentro de muchos protocolos (SMB, HTTP, RDP…) y
# volcarlos enteros sería mucho más lento.
FILTER = "ntlmssp.version or smb.native_os or lldp.tlv.system.desc"
FIELDS = (
    "frame.number",
    "eth.src",
    "ip.src",
    "ipv6.src",
    "ntlmssp.version.major",
    "ntlmssp.version.minor",
    "ntlmssp.version.build_number",
    "smb.native_os",
    "lldp.tlv.system.desc",
    "lldp.mgn.addr.ip4",
)
MAX_LENGTH = 255

# Windows de escritorio y de servidor comparten versión.
WINDOWS = {
    ("5", "0"): "Windows 2000",
    ("5", "1"): "Windows XP",
    ("5", "2"): "Windows XP x64 / Server 2003",
    ("6", "0"): "Windows Vista / Server 2008",
    ("6", "1"): "Windows 7 / Server 2008 R2",
    ("6", "2"): "Windows 8 / Server 2012",
    ("6", "3"): "Windows 8.1 / Server 2012 R2",
    ("10", "0"): "Windows 10 or later / Server 2016 or later",
}


def _last(layers: dict, *names: str) -> str | None:
    """En un túnel hay varias direcciones y vale la más interna."""
    return next((layers[name][-1] for name in names if layers.get(name)), None)


def _declarations(layers: dict) -> Iterator[DeclaredSystem]:
    frame = int(layers["frame_number"][0])
    ip = _last(layers, "ip_src", "ipv6_src")
    versions = zip(
        layers.get("ntlmssp_version_major", ()),
        layers.get("ntlmssp_version_minor", ()),
        layers.get("ntlmssp_version_build_number", ()),
        strict=False,
    )
    for major, minor, build in versions:
        # Sin número de compilación no es Windows: Samba, por ejemplo, envía 6.1.0.
        product = WINDOWS.get((major, minor)) if build != "0" else None
        yield DeclaredSystem(ip, None, "ntlm", f"{major}.{minor}.{build}", product, frame)
    for text in layers.get("smb_native_os", ()):
        yield DeclaredSystem(ip, None, "smb", clean(text, MAX_LENGTH), None, frame)
    for text in layers.get("lldp_tlv_system_desc", ()):
        # LLDP no usa IP: la única disponible es la de gestión, si el equipo la anuncia.
        management, mac = _last(layers, "lldp_mgn_addr_ip4"), _last(layers, "eth_src")
        yield DeclaredSystem(management, mac, "lldp", clean(text, MAX_LENGTH), None, frame)


def records(packets: Iterable[dict]) -> list[DeclaredSystem]:
    """Una entrada por declaración distinta, con el primer frame en que aparece."""
    found: dict[tuple, DeclaredSystem] = {}
    for layers in packets:
        for item in _declarations(layers):
            if item.declared:
                found.setdefault((item.ip, item.mac, item.source, item.declared), item)
    return list(found.values())
