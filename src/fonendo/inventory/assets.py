"""Lo que declara el usuario en `activos.toml`: zonas, maestros autorizados y nombres.

Nada de esto se deduce de la captura.
"""

import re
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from pathlib import Path

from fonendo.inventory.addresses import subnet as assumed_subnet
from fonendo.inventory.errors import InventoryError

Network = IPv4Network | IPv6Network

KNOWN_ZONES = ("IT", "DMZ", "OT")
SECTIONS = {"zonas", "maestros", "ingenieria", "activos"}

# Un campo de un CPE 2.3: los signos van precedidos de una barra invertida.
_FIELD = r"(?:[a-z0-9._-]|\\[!-/:-@\[-`{-~])+"
_NAME = rf"(?!-:){_FIELD}"
# Fabricante, producto, versión y hasta siete campos más. `*` es "cualquiera" y `-`, "ninguno".
CPE = re.compile(
    rf"cpe:2\.3:[aho]:{_NAME}:{_NAME}:(?P<version>{_FIELD})(?::(?:\*|{_FIELD})){{0,7}}"
)
CPE_WITHOUT_VERSION = re.compile(
    rf"cpe:2\.3:[aho]:{_NAME}:{_FIELD}(?::(?:-|[^:]*[*?][^:]*)(?::.*)?)?"
)


@dataclass(frozen=True)
class Assets:
    """En las listas, None es "no declarado" y [] es "ninguno"."""

    zones: dict[Network, str] = field(default_factory=dict)
    authorized_masters: list[str] | None = None
    engineering_stations: list[str] | None = None
    details: dict[str, dict] = field(default_factory=dict)

    def _networks(self, ip: str) -> list[Network]:
        """Subredes declaradas que contienen la IP, de menor a mayor."""
        address = ip_address(ip)
        return sorted((n for n in self.zones if address in n), key=lambda n: -n.prefixlen)

    def zone(self, ip: str) -> str | None:
        return next((self.zones[network] for network in self._networks(ip)), None)

    def declared_subnet(self, ip: str) -> str | None:
        # Una dirección suelta asigna una zona, pero no dice cuál es la subred.
        return next((str(n) for n in self._networks(ip) if n.num_addresses > 1), None)

    def subnet(self, ip: str) -> str:
        return self.declared_subnet(ip) or assumed_subnet(ip)

    def declares(self, ip: str) -> bool:
        """Si se nombra ese equipo. Estar dentro de una zona no basta."""
        return (
            ip in self.details
            or ip in (self.authorized_masters or [])
            or ip in (self.engineering_stations or [])
        )

    def as_dict(self) -> dict:
        zones: dict[str, list[str]] = {}
        for network, name in self.zones.items():
            zones.setdefault(name, []).append(str(network))
        return {
            "zones": zones,
            "authorized_masters": self.authorized_masters,
            "engineering_stations": self.engineering_stations,
            "assets": [{"ip": ip, **details} for ip, details in self.details.items()],
        }


def _check_keys(table: object, allowed: set[str], where: str) -> dict:
    if not isinstance(table, dict):
        raise ValueError(f"'{where}' debe ser una sección")
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise ValueError(f"no se reconoce '{unknown[0]}' en {where}")
    return table


def _list(value: object, where: str) -> list:
    if not isinstance(value, list):
        raise ValueError(f"'{where}' debe ser una lista")
    return value


def _ip(value: object, where: str) -> str:
    try:
        # Un número suelto también sería una dirección válida para `ip_address`.
        return str(ip_address(value if isinstance(value, str) else ""))
    except ValueError:
        raise ValueError(f"'{value}' no es una dirección IP válida en {where}") from None


def _zones(table: object) -> dict[Network, str]:
    if not isinstance(table, dict):
        raise ValueError("'zonas' debe ser una sección")
    zones: dict[Network, str] = {}
    for key, values in table.items():
        name = key.upper() if key.upper() in KNOWN_ZONES else key
        for value in _list(values, key):
            try:
                network = ip_network(value if isinstance(value, str) else "")
            except ValueError:
                raise ValueError(f"'{value}' no es una subred válida en la zona {key}") from None
            if zones.setdefault(network, name) != name:
                raise ValueError(f"la subred '{value}' está en dos zonas")
    return zones


def _addresses(data: dict, section: str, key: str) -> list[str] | None:
    table = _check_keys(data.get(section, {}), {key}, section)
    if key not in table:
        return None
    return [_ip(value, key) for value in _list(table[key], key)]


def _cpe(value: str, ip: str) -> str:
    cpe = value.lower()
    found = CPE.fullmatch(cpe)
    if found and found["version"] != "-":
        return cpe
    example = "cpe:2.3:o:fabricante:producto:2.7"
    if CPE_WITHOUT_VERSION.fullmatch(cpe):
        raise ValueError(
            f"el 'cpe' del activo '{ip}' no indica una versión concreta, y sin ella saldrían "
            f"vulnerabilidades de todas. Ejemplo: {example}"
        )
    raise ValueError(f"el 'cpe' del activo '{ip}' está mal escrito. Ejemplo: {example}")


def _details(items: object) -> dict[str, dict]:
    details: dict[str, dict] = {}
    for item in _list(items, "activos"):
        _check_keys(item, {"ip", "nombre", "sistema", "cpe"}, "activos")
        if "ip" not in item:
            raise ValueError("falta la 'ip' de un activo")
        ip = _ip(item["ip"], "activos")
        if ip in details:
            raise ValueError(f"el activo '{ip}' está repetido")
        for key in ("nombre", "sistema", "cpe"):
            if not isinstance(item.get(key, ""), str):
                raise ValueError(f"'{key}' debe ser un texto en el activo '{ip}'")
        details[ip] = {
            "name": item.get("nombre"),
            "system": item.get("sistema"),
            "cpe": _cpe(item["cpe"], ip) if "cpe" in item else None,
        }
    return details


def load(path: Path) -> Assets:
    if not path.is_file():
        raise InventoryError(f"no existe el fichero '{path}'")
    try:
        # utf-8-sig: el Bloc de notas puede añadir una marca al principio.
        data = tomllib.loads(path.read_text(encoding="utf-8-sig"))
    except ValueError as error:
        raise InventoryError(f"'{path}' no es un fichero TOML válido: {error}") from error
    try:
        _check_keys(data, SECTIONS, "el fichero")
        return Assets(
            zones=_zones(data.get("zonas", {})),
            authorized_masters=_addresses(data, "maestros", "autorizados"),
            engineering_stations=_addresses(data, "ingenieria", "estaciones"),
            details=_details(data.get("activos", [])),
        )
    except ValueError as error:
        raise InventoryError(f"'{path}': {error}") from error


def draft(inventory: dict) -> str:
    """Borrador con lo observado, todo comentado: no declara ni autoriza nada."""
    hosts = [host for host in inventory["hosts"] if host["seen_sending"]]
    subnets = Counter(host["subnet"] for host in hosts)
    masters = [h["ip"] for h in hosts if any(role["role"] == "master" for role in h["roles"])]
    return "\n".join(
        [
            "# Borrador con lo observado en la captura. Revísalo y quita la almohadilla (#)",
            "# de lo que confirmes. Lo que siga comentado no se tiene en cuenta.",
            "",
            "# Reparte las subredes entre las zonas. Se suponen /24 (/64 en IPv6): corrígelas.",
            "# Observadas:",
            *(f'#   "{subnet}"  equipos: {count}' for subnet, count in subnets.items()),
            "[zonas]",
            "# IT = []",
            "# DMZ = []",
            "# OT = []",
            "",
            "# Que un maestro aparezca en la captura no significa que esté autorizado.",
            "# Observados:",
            *([f'#   "{ip}"' for ip in masters] or ["#   ninguno"]),
            "[maestros]",
            "# autorizados = []",
            "",
            "# Equipos desde los que se programan los PLC.",
            "[ingenieria]",
            "# estaciones = []",
            "",
            "# Repite este bloque por cada equipo que quieras identificar.",
            "# [[activos]]",
            '# ip = "10.0.0.20"',
            '# nombre = "PLC bombeo"',
            '# sistema = "Windows XP"',
            "#",
            "# `cpe` dice el modelo y la versión exactos, para buscar sus vulnerabilidades.",
            "# La versión se mira en el equipo; el nombre se busca en https://nvd.nist.gov",
            '# cpe = "cpe:2.3:o:schneider-electric:modicon_m340_firmware:2.7"',
            "",
        ]
    )
