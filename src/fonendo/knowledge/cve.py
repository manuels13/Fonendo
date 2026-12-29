"""Vulnerabilidades conocidas de los equipos cuyo `cpe` declaró el usuario, según NVD."""

import re

from fonendo.knowledge import web

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# Texto que exigen las condiciones de la API de NVD.
NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."
NOT_SAFE = (
    "que no salgan CVE no significa que un equipo sea seguro: "
    "NVD ya no indica a qué productos afectan todos los CVE"
)
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")


def _product(cpe: str) -> list[str]:
    """Tipo, fabricante y producto. Los dos puntos con barra delante son parte del nombre."""
    return re.split(r"(?<!\\):", cpe)[2:5]


def _affects(cve: dict, cpe: str) -> bool:
    """NVD devuelve también los CVE en los que el producto solo acompaña al vulnerable."""
    return any(
        match["vulnerable"] and _product(match["criteria"]) == _product(cpe)
        for configuration in cve.get("configurations", [])
        for node in configuration["nodes"]
        for match in node["cpeMatch"]
    )


def _score(metrics: dict) -> dict | None:
    """La puntuación de NVD antes que la de terceros, y la versión más nueva de CVSS."""
    found = [entry for entries in metrics.values() for entry in entries if "cvssData" in entry]
    if not found:
        return None
    best = max(found, key=lambda e: (e["type"] == "Primary", e["cvssData"]["version"]))
    data = best["cvssData"]
    severity = data["baseSeverity"] if "baseSeverity" in data else best["baseSeverity"]
    return {
        "version": data["version"],
        "score": data["baseScore"],
        "severity": severity.lower(),
        "vector": data["vectorString"],
    }


def _entry(cve: dict) -> dict:
    number = cve["id"]
    if not CVE_ID.fullmatch(number):
        raise ValueError(number)
    return {
        "id": number,
        "url": f"https://nvd.nist.gov/vuln/detail/{number}",
        "description": next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), None),
        "cvss": _score(cve["metrics"]),
    }


def _ask(cpe: str) -> tuple[list[dict], str]:
    """Los CVE de un modelo, del más grave al menos, y la fecha de los datos."""
    found, dates, received = [], [], 0
    while True:
        page = web.get_json(NVD, {"virtualMatchString": cpe, "startIndex": received})
        entries = [item["cve"] for item in page["vulnerabilities"]]
        found += [
            _entry(cve) for cve in entries if cve["vulnStatus"] != "Rejected" and _affects(cve, cpe)
        ]
        dates.append(page["timestamp"])
        received += len(entries)
        if received >= page["totalResults"]:
            break
        if not entries:
            raise ValueError("faltan CVE")
    found.sort(key=lambda cve: (-cve["cvss"]["score"] if cve["cvss"] else 0, cve["id"]))
    return found, min(dates)


def _list(hosts: list[dict]) -> str:
    return ", ".join(host["ip"] for host in hosts)


def search(inventory: dict) -> dict:
    """`cves` es None si no se pudo preguntar, y [] si NVD no conoce ninguno."""
    hosts = [host for host in inventory["hosts"] if host["cpe"]]
    others = [host for host in inventory["hosts"] if host["seen_sending"] and not host["cpe"]]
    warnings = [NOT_SAFE]
    if others:
        warnings.append(
            f"equipos sin 'cpe' en activos.toml, de los que no se buscan CVE: {len(others)}"
        )
    talkative = [host for host in others if host["identities"]]
    if talkative:
        warnings.append(
            f"equipos que dicen su modelo por Modbus; busca su CPE en NVD: {_list(talkative)}"
        )
    seen = {host["ip"] for host in inventory["hosts"]}
    declared = (inventory["declared"] or {}).get("assets", [])
    absent = [asset for asset in declared if asset["cpe"] and asset["ip"] not in seen]
    if absent:
        warnings.append(f"equipos con 'cpe' que no aparecen en la captura: {_list(absent)}")

    models: dict[str, list[dict] | None] = {}
    dates, down = [], None
    for cpe in dict.fromkeys(host["cpe"] for host in hosts):
        models[cpe] = None
        reason = down
        if not down:
            try:
                models[cpe], date = _ask(cpe)
                dates.append(date)
                continue
            except web.WebError as error:
                reason = error
                # Un 404 es cosa de esa consulta. Con lo demás fallarían también las siguientes.
                if error.code != 404:
                    down = error
            except (KeyError, TypeError, AttributeError, ValueError):
                reason = "la respuesta de NVD no se entiende"
        warnings.append(f"no se pudieron buscar los CVE de {cpe}: {reason}")
    return {
        "date": min(dates, default=None),
        "warnings": warnings,
        "vulnerabilities": [
            {
                "ip": host["ip"],
                "name": host["name"],
                "cpe": host["cpe"],
                "cves": models[host["cpe"]],
            }
            for host in hosts
        ],
    }
