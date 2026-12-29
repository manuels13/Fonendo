"""Vulnerabilidades conocidas de los equipos cuyo `cpe` declaró el usuario, según NVD."""

import re

from fonendo.knowledge import exploitation, web

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# Texto que exigen las condiciones de la API de NVD.
NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."
NOT_SAFE = (
    "que no salgan CVE no significa que un equipo sea seguro: "
    "NVD ya no indica a qué productos afectan todos los CVE"
)
# Lo que lleva `meta` si no se buscan CVE.
NOT_SEARCHED = dict.fromkeys(("nvd_date", "nvd_notice", "epss_date", "kev_date"))
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")


def _fields(cpe: str) -> list[str]:
    """Los dos puntos con una barra delante son parte del nombre."""
    return re.split(r"(?<!\\):", cpe)


def _without_version(cve: dict, product: list[str]) -> bool:
    """Si NVD da el producto por vulnerable sin decir en qué versiones."""
    return any(
        match["vulnerable"] and _fields(match["criteria"])[:6] == [*product, "-"]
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


def _pages(params: dict) -> tuple[list[dict], str]:
    """Todos los CVE de una consulta y la fecha de los datos."""
    found, dates, received = [], [], 0
    while True:
        page = web.get_json(NVD, params | {"startIndex": received})
        entries = [item["cve"] for item in page["vulnerabilities"]]
        found += [cve for cve in entries if cve["vulnStatus"] != "Rejected"]
        dates.append(page["timestamp"])
        received += len(entries)
        if received >= page["totalResults"]:
            return found, min(dates)
        if not entries:
            raise ValueError("faltan CVE")


def _ask(cpe: str) -> tuple[list[dict], str]:
    """Los CVE de un modelo y la fecha de los datos.

    `cpeName` tiene en cuenta los rangos de versiones; `virtualMatchString`, no: con él se
    perderían los CVE que afectan, por ejemplo, a las versiones anteriores a la 4.5.
    """
    product = _fields(cpe)[:5]
    exact, exact_date = _pages({"cpeName": cpe, "isVulnerable": ""})
    loose, loose_date = _pages({"virtualMatchString": ":".join([*product, "-"])})
    found = {cve["id"]: _entry(cve) | {"version_confirmed": True} for cve in exact}
    for cve in loose:
        if cve["id"] not in found and _without_version(cve, product):
            found[cve["id"]] = _entry(cve) | {"version_confirmed": False}
    return list(found.values()), min(exact_date, loose_date)


def _urgency(cve: dict) -> tuple:
    """Primero los ya explotados; después, por probabilidad de explotación y por gravedad."""
    score = cve["cvss"]["score"] if cve["cvss"] else 0
    return not cve["in_kev"], -(cve["epss"] or 0), -score, cve["id"]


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
    numbers = sorted({cve["id"] for cves in models.values() for cve in cves or []})
    known = exploitation.search(numbers)
    for cpe, cves in models.items():
        if cves is not None:
            models[cpe] = sorted((cve | known["cves"][cve["id"]] for cve in cves), key=_urgency)
    return {
        "meta": {"nvd_date": min(dates, default=None), "nvd_notice": NOTICE, **known["meta"]},
        "warnings": warnings + known["warnings"],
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
