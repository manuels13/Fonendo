"""Genera `knowledge/attack.json` a partir del fichero oficial de MITRE ATT&CK for ICS.

El original está en https://github.com/mitre-attack/attack-stix-data (`ics-attack.json`). Al
cambiar de versión hay que actualizar también `ATTACK-LICENSE.txt`.

Uso: python -m tools.extract_attack ics-attack.json
"""

import json
import re
import sys
from pathlib import Path

KNOWLEDGE = Path(__file__).parents[1] / "src" / "fonendo" / "knowledge"
NOTICE = (
    "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission "
    "of The MITRE Corporation."
)
# "Mitigation Limited or Not Effective": dice que no hay medida.
NO_MEASURE = "M0816"


def plain(text: str) -> str:
    """Sin citas ni enlaces, en un solo párrafo."""
    text = re.sub(r"\s*\(Citation:[^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    return " ".join(text.split())


def _current(item: dict) -> bool:
    return not item.get("revoked") and not item.get("x_mitre_deprecated")


def _reference(item: dict) -> dict:
    return next(r for r in item["external_references"] if r["source_name"] == "mitre-attack")


def extract(bundle: dict) -> dict:
    current = [item for item in bundle["objects"] if _current(item)]
    by_id = {item["id"]: item for item in current if "id" in item}
    links = [item for item in current if item["type"] == "relationship"]
    parents = {
        link["source_ref"]: by_id[link["target_ref"]]["name"]
        for link in links
        if link["relationship_type"] == "subtechnique-of" and link["target_ref"] in by_id
    }

    techniques, measures = {}, {}
    for item in current:
        if item["type"] == "attack-pattern":
            reference = _reference(item)
            parent = parents.get(item["id"])
            techniques[reference["external_id"]] = {
                "name": f"{parent}: {item['name']}" if parent else item["name"],
                "url": reference["url"],
                "measures": {},
            }
        elif item["type"] == "course-of-action":
            reference = _reference(item)
            if reference["external_id"] != NO_MEASURE:
                measures[reference["external_id"]] = {
                    "name": item["name"],
                    "url": reference["url"],
                    "description": plain(item["description"]),
                    "controls": item.get("labels", []),
                }

    for link in links:
        if link["relationship_type"] != "mitigates":
            continue
        measure, technique = by_id.get(link["source_ref"]), by_id.get(link["target_ref"])
        if measure and technique and _reference(measure)["external_id"] in measures:
            found = techniques[_reference(technique)["external_id"]]["measures"]
            found[_reference(measure)["external_id"]] = plain(link["description"])

    collection = next(item for item in current if item["type"] == "x-mitre-collection")
    return {
        "version": collection["x_mitre_version"],
        "notice": NOTICE,
        "techniques": dict(sorted(techniques.items())),
        "measures": dict(sorted(measures.items())),
    }


if __name__ == "__main__":
    source = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    text = json.dumps(extract(source), indent=1, ensure_ascii=False) + "\n"
    (KNOWLEDGE / "attack.json").write_text(text, encoding="utf-8")
