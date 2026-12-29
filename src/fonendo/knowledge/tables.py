"""Relaciona cada hallazgo con las medidas de MITRE ATT&CK for ICS y las normas que las piden."""

import json
from functools import cache
from importlib.resources import files

# Medidas elegidas a mano, de más a menos directa.
RULE_MEASURES = {
    # Contra estas técnicas, ATT&CK propone una sola medida y no la más directa.
    "listen_only": ("M0937", "M0807"),
    "request_flood": ("M0937", "M0807"),
    "syn_flood": ("M0937", "M0930"),
    "device_identification": ("M0930", "M0937"),
    "function_scan": ("M0937", "M0807"),
    "host_sweep": ("M0930", "M0937"),
    "unit_id_sweep": ("M0937", "M0807"),
    # Reglas sin técnica.
    "multiple_writers": ("M0800", "M0807", "M0813"),
    "unsolicited_response": ("M0802", "M0937"),
    "transaction_id_jump": ("M0802", "M0937"),
    # Una MAC o una IP inventada no llega lejos si la red solo admite las conocidas.
    "forged_addresses": ("M0807", "M0814", "M0930"),
    "control_from_other_subnet": ("M0930", "M0937", "M0807"),
    "unexpected_control_client": ("M0930", "M0807", "M0937"),
    "cross_zone_control": ("M0930", "M0937", "M0807"),
    "it_ot_direct": ("M0930", "M0937", "M0935"),
    # Casi ningún PLC admite cifrado: aislar es lo que suele poder hacerse.
    "cleartext_control": ("M0930", "M0802", "M0808"),
    "cleartext_login": ("M0808", "M0942", "M0935"),
    "old_tls": ("M0954", "M0951", "M0808"),
    "malformed_modbus": ("M0937", "M0818", "M0951"),
}
# Hablan de lo que falta por saber, no de algo que haya que proteger.
INFORMATIVE = {"masters_not_declared", "incomplete_audit"}


@cache
def attack() -> dict:
    """Extracto de ATT&CK for ICS. Lo genera `tools/extract_attack.py`."""
    return json.loads(files(__package__).joinpath("attack.json").read_text(encoding="utf-8"))


def measures_for(rule: str, techniques: list[str]) -> list[dict]:
    """Primero las elegidas a mano y después las que ATT&CK propone contra esas técnicas.

    `advice` dice cómo se aplica la medida, si ATT&CK lo explica.
    """
    chosen = RULE_MEASURES.get(rule, ())
    if not (chosen or techniques or rule in INFORMATIVE):
        raise KeyError(rule)
    advice: dict[str, list[str]] = {}
    for technique in techniques:
        for measure, text in attack()["techniques"][technique]["measures"].items():
            known = advice.setdefault(measure, [])
            if text not in known:
                known.append(text)
    return [
        {
            "id": measure,
            **attack()["measures"][measure],
            "source": "attack" if measure in advice else "fonendo",
            "advice": advice.get(measure, []),
        }
        for measure in [*chosen, *sorted(advice.keys() - set(chosen))]
    ]
