"""Qué parece ser cada equipo, según los servicios que ofrece o usa.

Solo cuentan los servicios cuyo protocolo se ha reconocido. Un equipo puede tener varias
etiquetas; si no tiene ninguna, queda sin clasificar.
"""

CONTROL = frozenset(
    {
        "bacnet",
        "dnp3",
        "enip",
        "hart-ip",
        "iec104",
        "iso-tsap",
        "mms",
        "modbus",
        "omron-fins",
        "s7comm",
        "sick-cola",
    }
)
OFFERS = frozenset({"server", "slave"})
USES = frozenset({"client", "master"})

# Etiqueta, papeles que cuentan y servicios que la prueban.
RULES = (
    ("control_device", OFFERS, CONTROL),
    ("supervisory", USES, CONTROL),
    ("camera", OFFERS, frozenset({"rtsp"})),
    ("printer", OFFERS, frozenset({"ipp", "printer-raw"})),
    ("voip", OFFERS | USES, frozenset({"sip"})),
    ("domain_controller", OFFERS, frozenset({"kerberos", "ldap"})),
    ("database", OFFERS, frozenset({"mssql"})),
    ("windows", OFFERS, frozenset({"smb", "rdp"})),
)
# Etiquetas que exigen todos sus servicios a la vez; al resto le basta uno.
NEEDS_ALL = frozenset({"domain_controller"})
# El puerto 9100 recibe datos de impresión sin protocolo: solo se puede reconocer por el puerto.
PORT_IS_ENOUGH = frozenset({"printer-raw"})


def build_labels(roles: list[dict]) -> list[dict]:
    recognized = [
        role
        for role in roles
        if role["recognized_by"] == "protocol" or role["protocol"] in PORT_IS_ENOUGH
    ]
    labels = []
    for label, wanted_roles, services in RULES:
        evidence = [
            {name: role[name] for name in ("role", "protocol", "port", "frame")}
            for role in recognized
            if role["role"] in wanted_roles and role["protocol"] in services
        ]
        missing = services - {item["protocol"] for item in evidence}
        if evidence and not (label in NEEDS_ALL and missing):
            labels.append({"label": label, "evidence": evidence})
    return labels
