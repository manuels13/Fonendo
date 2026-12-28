"""Todas las reglas, reunidas."""

from icsagent.detection.audit import Rule
from icsagent.detection.rules import access, discovery, exposure, masters, orders, spoofing

RULES: tuple[Rule, ...] = (
    *masters.RULES,
    *orders.RULES,
    *discovery.RULES,
    *spoofing.RULES,
    *access.RULES,
    *exposure.RULES,
)
