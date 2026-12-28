"""Todas las reglas, reunidas."""

from icsagent.detection.audit import Rule
from icsagent.detection.rules import discovery, masters, orders

RULES: tuple[Rule, ...] = (*masters.RULES, *orders.RULES, *discovery.RULES)
