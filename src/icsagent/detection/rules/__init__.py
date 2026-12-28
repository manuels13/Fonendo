"""Todas las reglas, reunidas."""

from icsagent.detection.audit import Rule
from icsagent.detection.rules import masters, orders

RULES: tuple[Rule, ...] = (*masters.RULES, *orders.RULES)
