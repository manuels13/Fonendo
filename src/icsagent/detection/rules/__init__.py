"""Todas las reglas, reunidas."""

from icsagent.detection.audit import Rule
from icsagent.detection.rules import masters

RULES: tuple[Rule, ...] = (*masters.RULES,)
