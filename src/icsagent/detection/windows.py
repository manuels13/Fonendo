"""Búsqueda del momento con más actividad."""

from collections.abc import Iterable
from datetime import datetime

from icsagent.detection.thresholds import Threshold


def _seconds(message: dict) -> float:
    return datetime.fromisoformat(message["timestamp"]).timestamp()


def busiest(messages: Iterable[dict], threshold: Threshold) -> list[dict]:
    """Los mensajes de la ventana con más, o ninguno si no llega al umbral.

    Los que no tienen hora se ignoran.
    """
    timed = sorted(
        ((_seconds(message), message) for message in messages if message["timestamp"]),
        key=lambda pair: pair[0],
    )
    start = best_start = best_end = 0
    for end, (time, _) in enumerate(timed, 1):
        while time - timed[start][0] >= threshold.seconds:
            start += 1
        if end - start > best_end - best_start:
            best_start, best_end = start, end
    if best_end - best_start < threshold.count:
        return []
    return [message for _, message in timed[best_start:best_end]]


def window_details(peak: list[dict], threshold: Threshold) -> dict:
    """El umbral se guarda en el hallazgo para que se pueda discutir."""
    return {
        "peak": len(peak),
        "threshold": threshold.count,
        "window_seconds": threshold.seconds,
    }
