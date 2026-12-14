"""Fenêtre locale des événements reçus pour la difficulté PoW.

Une instance est partagée par le processus API unique. Les lots dont le nombre
d'événements est connu après validation structurelle doivent être enregistrés,
y compris ceux rejetés plus tard. Ceci ne constitue pas un compteur distribué.
"""

from __future__ import annotations

import asyncio
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class PowWindowSnapshot:
    events: int
    difficulty: int


class PowWindow:
    """Compte les événements reçus dans la seconde glissante monotone."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._entries: deque[tuple[float, int]] = deque()
        self._events = 0
        self._lock = asyncio.Lock()

    def _expire(self, now: float) -> None:
        while self._entries and self._entries[0][0] <= now - 1.0:
            _, count = self._entries.popleft()
            self._events -= count

    def _snapshot(self) -> PowWindowSnapshot:
        return PowWindowSnapshot(self._events, 8 if self._events > 20_000 else 6)

    async def record(self, event_count: int) -> PowWindowSnapshot:
        """Ajoute un lot de 1 à 500 événements et inclut celui-ci au résultat."""
        if type(event_count) is not int or not 1 <= event_count <= 500:
            raise ValueError("event_count must be an integer between 1 and 500")
        async with self._lock:
            now = self._clock()
            self._expire(now)
            self._entries.append((now, event_count))
            self._events += event_count
            return self._snapshot()

    async def snapshot(self) -> PowWindowSnapshot:
        """Actualise la fenêtre sans y ajouter de lot, notamment après un pic."""
        async with self._lock:
            self._expire(self._clock())
            return self._snapshot()
