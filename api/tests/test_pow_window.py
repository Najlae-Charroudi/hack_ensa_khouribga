"""Tests sans services externes de la fenêtre PoW."""

import asyncio
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.domain.pow_window import PowWindow


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class PowWindowTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.clock = Clock()
        self.window = PowWindow(clock=self.clock)

    async def test_threshold_includes_current_batch(self):
        for _ in range(40):
            result = await self.window.record(500)
        self.assertEqual((result.events, result.difficulty), (20_000, 6))
        result = await self.window.record(1)
        self.assertEqual((result.events, result.difficulty), (20_001, 8))

    async def test_expiration_and_return_to_normal(self):
        await self.window.record(500)
        self.clock.now = 0.5
        await self.window.record(2)
        self.clock.now = 1.0
        result = await self.window.snapshot()
        self.assertEqual((result.events, result.difficulty), (2, 6))
        self.clock.now = 1.5
        self.assertEqual((await self.window.snapshot()).events, 0)

    async def test_concurrent_records_are_not_lost(self):
        await asyncio.gather(*(self.window.record(500) for _ in range(41)))
        result = await self.window.snapshot()
        self.assertEqual((result.events, result.difficulty), (20_500, 8))

    async def test_invalid_counts_do_not_change_window(self):
        for count in (0, 501, -1, True, 1.5):
            with self.assertRaises(ValueError):
                await self.window.record(count)
        self.assertEqual((await self.window.snapshot()).events, 0)


if __name__ == "__main__":
    unittest.main()
