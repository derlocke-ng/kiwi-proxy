"""Pacing for background work the windows start on their own: one run at a
time, and a growing pause between runs while there is still something to fix,
so a recovery that keeps failing is not retried every few seconds forever. No
GTK here, so it is tested with a fake clock."""

from __future__ import annotations

import time
from collections.abc import Callable


class Backoff:
    def __init__(
        self, *, first: float = 8.0, cap: float = 300.0, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.first, self.cap, self.clock = first, cap, clock
        self.busy = False
        self.delay = 0.0
        self.not_before = 0.0

    def may_start(self) -> bool:
        return not self.busy and self.clock() >= self.not_before

    def start(self) -> bool:
        """Take the one slot; False when a run is going or the pause is not over."""
        if not self.may_start():
            return False
        self.busy = True
        return True

    def finished(self) -> None:
        """A run ended. Whether it fixed things shows at the next look; until
        then the pause before another run doubles (first, 2×, … up to cap)."""
        self.busy = False
        self.delay = min(self.cap, max(self.first, self.delay * 2))
        self.not_before = self.clock() + self.delay

    def settle(self, *, pause: float = 0.0) -> None:
        """Nothing needs fixing: the next problem gets a run at once (after
        `pause`, for a caller that looks by running)."""
        self.delay = 0.0
        self.not_before = self.clock() + pause if pause else 0.0
