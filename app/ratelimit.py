"""In-memory sliding-window limiter for requests that arrive without a valid session."""

from __future__ import annotations

import threading
from collections import deque

WINDOW_SECONDS = 60.0
MAX_TRACKED_KEYS = 10_000


class RateLimiter:
    """Allow at most `limit` hits per key in any 60-second window.

    State is per process. Behind a reverse proxy every client shares the proxy's
    address unless the server is run with trusted forwarded headers.
    """

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now: float) -> bool:
        with self._lock:
            if len(self._hits) >= MAX_TRACKED_KEYS:
                self._hits = {k: v for k, v in self._hits.items() if v[-1] > now - WINDOW_SECONDS}
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - WINDOW_SECONDS:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True
