"""Token-bucket rate limiter for Gitiles HTTP traffic.

Gitiles starts returning HTTP 429 above ~6 concurrent in-flight requests; the
retry-with-backoff path in ``absp.fixfinder.candidates`` works but burns
wall-clock waiting on rejected requests. A token bucket in front of every
request smooths the rate to a level Gitiles tolerates without ever issuing the
forbidden burst in the first place.

Usage::

    rl = RateLimiter(rate_per_sec=5.0, capacity=8)
    rl.acquire()
    resp = client.get(url)

Thread-safe; multiple workers share one ``RateLimiter`` instance.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass

log = logging.getLogger(__name__)


class RateLimiter:
    """Standard token bucket. ``rate_per_sec`` tokens are added until the
    bucket caps at ``capacity``. ``acquire()`` blocks until a token is
    available, then takes it.
    """

    __slots__ = ("_rate", "_capacity", "_tokens", "_last", "_lock", "_cv")

    def __init__(self, rate_per_sec: float, capacity: float | None = None) -> None:
        if rate_per_sec <= 0:
            raise ValueError("rate_per_sec must be > 0")
        self._rate = rate_per_sec
        self._capacity = capacity if capacity is not None else rate_per_sec * 2
        self._tokens = self._capacity
        self._last = time.monotonic()
        self._lock = threading.Lock()
        self._cv = threading.Condition(self._lock)

    def acquire(self, tokens: float = 1.0, *, timeout: float | None = None) -> bool:
        """Block until ``tokens`` are available; return True on success."""
        deadline = (time.monotonic() + timeout) if timeout is not None else None
        with self._cv:
            while True:
                self._refill()
                if self._tokens >= tokens:
                    self._tokens -= tokens
                    return True
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return False
                    wait = min(remaining, (tokens - self._tokens) / self._rate)
                else:
                    wait = (tokens - self._tokens) / self._rate
                # Cap wait to keep us responsive to interrupts.
                self._cv.wait(timeout=min(wait, 0.5))

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last
        if elapsed > 0:
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
            self._last = now


# A module-level default for callers that don't want to thread instances around.
# 5 req/s is well below the threshold where Gitiles starts 429ing in our tests.
_DEFAULT: RateLimiter | None = None
_DEFAULT_LOCK = threading.Lock()


def gitiles_default() -> RateLimiter:
    """Lazily-constructed shared limiter for Gitiles requests."""
    global _DEFAULT
    if _DEFAULT is None:
        with _DEFAULT_LOCK:
            if _DEFAULT is None:
                _DEFAULT = RateLimiter(rate_per_sec=5.0, capacity=8)
    return _DEFAULT
