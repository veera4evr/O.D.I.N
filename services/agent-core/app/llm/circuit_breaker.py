from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from typing import Literal

CircuitState = Literal["CLOSED", "OPEN", "HALF_OPEN"]


class CircuitBreakerOpenError(RuntimeError):
    """Fail-closed error raised when the LLM provider circuit breaker is OPEN."""


class CircuitBreaker:
    """
    Fail-closed circuit breaker for untrusted/external LLM provider calls.
    Trips OPEN after `failure_threshold` consecutive errors/timeouts/malformed JSON responses.
    """

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        reset_seconds: float = 30.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if reset_seconds <= 0:
            raise ValueError("reset_seconds must be > 0")
        self._failure_threshold = failure_threshold
        self._reset_seconds = reset_seconds
        self._clock = clock or time.monotonic
        self._lock = asyncio.Lock()
        self._state: CircuitState = "CLOSED"
        self._consecutive_failures = 0
        self._opened_at: float | None = None
        self._half_open_probe_in_flight = False

    async def acquire_slot(self) -> None:
        async with self._lock:
            now = self._clock()
            if self._state == "OPEN":
                assert self._opened_at is not None
                if now - self._opened_at >= self._reset_seconds:
                    self._state = "HALF_OPEN"
                    self._half_open_probe_in_flight = True
                    return
                raise CircuitBreakerOpenError(
                    "LLM circuit breaker is OPEN; failing closed without unverified generation."
                )
            if self._state == "HALF_OPEN":
                if self._half_open_probe_in_flight:
                    raise CircuitBreakerOpenError(
                        "LLM circuit breaker HALF_OPEN probe already in flight; failing closed."
                    )
                self._half_open_probe_in_flight = True

    async def record_success(self) -> None:
        async with self._lock:
            self._state = "CLOSED"
            self._consecutive_failures = 0
            self._opened_at = None
            self._half_open_probe_in_flight = False

    async def record_failure(self) -> None:
        async with self._lock:
            self._half_open_probe_in_flight = False
            self._consecutive_failures += 1
            if self._state == "HALF_OPEN" or self._consecutive_failures >= self._failure_threshold:
                self._state = "OPEN"
                self._opened_at = self._clock()

    def snapshot(self) -> dict[str, object]:
        now = self._clock()
        effective_state = self._state
        if (
            self._state == "OPEN"
            and self._opened_at is not None
            and now - self._opened_at >= self._reset_seconds
        ):
            effective_state = "HALF_OPEN"
        return {
            "state": effective_state,
            "consecutive_failures": self._consecutive_failures,
            "failure_threshold": self._failure_threshold,
            "reset_seconds": self._reset_seconds,
        }
