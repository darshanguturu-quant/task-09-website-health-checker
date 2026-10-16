"""Abstract base class for all asynchronous health probers."""

from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from typing import Any, Generic, TypeVar

from src.config import Settings, default_settings

T = TypeVar("T")


class BaseProber(ABC, Generic[T]):
    """Standardized lifecycle for fast deterministic probes."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or default_settings

    @property
    @abstractmethod
    def name(self) -> str:
        """Probe identifier."""
        ...

    @abstractmethod
    async def probe(self, target: str, **kwargs: Any) -> T:
        """Execute the probe logic against the target."""
        ...

    async def execute(self, target: str, timeout: float | None = None, **kwargs: Any) -> T:
        """Execute the probe wrapped with timeout and timing telemetry."""
        timeout_duration = timeout if timeout is not None else self.settings.timeouts.http_total_timeout
        start_time = time.perf_counter()
        try:
            async with asyncio.timeout(timeout_duration):
                return await self.probe(target, **kwargs)
        except TimeoutError:
            return self._handle_timeout(target, (time.perf_counter() - start_time) * 1000)
        except Exception as exc:
            return self._handle_error(target, exc, (time.perf_counter() - start_time) * 1000)

    @abstractmethod
    def _handle_timeout(self, target: str, elapsed_ms: float) -> T:
        """Construct fallback result when probe times out."""
        ...

    @abstractmethod
    def _handle_error(self, target: str, exc: Exception, elapsed_ms: float) -> T:
        """Construct fallback result when unhandled exception occurs."""
        ...
