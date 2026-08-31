"""Async retry with exponential backoff + jitter.

Usage::

    from commonkit.retry import with_retry

    result = await with_retry(
        lambda: session.get(url),
        max_attempts=3,
        base_delay=0.5,
    )

Or as a decorator::

    @retry(max_attempts=3)
    async def flaky_rpc_call():
        ...

Retries on:
  - aiohttp.ClientError (connection reset, DNS, etc.)
  - asyncio.TimeoutError
  - Any exception type you pass in ``retry_on``

Does NOT retry on:
  - ValueError, KeyError, or other logic bugs
  - HTTP 4xx responses (those are valid responses, not transient errors)
"""
from __future__ import annotations

import asyncio
import functools
import logging
import random
from typing import Any, Awaitable, Callable, Iterable, Type, TypeVar

import aiohttp

log = logging.getLogger("commonkit.retry")

T = TypeVar("T")

# Default set of transient exceptions worth retrying
_DEFAULT_RETRY_ON: tuple[Type[BaseException], ...] = (
    aiohttp.ClientError,
    asyncio.TimeoutError,
    ConnectionError,
    OSError,
)


async def with_retry(
    fn: Callable[[], Awaitable[T]],
    *,
    max_attempts: int = 3,
    base_delay: float = 0.5,
    max_delay: float = 10.0,
    backoff_factor: float = 2.0,
    jitter: bool = True,
    retry_on: tuple[Type[BaseException], ...] = _DEFAULT_RETRY_ON,
    label: str = "",
) -> T:
    """Call *fn* up to *max_attempts* times with exponential backoff.

    Returns the first successful result or raises the last exception.
    """
    last_exc: BaseException | None = None
    delay = base_delay

    for attempt in range(1, max_attempts + 1):
        try:
            return await fn()
        except retry_on as exc:
            last_exc = exc
            if attempt == max_attempts:
                break
            actual_delay = delay
            if jitter:
                actual_delay = delay * (0.5 + random.random())
            actual_delay = min(actual_delay, max_delay)
            tag = label or fn.__qualname__ if hasattr(fn, "__qualname__") else "call"
            log.debug(
                "%s attempt %d/%d failed (%s), retrying in %.2fs",
                tag, attempt, max_attempts, exc, actual_delay,
            )
            await asyncio.sleep(actual_delay)
            delay *= backoff_factor

    raise last_exc  # type: ignore[misc]


def retry(
    *,
    max_attempts: int = 3,
    base_delay: float = 0.5,
    max_delay: float = 10.0,
    backoff_factor: float = 2.0,
    jitter: bool = True,
    retry_on: tuple[Type[BaseException], ...] = _DEFAULT_RETRY_ON,
) -> Callable:
    """Decorator form of ``with_retry``."""

    def decorator(fn: Callable[..., Awaitable[T]]) -> Callable[..., Awaitable[T]]:
        @functools.wraps(fn)
        async def wrapper(*args: Any, **kwargs: Any) -> T:
            return await with_retry(
                lambda: fn(*args, **kwargs),
                max_attempts=max_attempts,
                base_delay=base_delay,
                max_delay=max_delay,
                backoff_factor=backoff_factor,
                jitter=jitter,
                retry_on=retry_on,
                label=fn.__qualname__,
            )
        return wrapper

    return decorator
