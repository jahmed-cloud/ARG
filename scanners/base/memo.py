"""
Per-scan memo (context.cache) that is safe when scanners run at the same time.

The cache holds the in-flight call, not just its result: a second scanner that asks while the first is still
waiting on Azure awaits the same call instead of sending it again. That matters for throttled APIs (Cost
Management, Resource Graph) and for heavy snapshots (policy). A failed call is forgotten so a later caller
retries, and one caller timing out never cancels the call for the others.
"""

import asyncio
from typing import Any, Awaitable, Callable, TypeVar

T = TypeVar("T")


def _forget_failure(cache: dict, key: str):
    def done(future: "asyncio.Future") -> None:
        if (future.cancelled() or future.exception() is not None) and cache.get(key) is future:
            cache.pop(key, None)
    return done


async def memoised(context: Any, key: str, compute: Callable[[], Awaitable[T]]) -> T:
    """compute() at most once per scan for `key`; without context.cache it simply runs."""
    cache = getattr(context, "cache", None)
    if cache is None:
        return await compute()
    if key in cache:
        entry = cache[key]
        if not isinstance(entry, asyncio.Future):   # a value stored directly (tests, older callers)
            return entry
    else:
        entry = cache[key] = asyncio.ensure_future(compute())
        entry.add_done_callback(_forget_failure(cache, key))
    return await asyncio.shield(entry)
