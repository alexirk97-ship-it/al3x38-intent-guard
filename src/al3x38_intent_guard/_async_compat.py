"""Python 3.10 / 3.11+ asyncio timeout compatibility helper.

Uses zero-wrapper asyncio.timeout on Python 3.11+ with asyncio.wait_for fallback on 3.10.
Pattern reference: https://github.com/dask/distributed/issues/6211
"""
from __future__ import annotations

import asyncio
import sys
from collections.abc import Awaitable
from typing import TypeVar

T = TypeVar("T")


async def compat_wait_for(aw: Awaitable[T], timeout: float | None) -> T:
    """Awaits coroutine/awaitable with timeout via asyncio.timeout (3.11+) or wait_for (3.10)."""
    if timeout is None:
        return await aw
    if sys.version_info >= (3, 11):
        async with asyncio.timeout(timeout):
            return await aw
    return await asyncio.wait_for(aw, timeout=timeout)
