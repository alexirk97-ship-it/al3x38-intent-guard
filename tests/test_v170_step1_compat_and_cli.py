from __future__ import annotations

import asyncio

import pytest

from al3x38_intent_guard._async_compat import compat_wait_for


@pytest.mark.asyncio
async def test_compat_wait_for_success_none_and_timeout() -> None:
    async def _fast() -> int:
        await asyncio.sleep(0.01)
        return 42

    async def _slow() -> int:
        await asyncio.sleep(2.0)
        return 0

    assert await compat_wait_for(_fast(), timeout=1.0) == 42
    assert await compat_wait_for(_fast(), timeout=None) == 42
    with pytest.raises(TimeoutError):
        await compat_wait_for(_slow(), timeout=0.05)
