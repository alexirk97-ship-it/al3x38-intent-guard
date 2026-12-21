from __future__ import annotations

import asyncio
import sys
import types
from unittest.mock import patch

import pytest

from al3x38_intent_guard import AsyncSQLStateStore, ResilientStateStore, SQLStateStore


class _Conn:
    def __init__(self, rows: dict[str, str]) -> None:
        self.rows = rows
        self._res = None

    async def execute(self, sql: str, *a: object) -> None:
        p = a[0] if len(a) == 1 and isinstance(a[0], tuple) else a
        if sql.startswith("INSERT"):
            self.rows[str(p[0])] = str(p[1])
        elif sql.startswith("DELETE"):
            self.rows.pop(str(p[0]), None)
        elif "COUNT" in sql:
            self._res = (len(self.rows),)
        elif sql.startswith("SELECT"):
            self._res = (self.rows[str(p[0])],) if str(p[0]) in self.rows else None

    async def fetchrow(self, sql: str, *a: object):
        await self.execute(sql, *a)
        return self._res

    def cursor(self):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None

    async def fetchone(self):
        return self._res

    async def commit(self):
        pass


class _Pool:
    def __init__(self) -> None:
        self.rows: dict[str, str] = {}
        self.closed = False

    def acquire(self):
        return _Conn(self.rows)

    async def close(self):
        self.closed = True

    async def wait_closed(self):
        pass


@pytest.mark.parametrize("dialect", ["postgres", "mysql"])
async def test_async_sql_crud(dialect: str) -> None:
    pool = _Pool()
    st = AsyncSQLStateStore(lambda: asyncio.sleep(0, result=pool), dialect=dialect)
    assert await st.load_session("x") is None
    assert await st.count_sessions() == 0
    await st.save_session("u1", {"trust": 0.9})
    assert await st.load_session("u1") == {"trust": 0.9}
    assert await st.count_sessions() == 1
    await st.delete_session("u1")
    assert await st.count_sessions() == 0
    await st.close()
    assert pool.closed


def test_async_sql_dsn_and_factories() -> None:
    s1 = SQLStateStore.from_dsn("postgresql+asyncpg://u:p@localhost:5432/g")
    assert isinstance(s1, ResilientStateStore) and isinstance(s1.primary, AsyncSQLStateStore)
    s2 = SQLStateStore.from_dsn("mysql+aiomysql://u:p@localhost:3306/g", resilient=False)
    assert isinstance(s2, AsyncSQLStateStore) and s2.dialect == "mysql"
    fp, fm = types.ModuleType("asyncpg"), types.ModuleType("aiomysql")
    p_pg, p_my = _Pool(), _Pool()
    fp.create_pool = lambda *a, **k: asyncio.sleep(0, result=p_pg)  # type: ignore[attr-defined]
    fm.create_pool = lambda *a, **k: asyncio.sleep(0, result=p_my)  # type: ignore[attr-defined]
    with patch.dict(sys.modules, {"asyncpg": fp, "aiomysql": fm}):
        assert AsyncSQLStateStore.from_asyncpg("postgresql+asyncpg://u:p@127.0.0.1/g").dialect == "postgres"
        assert AsyncSQLStateStore.from_aiomysql().dialect == "mysql"
