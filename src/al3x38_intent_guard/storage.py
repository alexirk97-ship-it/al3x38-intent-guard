from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol, runtime_checkable


class ShardedLockPool:
    """Pool of sharded async locks keyed by session_id (Python 3.9+ loop-safe)."""

    def __init__(self, shards: int = 256) -> None:
        self.shards = max(1, shards)
        self._guard = threading.Lock()
        self._loops: dict[int, list[asyncio.Lock]] = {}

    def get_lock(self, session_id: str) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        loop_id = id(loop)
        digest = hashlib.blake2b(session_id.encode("utf-8"), digest_size=4).digest()
        idx = int.from_bytes(digest, "big") % self.shards

        with self._guard:
            pool = self._loops.get(loop_id)
            if pool is None:
                pool = [asyncio.Lock() for _ in range(self.shards)]
                self._loops[loop_id] = pool
                if len(self._loops) > 16:
                    oldest_key = next(iter(self._loops))
                    if oldest_key != loop_id:
                        self._loops.pop(oldest_key, None)
            return pool[idx]


@runtime_checkable
class StateStore(Protocol):
    async def load_session(self, session_id: str) -> dict[str, Any] | None: ...
    async def save_session(self, session_id: str, payload: dict[str, Any]) -> None: ...
    async def delete_session(self, session_id: str) -> None: ...
    async def count_sessions(self) -> int: ...


class MemoryStateStore:
    def __init__(self) -> None:
        self._data: dict[str, dict[str, Any]] = {}

    async def load_session(self, session_id: str) -> dict[str, Any] | None:
        raw = self._data.get(session_id)
        return dict(raw) if raw is not None else None

    async def save_session(self, session_id: str, payload: dict[str, Any]) -> None:
        self._data[session_id] = dict(payload)

    async def delete_session(self, session_id: str) -> None:
        self._data.pop(session_id, None)

    async def count_sessions(self) -> int:
        return len(self._data)


class JsonFileStateStore:
    """Atomic JSON file store with configurable debounce flush."""

    def __init__(self, file_path: str | Path, flush_interval_sec: float = 0.0) -> None:
        self.path = Path(file_path)
        self.flush_interval_sec = max(0.0, float(flush_interval_sec))
        self._io_lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._dirty = False
        self._last_flush = 0.0
        self._load_from_disk()

    def _load_from_disk(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                if "sessions" in raw and isinstance(raw["sessions"], dict):
                    self._sessions = {
                        str(k): dict(v)
                        for k, v in raw["sessions"].items()
                        if isinstance(v, dict)
                    }
                else:
                    for k, v in raw.items():
                        if isinstance(v, (int, float)):
                            self._sessions[str(k)] = {
                                "trust": float(v),
                                "updated_at": time.time(),
                            }
        except (OSError, json.JSONDecodeError):
            self._sessions = {}

    def _write_atomic(self) -> None:
        with self._io_lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = {"version": "1.5.5", "sessions": self._sessions}
            data = json.dumps(payload, ensure_ascii=False, indent=2)
            fd, tmp_name = tempfile.mkstemp(
                prefix=".ig_state_", dir=str(self.path.parent)
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                for _attempt in range(5):
                    try:
                        os.replace(tmp_name, self.path)
                        break
                    except PermissionError:
                        if _attempt == 4:
                            raise
                        time.sleep(0.01)
                self._dirty = False
                self._last_flush = time.monotonic()
            except Exception:
                if os.path.exists(tmp_name):
                    os.remove(tmp_name)
                raise

    async def flush(self) -> None:
        if self._dirty:
            await asyncio.to_thread(self._write_atomic)

    async def load_session(self, session_id: str) -> dict[str, Any] | None:
        item = self._sessions.get(session_id)
        return dict(item) if item is not None else None

    async def save_session(self, session_id: str, payload: dict[str, Any]) -> None:
        self._sessions[session_id] = dict(payload)
        self._dirty = True
        now = time.monotonic()
        if (
            self.flush_interval_sec <= 0.0
            or (now - self._last_flush) >= self.flush_interval_sec
        ):
            self._last_flush = now
            await asyncio.to_thread(self._write_atomic)

    async def delete_session(self, session_id: str) -> None:
        if session_id in self._sessions:
            del self._sessions[session_id]
            self._dirty = True
            await asyncio.to_thread(self._write_atomic)

    async def count_sessions(self) -> int:
        return len(self._sessions)


class SQLStateStore:
    """Lightweight DB-API 2.0 store supporting SQLite, MySQL, and PostgreSQL."""

    def __init__(
        self,
        connect_fn: Callable[[], Any],
        table_name: str = "intent_guard_sessions",
        placeholder: str = "?",
    ) -> None:
        if not table_name.replace("_", "").isalnum():
            raise ValueError("Invalid SQL table name")
        self.connect_fn = connect_fn
        self.table_name = table_name
        self.placeholder = placeholder
        self._db_lock = threading.Lock()
        self._init_table()

    @classmethod
    def from_sqlite(
        cls, db_path: str | Path, table_name: str = "intent_guard_sessions"
    ) -> SQLStateStore:
        target = str(db_path)

        def _conn() -> sqlite3.Connection:
            c = sqlite3.connect(target, timeout=30.0, check_same_thread=False)
            c.execute("PRAGMA busy_timeout = 30000;")
            c.execute("PRAGMA journal_mode=WAL;")
            return c

        return cls(connect_fn=_conn, table_name=table_name, placeholder="?")

    def _init_table(self) -> None:
        sql = (
            f"CREATE TABLE IF NOT EXISTS {self.table_name} ("
            "session_id VARCHAR(191) PRIMARY KEY, payload_json TEXT NOT NULL, updated_at DOUBLE PRECISION NOT NULL)"
        )
        with self._db_lock:
            conn = self.connect_fn()
            try:
                cur = conn.cursor()
                cur.execute(sql)
                conn.commit()
            finally:
                conn.close()

    def _sync_load(self, session_id: str) -> dict[str, Any] | None:
        p = self.placeholder
        with self._db_lock:
            conn = self.connect_fn()
            try:
                cur = conn.cursor()
                cur.execute(
                    f"SELECT payload_json FROM {self.table_name} WHERE session_id = {p}",  # nosec B608
                    (session_id,),
                )
                row = cur.fetchone()
                if not row or not row[0]:
                    return None
                data = json.loads(row[0])
                return dict(data) if isinstance(data, dict) else None
            finally:
                conn.close()

    def _sync_save(self, session_id: str, payload: dict[str, Any]) -> None:
        p = self.placeholder
        raw_json = json.dumps(payload, ensure_ascii=False)
        now = time.time()
        with self._db_lock:
            conn = self.connect_fn()
            try:
                cur = conn.cursor()
                if "mysql" in type(conn).__module__.lower():
                    upsert_sql = (
                        f"INSERT INTO {self.table_name} (session_id, payload_json, updated_at) "  # nosec B608
                        f"VALUES ({p}, {p}, {p}) ON DUPLICATE KEY UPDATE "
                        "payload_json = VALUES(payload_json), updated_at = VALUES(updated_at)"
                    )
                else:
                    upsert_sql = (
                        f"INSERT INTO {self.table_name} (session_id, payload_json, updated_at) "  # nosec B608
                        f"VALUES ({p}, {p}, {p}) ON CONFLICT(session_id) DO UPDATE SET "
                        "payload_json = excluded.payload_json, updated_at = excluded.updated_at"
                    )
                cur.execute(upsert_sql, (session_id, raw_json, now))
                conn.commit()
            finally:
                conn.close()

    def _sync_delete(self, session_id: str) -> None:
        p = self.placeholder
        with self._db_lock:
            conn = self.connect_fn()
            try:
                cur = conn.cursor()
                cur.execute(
                    f"DELETE FROM {self.table_name} WHERE session_id = {p}",  # nosec B608
                    (session_id,),
                )
                conn.commit()
            finally:
                conn.close()

    def _sync_count(self) -> int:
        with self._db_lock:
            conn = self.connect_fn()
            try:
                cur = conn.cursor()
                cur.execute(f"SELECT COUNT(*) FROM {self.table_name}")  # nosec B608
                row = cur.fetchone()
                return int(row[0]) if row else 0
            finally:
                conn.close()

    @classmethod
    def from_postgres(
        cls,
        dsn: str,
        table_name: str = "intent_guard_sessions",
    ) -> SQLStateStore:
        """Creates a PostgreSQL StateStore using DB-API 2.0 drivers (psycopg or psycopg2)."""
        def _pg_connect() -> Any:
            try:
                import psycopg  # type: ignore[import-not-found]
                return psycopg.connect(dsn)
            except ImportError:
                try:
                    import psycopg2  # type: ignore[import-not-found]
                    return psycopg2.connect(dsn)
                except ImportError as exc:
                    raise RuntimeError("Install 'psycopg' or 'psycopg2' for PostgreSQL backend") from exc

        return cls(connect_fn=_pg_connect, table_name=table_name, placeholder="%s")

    @classmethod
    def from_mysql(
        cls,
        host: str = "127.0.0.1",
        port: int = 3306,
        user: str = "root",
        password: str = "",
        db: str = "intent_guard",
        table_name: str = "intent_guard_sessions",
    ) -> SQLStateStore:
        """Creates a MySQL/MariaDB StateStore using DB-API 2.0 drivers (pymysql or mysql-connector-python)."""
        def _mysql_connect() -> Any:
            try:
                import pymysql  # type: ignore[import-not-found]
                return pymysql.connect(host=host, port=port, user=user, password=password, database=db)
            except ImportError:
                try:
                    import mysql.connector  # type: ignore[import-not-found]
                    return mysql.connector.connect(host=host, port=port, user=user, password=password, database=db)
                except ImportError as exc:
                    raise RuntimeError("Install 'pymysql' or 'mysql-connector-python' for MySQL backend") from exc

        return cls(connect_fn=_mysql_connect, table_name=table_name, placeholder="%s")

    @classmethod
    def from_dsn(
        cls,
        dsn: str,
        table_name: str = "intent_guard_sessions",
        resilient: bool = True,
    ) -> StateStore:
        """Auto-detects SQLite, PostgreSQL, or MySQL DSN and wraps in ResilientStateStore."""
        import importlib.util
        from urllib.parse import urlparse
        low = dsn.strip().lower()
        if low.startswith(("redis://", "rediss://")):
            base: StateStore = RedisStateStore.from_url(dsn)
        elif low.startswith("postgresql+asyncpg://"):
            base = AsyncSQLStateStore.from_asyncpg(dsn, table_name=table_name)
        elif low.startswith(("postgres://", "postgresql://")):
            base = AsyncSQLStateStore.from_asyncpg(dsn, table_name=table_name) if importlib.util.find_spec("asyncpg") else cls.from_postgres(dsn, table_name=table_name)
        elif low.startswith("mysql+aiomysql://"):
            u = urlparse(dsn.replace("mysql+aiomysql://", "mysql://", 1))
            base = AsyncSQLStateStore.from_aiomysql(host=u.hostname or "127.0.0.1", port=u.port or 3306, user=u.username or "root", password=u.password or "", db=(u.path or "/intent_guard").lstrip("/") or "intent_guard", table_name=table_name)
        elif low.startswith("mysql://"):
            u = urlparse(dsn)
            base = cls.from_mysql(
                host=u.hostname or "127.0.0.1",
                port=u.port or 3306,
                user=u.username or "root",
                password=u.password or "",
                db=(u.path or "/intent_guard").lstrip("/") or "intent_guard",
                table_name=table_name,
            )
        else:
            path_part = dsn.split("://", 1)[1] if "://" in dsn else dsn
            base = cls.from_sqlite(path_part, table_name=table_name)
        return ResilientStateStore(primary=base) if resilient else base

    async def load_session(self, session_id: str) -> dict[str, Any] | None:
        return await asyncio.to_thread(self._sync_load, session_id)

    async def save_session(self, session_id: str, payload: dict[str, Any]) -> None:
        await asyncio.to_thread(self._sync_save, session_id, payload)

    async def delete_session(self, session_id: str) -> None:
        await asyncio.to_thread(self._sync_delete, session_id)

    async def count_sessions(self) -> int:
        return await asyncio.to_thread(self._sync_count)
class RedisStateStore:
    """In-memory cluster StateStore backed by Redis (DB-API / redis-py compatible)."""

    def __init__(
        self,
        client: Any,
        prefix: str = "al3x38:ig:session:",
        ttl_sec: int | None = None,
    ) -> None:
        self.client = client
        self.prefix = str(prefix)
        self.ttl_sec = int(ttl_sec) if ttl_sec is not None and int(ttl_sec) > 0 else None

    @classmethod
    def from_url(
        cls,
        url: str = "redis://127.0.0.1:6379/0",
        prefix: str = "al3x38:ig:session:",
        ttl_sec: int | None = None,
    ) -> RedisStateStore:
        try:
            import redis  # type: ignore[import-not-found]
            client = redis.Redis.from_url(url, decode_responses=True)
            return cls(client=client, prefix=prefix, ttl_sec=ttl_sec)
        except ImportError as exc:
            raise RuntimeError("Install 'redis' package for Redis backend") from exc

    def _key(self, session_id: str) -> str:
        return f"{self.prefix}{session_id}"

    async def load_session(self, session_id: str) -> dict[str, Any] | None:
        raw = await asyncio.to_thread(self.client.get, self._key(session_id))
        if not raw:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        data = json.loads(raw)
        return dict(data) if isinstance(data, dict) else None

    async def save_session(self, session_id: str, payload: dict[str, Any]) -> None:
        raw_json = json.dumps(payload, ensure_ascii=False)
        key = self._key(session_id)
        if self.ttl_sec is not None:
            await asyncio.to_thread(self.client.setex, key, self.ttl_sec, raw_json)
        else:
            await asyncio.to_thread(self.client.set, key, raw_json)

    async def delete_session(self, session_id: str) -> None:
        await asyncio.to_thread(self.client.delete, self._key(session_id))

    async def count_sessions(self) -> int:
        keys = await asyncio.to_thread(self.client.keys, f"{self.prefix}*")
        return len(keys) if keys is not None else 0

class ResilientStateStore:
    """Fault-tolerant StateStore wrapper with retry, automatic failover, and self-healing sync."""

    def __init__(
        self,
        primary: StateStore,
        fallback: StateStore | None = None,
        max_retries: int = 2,
        retry_backoff: float = 0.02,
    ) -> None:
        self.primary = primary
        self.fallback = fallback if fallback is not None else MemoryStateStore()
        self.max_retries = max(0, int(max_retries))
        self.retry_backoff = max(0.0, float(retry_backoff))
        self.degraded: bool = False
        self._dirty_sessions: set[str] = set()

    async def _call_primary(self, op_name: str, *args: Any, **kwargs: Any) -> Any:
        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                fn = getattr(self.primary, op_name)
                res = await fn(*args, **kwargs)
                self.degraded = False
                return res
            except Exception as exc:
                last_exc = exc
                if attempt < self.max_retries and self.retry_backoff > 0.0:
                    await asyncio.sleep(self.retry_backoff * (2 ** attempt))
        self.degraded = True
        assert last_exc is not None
        raise last_exc

    async def load_session(self, session_id: str) -> dict[str, Any] | None:
        try:
            data = await self._call_primary("load_session", session_id)
            if data is not None:
                await self.fallback.save_session(session_id, data)
            return data
        except Exception:
            return await self.fallback.load_session(session_id)

    async def save_session(self, session_id: str, data: dict[str, Any]) -> None:
        await self.fallback.save_session(session_id, data)
        try:
            await self._call_primary("save_session", session_id, data)
            self._dirty_sessions.discard(session_id)
        except Exception:
            self._dirty_sessions.add(session_id)

    async def delete_session(self, session_id: str) -> None:
        await self.fallback.delete_session(session_id)
        self._dirty_sessions.discard(session_id)
        try:
            await self._call_primary("delete_session", session_id)
        except Exception:
            pass

    async def count_sessions(self) -> int:
        try:
            return int(await self._call_primary("count_sessions"))
        except Exception:
            return int(await self.fallback.count_sessions())

    async def probe_and_repair(self) -> bool:
        """Verifies primary backend health and flushes pending fallback state back to primary."""
        try:
            await self._call_primary("count_sessions")
            for sid in list(self._dirty_sessions):
                cached = await self.fallback.load_session(sid)
                if cached is not None:
                    await self._call_primary("save_session", sid, cached)
                self._dirty_sessions.discard(sid)
            self.degraded = False
            return True
        except Exception:
            self.degraded = True
            return False


class AsyncSQLStateStore:
    """Native non-blocking SQL StateStore backed by asyncpg (PostgreSQL) or aiomysql (MySQL)."""

    def __init__(self, pool_factory: Callable[[], Any], dialect: str = "postgres", table_name: str = "intent_guard_sessions") -> None:
        if dialect not in ("postgres", "mysql"):
            raise ValueError("dialect must be 'postgres' or 'mysql'")
        if not table_name.replace("_", "").isalnum():
            raise ValueError("Invalid SQL table_name")
        self.pool_factory, self.dialect, self.table_name = pool_factory, dialect, table_name
        self._pool: Any = None
        self._pool_loop_id: int | None = None
        self._lock: asyncio.Lock | None = None
        self._lock_loop_id: int | None = None

    async def _ensure_pool(self) -> Any:
        lid = id(asyncio.get_running_loop())
        if self._pool is not None and self._pool_loop_id == lid:
            return self._pool
        if self._lock is None or self._lock_loop_id != lid:
            self._lock, self._lock_loop_id = asyncio.Lock(), lid
        async with self._lock:
            if self._pool is not None and self._pool_loop_id == lid:
                return self._pool
            pool = await self.pool_factory()
            ddl = f"CREATE TABLE IF NOT EXISTS {self.table_name} (session_id VARCHAR(255) PRIMARY KEY, payload_json TEXT NOT NULL, updated_at DOUBLE PRECISION NOT NULL)"
            async with pool.acquire() as conn:
                if self.dialect == "postgres":
                    await conn.execute(ddl)
                else:
                    async with conn.cursor() as cur:
                        await cur.execute(ddl)
                    await conn.commit()
            self._pool, self._pool_loop_id = pool, lid
            return pool

    async def load_session(self, session_id: str) -> dict[str, Any] | None:
        pool = await self._ensure_pool()
        async with pool.acquire() as conn:
            if self.dialect == "postgres":
                row = await conn.fetchrow(f"SELECT payload_json FROM {self.table_name} WHERE session_id = $1", session_id)  # nosec B608
            else:
                async with conn.cursor() as cur:
                    await cur.execute(f"SELECT payload_json FROM {self.table_name} WHERE session_id = %s", (session_id,))  # nosec B608
                    row = await cur.fetchone()
        if not row:
            return None
        raw = row[0] if not isinstance(row, dict) else row.get("payload_json")
        data = json.loads(raw) if isinstance(raw, str) else None
        return dict(data) if isinstance(data, dict) else None

    async def save_session(self, session_id: str, payload: dict[str, Any]) -> None:
        pool = await self._ensure_pool()
        raw_json, now = json.dumps(payload, ensure_ascii=False), time.time()
        async with pool.acquire() as conn:
            if self.dialect == "postgres":
                await conn.execute(f"INSERT INTO {self.table_name} (session_id, payload_json, updated_at) VALUES ($1, $2, $3) ON CONFLICT (session_id) DO UPDATE SET payload_json = EXCLUDED.payload_json, updated_at = EXCLUDED.updated_at", session_id, raw_json, now)  # nosec B608
            else:
                async with conn.cursor() as cur:
                    await cur.execute(f"INSERT INTO {self.table_name} (session_id, payload_json, updated_at) VALUES (%s, %s, %s) ON DUPLICATE KEY UPDATE payload_json = VALUES(payload_json), updated_at = VALUES(updated_at)", (session_id, raw_json, now))  # nosec B608
                await conn.commit()

    async def delete_session(self, session_id: str) -> None:
        pool = await self._ensure_pool()
        async with pool.acquire() as conn:
            if self.dialect == "postgres":
                await conn.execute(f"DELETE FROM {self.table_name} WHERE session_id = $1", session_id)  # nosec B608
            else:
                async with conn.cursor() as cur:
                    await cur.execute(f"DELETE FROM {self.table_name} WHERE session_id = %s", (session_id,))  # nosec B608
                await conn.commit()

    async def count_sessions(self) -> int:
        pool = await self._ensure_pool()
        async with pool.acquire() as conn:
            if self.dialect == "postgres":
                row = await conn.fetchrow(f"SELECT COUNT(*) FROM {self.table_name}")  # nosec B608
            else:
                async with conn.cursor() as cur:
                    await cur.execute(f"SELECT COUNT(*) FROM {self.table_name}")  # nosec B608
                    row = await cur.fetchone()
        return int(row[0]) if row else 0

    async def close(self) -> None:
        if self._pool is not None:
            for m in ("close", "wait_closed"):
                fn = getattr(self._pool, m, None)
                if callable(fn):
                    r = fn()
                    if asyncio.iscoroutine(r):
                        await r
            self._pool = self._pool_loop_id = None

    @classmethod
    def from_asyncpg(cls, dsn: str, table_name: str = "intent_guard_sessions", min_size: int = 2, max_size: int = 20) -> AsyncSQLStateStore:
        clean = dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
        async def _fac() -> Any:
            import asyncpg  # type: ignore[import-not-found]
            return await asyncpg.create_pool(clean, min_size=min_size, max_size=max_size)
        return cls(_fac, "postgres", table_name)

    @classmethod
    def from_aiomysql(cls, host: str = "127.0.0.1", port: int = 3306, user: str = "root", password: str = "", db: str = "intent_guard", table_name: str = "intent_guard_sessions", minsize: int = 2, maxsize: int = 20) -> AsyncSQLStateStore:
        async def _fac() -> Any:
            import aiomysql  # type: ignore[import-not-found]
            return await aiomysql.create_pool(host=host, port=port, user=user, password=password, db=db, minsize=minsize, maxsize=maxsize)
        return cls(_fac, "mysql", table_name)
