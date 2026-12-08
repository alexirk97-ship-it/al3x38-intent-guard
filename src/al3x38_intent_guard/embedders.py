from __future__ import annotations

import asyncio
import hashlib
import json
import os
import threading
import urllib.error
import urllib.request
from collections import OrderedDict
from typing import Protocol

import numpy as np


class EmbedderError(RuntimeError):
    """Исключение при сбое получения векторного представления."""


class Embedder(Protocol):
    async def get_vector(self, text: str) -> np.ndarray: ...


class LRUEmbedderCache:
    """Two-contour SHA-256 LRU cache (clean store + isolated threat quarantine store)."""

    def __init__(
        self, backend: Embedder, capacity: int = 512, threat_capacity: int = 128
    ):
        self.backend = backend
        self.capacity = max(1, capacity)
        self.threat_capacity = max(1, threat_capacity)
        self._clean_store: OrderedDict[str, np.ndarray] = OrderedDict()
        self._threat_store: OrderedDict[str, np.ndarray] = OrderedDict()
        self._lock = threading.Lock()
        self._inflight: dict[str, asyncio.Future[np.ndarray]] = {}

    @staticmethod
    def _hash_key(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()

    def clear(self, include_threats: bool = False) -> None:
        """Очищает кэш векторов для освобождения ОЗУ."""
        with self._lock:
            self._clean_store.clear()
            if include_threats:
                self._threat_store.clear()

    def quarantine(self, text: str) -> None:
        if not text or not text.strip():
            return
        key = self._hash_key(text)
        with self._lock:
            vec = self._clean_store.pop(key, None)
            if vec is not None:
                self._threat_store[key] = vec
                self._threat_store.move_to_end(key)
                if len(self._threat_store) > self.threat_capacity:
                    self._threat_store.popitem(last=False)

    async def get_vector(self, text: str) -> np.ndarray:
        if not text or not text.strip():
            return np.zeros(1, dtype=np.float64)
        key = self._hash_key(text)
        loop = asyncio.get_running_loop()
        is_owner = False
        with self._lock:
            if key in self._clean_store:
                self._clean_store.move_to_end(key)
                return self._clean_store[key]
            if key in self._threat_store:
                self._threat_store.move_to_end(key)
                return self._threat_store[key]
            fut = self._inflight.get(key)
            if fut is None or fut.get_loop() is not loop:
                fut = loop.create_future()
                self._inflight[key] = fut
                is_owner = True
        if not is_owner:
            return await asyncio.shield(fut)
        try:
            vec = await self.backend.get_vector(text)
            with self._lock:
                self._clean_store[key] = vec
                if len(self._clean_store) > self.capacity:
                    self._clean_store.popitem(last=False)
                self._inflight.pop(key, None)
            if not fut.done():
                fut.set_result(vec)
            return vec
        except BaseException as exc:
            with self._lock:
                self._inflight.pop(key, None)
            if not fut.done():
                fut.set_exception(exc)
            raise


class OpenAICompatEmbedder:
    """Адаптер для OpenAI API, LM Studio, vLLM, LocalAI и совместимых прокси."""

    def __init__(
        self,
        base_url: str = "http://localhost:1234/v1",
        api_key: str = "local",
        model: str = "nomic-embed-text",
        timeout: float = 10.0,
    ):
        self.endpoint = f"{base_url.rstrip('/')}/embeddings"
        self.api_key = api_key
        self.model = model
        self.timeout = timeout

    async def get_vector(self, text: str) -> np.ndarray:
        def _fetch() -> np.ndarray:
            body = json.dumps({"input": text, "model": self.model}).encode("utf-8")
            req = urllib.request.Request(
                self.endpoint,
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self.api_key}",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as res:
                    raw = json.loads(res.read().decode("utf-8"))
                    items = raw.get("data", [])
                    if not items or "embedding" not in items[0]:
                        raise EmbedderError(
                            f"Некорректный формат ответа от {self.endpoint}"
                        )
                    return np.array(items[0]["embedding"], dtype=np.float64)
            except (urllib.error.URLError, json.JSONDecodeError, TimeoutError, OSError) as err:
                raise EmbedderError(
                    f"Ошибка сети при обращении к {self.endpoint}: {err}"
                ) from err

        return await asyncio.to_thread(_fetch)


class OllamaLocalEmbedder:
    """Адаптер для локального сервера Ollama (/api/embeddings)."""

    def __init__(
        self,
        host: str = "http://localhost:11434",
        model: str = "bge-m3",
        timeout: float = 10.0,
    ):
        self.endpoint = f"{host.rstrip('/')}/api/embeddings"
        self.model = model
        self.timeout = timeout

    async def get_vector(self, text: str) -> np.ndarray:
        def _fetch() -> np.ndarray:
            body = json.dumps({"model": self.model, "prompt": text}).encode("utf-8")
            req = urllib.request.Request(
                self.endpoint,
                data=body,
                headers={"Content-Type": "application/json"},
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as res:
                    raw = json.loads(res.read().decode("utf-8"))
                    if "embedding" not in raw:
                        raise EmbedderError(
                            f"Ключ 'embedding' отсутствует в ответе Ollama: {raw}"
                        )
                    return np.array(raw["embedding"], dtype=np.float64)
            except (urllib.error.URLError, json.JSONDecodeError, TimeoutError, OSError) as err:
                raise EmbedderError(
                    f"Ollama недоступна по адресу {self.endpoint}: {err}"
                ) from err

        return await asyncio.to_thread(_fetch)


class OfflineFastEmbedder:
    """Автономный офлайн-драйвер на базе ONNX (требует pip install al3x38-intent-guard[offline])."""

    def __init__(
        self,
        model_name: str = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2",
        cache_dir: str | None = None,
        local_files_only: bool = False,
    ):
        try:
            from fastembed import TextEmbedding
        except ImportError as err:
            raise ImportError(
                "Для автономного режима установите пакет с опцией offline: "
                "pip install al3x38-intent-guard[offline]"
            ) from err

        if local_files_only:
            os.environ["HF_HUB_OFFLINE"] = "1"

        kwargs = {"model_name": model_name}
        if cache_dir:
            kwargs["cache_dir"] = cache_dir
        if local_files_only:
            kwargs["local_files_only"] = True  # type: ignore[assignment]

        try:
            self._engine = TextEmbedding(**kwargs)  # type: ignore[arg-type]
        except TypeError:
            kwargs.pop("local_files_only", None)
            self._engine = TextEmbedding(**kwargs)  # type: ignore[arg-type]

    async def get_vector(self, text: str) -> np.ndarray:
        def _run() -> np.ndarray:
            vec = next(iter(self._engine.embed([text])))
            return np.array(vec, dtype=np.float64)

        return await asyncio.to_thread(_run)
