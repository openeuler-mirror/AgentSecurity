"""Collector orchestrator: runs all collectors in parallel via ThreadPoolExecutor."""

import asyncio
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from threading import Lock

from loguru import logger

from agent_gate.shared.config import get_config
from agent_gate.shared.server.models import SystemContext, OsInfo, ResourceInfo, ProcessInfo, NetworkInfo, UserInfo
from .hostname_cache import HostnamePublicIpCache
from .system_info import SystemInfoCollector
from .process_info import ProcessInfoCollector
from .env_info import get_env_collector
from .network_info import NetworkInfoCollector
from .user_info import UserInfoCollector


class _CollectorPool:
    def __init__(self, size: int):
        self._size = size
        # One kind can use the whole pool only when there is a single worker.
        self._kind_limit = max(1, size - 1)
        self._executor = ThreadPoolExecutor(max_workers=size, thread_name_prefix="gate-collector")
        self._lock = Lock()
        self._active = 0
        self._active_by_kind: dict[str | None, int] = {}
        self._waiting: dict[asyncio.Future[None], str | None] = {}

    def _claim(self, kind: str | None) -> bool:
        active = self._active_by_kind.get(kind, 0)
        if self._active >= self._size or (kind is not None and active >= self._kind_limit):
            return False
        self._active += 1
        self._active_by_kind[kind] = active + 1
        return True

    def _unclaim(self, kind: str | None) -> None:
        self._active -= 1
        active = self._active_by_kind[kind] - 1
        if active:
            self._active_by_kind[kind] = active
        else:
            del self._active_by_kind[kind]

    async def run(self, fn: Callable[[], dict], *, kind: str | None = None) -> dict:
        loop = asyncio.get_running_loop()
        ready = None
        with self._lock:
            if not self._claim(kind):
                ready = loop.create_future()
                self._waiting[ready] = kind

        if ready is not None:
            try:
                await ready
            except asyncio.CancelledError:
                if ready.cancelled():
                    with self._lock:
                        self._waiting.pop(ready, None)
                else:
                    self._release(kind)
                raise

        return await asyncio.wrap_future(self._submit(fn, kind))

    def submit_nowait(self, fn: Callable[[], dict], *, kind: str) -> Future[dict] | None:
        with self._lock:
            if not self._claim(kind):
                return None
        return self._submit(fn, kind)

    def _submit(self, fn: Callable[[], dict], kind: str | None) -> Future[dict]:
        try:
            work = self._executor.submit(fn)
        except BaseException:
            self._release(kind)
            raise
        # A request timeout cancels its wait. Running work keeps its slot until completion.
        work.add_done_callback(lambda _: self._release(kind))
        return work

    def _release(self, kind: str | None) -> None:
        with self._lock:
            self._unclaim(kind)
            while self._waiting:
                for ready, waiter_kind in self._waiting.items():
                    if self._claim(waiter_kind):
                        break
                else:
                    return
                del self._waiting[ready]
                try:
                    ready.get_loop().call_soon_threadsafe(self._wake, ready, waiter_kind)
                except RuntimeError:  # The waiting loop has already closed.
                    self._unclaim(waiter_kind)
                    continue
                # Keep the slot reserved until this waiter runs or passes it on.
                return

    def _wake(self, ready: asyncio.Future[None], kind: str | None) -> None:
        if ready.cancelled():
            self._release(kind)
        else:
            ready.set_result(None)


_pool: _CollectorPool | None = None
_pool_lock = Lock()


def _get_pool(size: int) -> _CollectorPool:
    global _pool
    with _pool_lock:
        if _pool is None:
            _pool = _CollectorPool(size)
        return _pool


class CollectorOrchestrator:
    """Orchestrates parallel system context collection.

    Runs all 5 collectors in a thread pool with per-collector timeout.
    Falls back to empty data when a collector fails or times out.
    """

    def __init__(self):
        cfg = get_config().collector
        timeout = cfg.get("timeout")
        self._timeout = 5.0 if timeout is None else timeout
        self._pool_size = cfg.get("pool_size", 5)
        self._enabled = {
            "system_info": cfg.get("system_info", True),
            "process_info": cfg.get("process_info", True),
            "env_info": cfg.get("env_info", True),
            "network_info": cfg.get("network_info", True),
            "user_info": cfg.get("user_info", True),
        }

    def _collectors(self, network_collector: Callable[[], dict]) -> list[tuple[str, Callable[[], dict]]]:
        collectors = []
        if self._enabled["system_info"]:
            collectors.append(("system_info", SystemInfoCollector.collect))
        if self._enabled["process_info"]:
            collectors.append(("process_info", ProcessInfoCollector.collect))
        if self._enabled["env_info"]:
            collectors.append(("env_info", get_env_collector().collect))
        if self._enabled["network_info"]:
            collectors.append(("network_info", network_collector))
        if self._enabled["user_info"]:
            collectors.append(("user_info", UserInfoCollector.collect))
        return collectors

    def collect(self) -> SystemContext:
        start = time.monotonic()
        collectors = self._collectors(NetworkInfoCollector.collect)
        if not collectors:
            return SystemContext()

        with ThreadPoolExecutor(max_workers=min(len(collectors), self._pool_size)) as executor:
            futures = {
                executor.submit(fn): name
                for name, fn in collectors
            }
            results = self._read_results(futures)
        return self._merge_results(results, start)

    async def collect_async(self, hostname_cache: HostnamePublicIpCache) -> SystemContext:
        start = time.monotonic()
        collectors = self._collectors(NetworkInfoCollector.collect_local)
        if not collectors:
            return SystemContext()

        pool = _get_pool(self._pool_size)
        if self._timeout == 0:
            results = self._collect_nowait(pool, collectors, hostname_cache)
            return self._merge_results(results, start)

        results = {}
        futures = []
        network_deadline = float("inf")

        def get_network_deadline() -> float:
            return network_deadline

        try:
            for name, fn in collectors:
                if name == "network_info":
                    work = self._collect_network(pool, fn, hostname_cache, get_network_deadline)
                else:
                    work = pool.run(fn, kind=name)
                futures.append((name, asyncio.create_task(work)))
            for name, future in futures:
                try:
                    if name == "network_info":
                        # DNS can already be in flight when the network wait starts.
                        network_deadline = time.monotonic() + self._timeout
                    results[name] = await asyncio.wait_for(future, self._timeout)
                except asyncio.TimeoutError:
                    logger.warning(f"Collector '{name}' timed out after {self._timeout}s")
                except Exception as e:
                    logger.warning(f"Collector '{name}' failed: {e}")
        finally:
            for _, future in futures:
                future.cancel()
            await asyncio.gather(*(future for _, future in futures), return_exceptions=True)
        return self._merge_results(results, start)

    def _collect_nowait(
        self,
        pool: _CollectorPool,
        collectors: list[tuple[str, Callable[[], dict]]],
        hostname_cache: HostnamePublicIpCache,
    ) -> dict[str, dict]:
        futures = {}
        results = {}
        collect_env = None
        for name, fn in collectors:
            if name == "env_info":
                collect_env = fn
                continue
            future = pool.submit_nowait(fn, kind=name)
            if future is not None:
                futures[future] = name

        # The filtered environment is available in memory without a worker wait.
        if collect_env is not None:
            try:
                results["env_info"] = collect_env()
            except Exception as e:
                logger.warning(f"Collector 'env_info' failed: {e}")

        results.update(self._read_results(futures))
        if "network_info" in results:
            public_ip = hostname_cache.peek()
            if public_ip is None:
                del results["network_info"]
            else:
                results["network_info"]["network"]["has_public_ip"] = public_ip
        return results

    def _read_results(self, futures: dict[Future[dict], str]) -> dict[str, dict]:
        results = {}
        for future, name in futures.items():
            try:
                results[name] = future.result(timeout=self._timeout)
            except FutureTimeoutError:
                logger.warning(f"Collector '{name}' timed out after {self._timeout}s")
            except Exception as e:
                logger.warning(f"Collector '{name}' failed: {e}")
        return results

    @staticmethod
    async def _collect_network(
        pool: _CollectorPool,
        collect_local: Callable[[], dict],
        hostname_cache: HostnamePublicIpCache,
        deadline: Callable[[], float],
    ) -> dict:
        data = await pool.run(collect_local, kind="network_info")
        data["network"]["has_public_ip"] = await hostname_cache.resolve(deadline)
        return data

    @staticmethod
    def _merge_results(results: dict[str, dict], start: float) -> SystemContext:
        context = SystemContext()
        for data in results.values():
            if "os" in data:
                context.os = OsInfo(**data["os"]) if data["os"] else OsInfo()
            if "resources" in data:
                context.resources = ResourceInfo(**data["resources"]) if data["resources"] else ResourceInfo()
            if "process" in data:
                context.process = ProcessInfo(**data["process"]) if data["process"] else ProcessInfo()
            if "network" in data:
                context.network = NetworkInfo(**data["network"]) if data["network"] else NetworkInfo()
            if "user" in data:
                context.user = UserInfo(**data["user"]) if data["user"] else UserInfo()
            if "env" in data:
                context.env = data["env"]

        elapsed = (time.monotonic() - start) * 1000
        logger.debug(f"Collection completed in {elapsed:.1f}ms")
        return context


# Singleton
_orchestrator: CollectorOrchestrator | None = None


def get_orchestrator() -> CollectorOrchestrator:
    global _orchestrator
    if _orchestrator is None:
        _orchestrator = CollectorOrchestrator()
    return _orchestrator
