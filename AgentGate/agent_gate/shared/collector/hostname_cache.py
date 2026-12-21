"""Share the local hostname lookup among requests in a Gate service."""

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from queue import SimpleQueue
from threading import Lock, Thread

from .network_info import _get_hostname, _resolve_public_ip


_TTL_SECONDS = 30.0


@dataclass
class _Lookup:
    hostname: str
    done: asyncio.Future[tuple[bool | None, float] | None]
    deadlines: dict[object, Callable[[], float]] = field(default_factory=dict)
    discarded: bool = False


class HostnamePublicIpCache:
    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._hostname: str | None = None
        self._cached: tuple[bool, float] | None = None
        self._lookup: _Lookup | None = None
        self._jobs: SimpleQueue[_Lookup | None] = SimpleQueue()
        self._worker: Thread | None = None
        self._posting_lock = Lock()
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def peek(self) -> bool | None:
        """Read a valid flag for the current hostname without starting a lookup."""
        if self._closed or self._cached is None or self._hostname != _get_hostname():
            return None
        return self._cached_value()

    def _cached_value(self) -> bool | None:
        if self._cached is None:
            return None
        value, expires_at = self._cached
        return value if self._clock() < expires_at else None

    async def resolve(self, deadline: float | Callable[[], float]) -> bool:
        """Wait for the flag under the caller's network collection timeout."""
        def get_deadline() -> float:
            return deadline() if callable(deadline) else deadline

        while not self._closed:
            now = time.monotonic()
            if now >= get_deadline():
                raise asyncio.TimeoutError
            hostname = _get_hostname()
            if hostname != self._hostname:
                self._hostname = hostname
                self._cached = None
                if self._lookup is not None:
                    self._lookup.discarded = True
            if hostname is None:
                return False
            cached = self._cached_value()
            if cached is not None:
                return cached

            lookup = self._lookup
            if lookup is None:
                if self._worker is None:
                    worker = Thread(target=self._run, name="gate-hostname-resolver", daemon=True)
                    worker.start()
                    self._worker = worker
                lookup = _Lookup(hostname, asyncio.get_running_loop().create_future())
                self._lookup = lookup
                self._jobs.put(lookup)
            elif lookup.discarded or not any(now < end() for end in lookup.deadlines.values()):
                lookup.discarded = True
                await asyncio.shield(lookup.done)
                continue

            waiter = object()
            lookup.deadlines[waiter] = get_deadline
            try:
                result = await asyncio.shield(lookup.done)
            finally:
                del lookup.deadlines[waiter]
                if not lookup.deadlines and not lookup.done.done():
                    lookup.discarded = True

            if result is None:
                return False
            if lookup.discarded or hostname != _get_hostname():
                continue
            value, finished_at = result
            if finished_at >= get_deadline():
                raise asyncio.TimeoutError
            return bool(value)
        return False

    def _run(self) -> None:
        while True:
            lookup = self._jobs.get()
            if lookup is None or self._closed:
                return
            value = _resolve_public_ip(lookup.hostname)
            finished_at = time.monotonic()
            expires_at = self._clock() + _TTL_SECONDS
            with self._posting_lock:
                if self._closed:
                    return
                try:
                    lookup.done.get_loop().call_soon_threadsafe(
                        self._finish, lookup, value, finished_at, expires_at,
                    )
                except RuntimeError:  # The application loop has already closed.
                    return
            del lookup

    def _finish(
        self, lookup: _Lookup, value: bool | None, finished_at: float, expires_at: float,
    ) -> None:
        if self._closed:
            return
        self._lookup = None
        # A resolver result and waiter cancellation can reach the loop in either order.
        if not any(finished_at < deadline() for deadline in lookup.deadlines.values()):
            lookup.discarded = True
        if lookup.hostname != _get_hostname():
            lookup.discarded = True
        if not lookup.discarded and value is not None:
            self._cached = (value, expires_at)
        lookup.done.set_result((value, finished_at))

    def close(self) -> None:
        with self._posting_lock:
            if self._closed:
                return
            self._closed = True
        self._cached = None
        if self._lookup is not None:
            self._lookup.done.set_result(None)
            self._lookup = None
        if self._worker is not None:
            self._jobs.put(None)
