import asyncio
import json
import socket
import threading
import time
from contextlib import asynccontextmanager
from itertools import count
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from agent_gate.shared import collector
from agent_gate.shared.collector import network_info
from agent_gate.shared.config import Config
from agent_gate.shared.normalizer import Normalizer
from agent_gate.shared.server import routes
from agent_gate.shared.server.app import create_app
from agent_gate.shared.server.models import NetworkInfo
from agent_gate.shared.storage.db import Database
from agent_gate.shared.storage.repository import Repository


@pytest.fixture
def open_gate(tmp_path, monkeypatch):
    config = {
        "system_info": True,
        "process_info": False,
        "env_info": False,
        "network_info": True,
        "user_info": False,
    }
    monkeypatch.setattr(collector, "get_config", lambda: SimpleNamespace(collector=config))
    monkeypatch.setattr(collector, "_orchestrator", None)
    monkeypatch.setattr(collector.SystemInfoCollector, "collect", lambda: {
        "os": {"system": "linux", "hostname": "gate-os"},
    })
    monkeypatch.setattr(routes, "_review_counter", 0)
    monkeypatch.setenv("AGENT_GATE_POOL_BIZ", "16")
    monkeypatch.setattr(socket, "gethostname", lambda: "gate-host")
    monkeypatch.setattr(network_info, "_get_interfaces", lambda: ["test0"])
    monkeypatch.setattr(network_info, "_count_active_connections", lambda: 7)

    @asynccontextmanager
    async def connect(*, timeout=5.0, enabled=True, clock=None):
        config.update(timeout=timeout, network_info=enabled)
        db = Database(str(tmp_path / "audit.db"))
        db.init_schema()
        repo = Repository(db)
        analyze = AsyncMock(return_value={"decision": "Allow"})
        health = AsyncMock(return_value={"moss_status": "ok", "moss_version": "0.1"})
        app = create_app()
        if clock is not None:
            from agent_gate.shared.collector.hostname_cache import HostnamePublicIpCache

            app.state.hostname_cache = HostnamePublicIpCache(clock=clock)
        app.dependency_overrides[routes.get_repo] = lambda: repo
        app.dependency_overrides[routes.get_normalizer] = lambda: Normalizer(repo)
        app.dependency_overrides[routes.get_moss_client] = lambda: SimpleNamespace(
            analyze=analyze, health=health, close=AsyncMock(),
        )
        try:
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app), base_url="http://gate.test",
                ) as client:
                    yield client, repo, analyze
        finally:
            db.close()

    return connect


async def _analyze(client, session_id):
    return await client.post("/api/v1/analyze", json={
        "agent_type": "generic",
        "instance_id": "cache-test",
        "session_id": session_id,
        "tool_name": "bash",
        "command": "pwd",
        "metadata": {"hostname": "caller-host"},
    })


def _addresses(ip):
    if ":" in ip:
        return [(socket.AF_INET6, socket.SOCK_STREAM, 0, "", (ip, 0, 0, 0))]
    return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (ip, 0))]


def _assert_recorded_network(response, repo, session_id):
    assert response.status_code == 200
    assert response.json()["decision"] == "Allow"
    network = response.json()["collected_context"]["network"]
    assert network == json.loads(repo.get_latest_snapshot(session_id)["network_info"])
    return network


@pytest.mark.parametrize(
    ("yaml_timeout", "env_timeout", "wait_seconds"),
    [
        ("null", None, 5), ("5", None, 5), ("0.25", None, 0.25), ("0", None, 0),
        ("null", "0.25", 0.25), ("5", "0.25", 0.25),
    ],
)
async def test_config_timeout_preserves_explicit_network_waits(
    open_gate, tmp_path, monkeypatch, yaml_timeout, env_timeout, wait_seconds,
):
    path = tmp_path / "agent_gate.yaml"
    path.write_text(
        "collector:\n"
        "  system_info: false\n"
        "  process_info: false\n"
        "  env_info: false\n"
        "  network_info: true\n"
        "  user_info: false\n"
        f"  timeout: {yaml_timeout}\n",
    )
    for name in ("SYSTEM_INFO", "PROCESS_INFO", "ENV_INFO", "NETWORK_INFO", "USER_INFO", "TIMEOUT"):
        monkeypatch.delenv(f"AGENT_GATE_COLLECTOR_{name}", raising=False)
    if env_timeout is not None:
        monkeypatch.setenv("AGENT_GATE_COLLECTOR_TIMEOUT", env_timeout)
    config = Config(path)
    monkeypatch.setattr(collector, "get_config", lambda: config)
    monkeypatch.setattr(socket, "getaddrinfo", lambda name, port: _addresses("192.0.2.10"))
    wait_budgets = []

    async def record_wait_for(awaitable, timeout):
        wait_budgets.append(timeout)
        return await asyncio.wait_for(awaitable, timeout)

    collector_asyncio = SimpleNamespace(**{**vars(asyncio), "wait_for": record_wait_for})
    monkeypatch.setattr(collector, "asyncio", collector_asyncio)

    async with open_gate() as (client, repo, _):
        response = await _analyze(client, "yaml-timeout")
        expected = NetworkInfo()
        if wait_seconds:
            expected = NetworkInfo(interfaces=["test0"], active_connections=7, has_public_ip=True)
        assert _assert_recorded_network(response, repo, "yaml-timeout") == expected.model_dump()
        assert wait_budgets == ([wait_seconds] if wait_seconds else [])


async def test_private_results_are_cached_for_30_seconds_without_renewal(open_gate, monkeypatch):
    hostname = "gate-host"
    now = 100.0
    ip = "10.0.0.1"
    lookups = []

    def resolve(name, port):
        nonlocal now
        assert port is None
        lookups.append(name)
        if len(lookups) == 1:
            now = 102.0
        return _addresses(ip)

    monkeypatch.setattr(socket, "gethostname", lambda: hostname)
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    async with open_gate(clock=lambda: now) as (client, repo, analyze):
        response = await _analyze(client, "private")
        assert _assert_recorded_network(response, repo, "private")["has_public_ip"] is False

        now = 131.99
        ip = "192.0.2.10"
        response = await _analyze(client, "still-private")
        assert _assert_recorded_network(response, repo, "still-private")["has_public_ip"] is False
        assert lookups == ["gate-host"]

        now = 132.0
        response = await _analyze(client, "expired")
        assert _assert_recorded_network(response, repo, "expired")["has_public_ip"] is True

        hostname = "renamed-host"
        ip = "172.31.0.1"
        response = await _analyze(client, "renamed")
        assert _assert_recorded_network(response, repo, "renamed")["has_public_ip"] is False
        assert lookups == ["gate-host", "gate-host", "renamed-host"]
        assert analyze.await_count == 4


async def test_resolution_failure_is_not_cached_and_keeps_fresh_network_fields(open_gate, monkeypatch):
    lookups = []

    def resolve(name, port):
        lookups.append(name)
        if len(lookups) == 1:
            raise socket.gaierror("temporary resolution error")
        return _addresses("::1")

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    async with open_gate() as (client, repo, _):
        response = await _analyze(client, "failed")
        assert _assert_recorded_network(response, repo, "failed") == {
            "interfaces": ["test0"], "active_connections": 7, "has_public_ip": False,
        }

        monkeypatch.setattr(network_info, "_get_interfaces", lambda: ["test1"])
        monkeypatch.setattr(network_info, "_count_active_connections", lambda: 9)
        response = await _analyze(client, "ipv6")
        assert _assert_recorded_network(response, repo, "ipv6") == {
            "interfaces": ["test1"], "active_connections": 9, "has_public_ip": True,
        }
        assert lookups == ["gate-host", "gate-host"]


async def test_concurrent_analysis_shares_hostname_lookup_and_keeps_per_request_snapshots(
    open_gate, monkeypatch,
):
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    local_reads_done = asyncio.Event()
    release = threading.Event()
    connection_counts = count(1)
    lookups = []

    def resolve(name, port):
        lookups.append(name)
        loop.call_soon_threadsafe(started.set)
        release.wait(2)
        return _addresses("192.0.2.10")

    def count_connections():
        value = next(connection_counts)
        if value == 16:
            loop.call_soon_threadsafe(local_reads_done.set)
        return value

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(network_info, "_count_active_connections", count_connections)
    async with open_gate() as (client, repo, analyze):
        sessions = [f"concurrent-{i}" for i in range(16)]
        requests = [asyncio.create_task(_analyze(client, session)) for session in sessions]
        try:
            await asyncio.wait_for(started.wait(), timeout=1)
            await asyncio.wait_for(local_reads_done.wait(), timeout=1)
            assert lookups == ["gate-host"]
            assert all(not request.done() for request in requests)
        finally:
            release.set()
            responses = await asyncio.gather(*requests)

        networks = [
            _assert_recorded_network(response, repo, session)
            for response, session in zip(responses, sessions)
        ]
        assert all(network["has_public_ip"] for network in networks)
        assert sorted(network["active_connections"] for network in networks) == list(range(1, 17))
        monkeypatch.setattr(network_info, "_get_interfaces", lambda: ["test1"])
        response = await _analyze(client, "cache-hit")
        assert _assert_recorded_network(response, repo, "cache-hit") == {
            "interfaces": ["test1"], "active_connections": 17, "has_public_ip": True,
        }
        assert lookups == ["gate-host"]
        assert analyze.await_count == 17
        moss_request = analyze.await_args.args[0]
        assert moss_request["os_type"] == "linux"
        assert moss_request["metadata"]["hostname"] == "gate-os"
        assert "network" not in moss_request


async def test_slow_hostname_lookup_does_not_hold_health_or_write_late_result(open_gate, monkeypatch):
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    release = threading.Event()
    finished = threading.Event()
    lookups = []

    def resolve(name, port):
        lookups.append(name)
        if len(lookups) == 1:
            loop.call_soon_threadsafe(started.set)
            release.wait(2)
            finished.set()
            return _addresses("192.0.2.10")
        return _addresses("10.0.0.1")

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    async with open_gate(timeout=0.15) as (client, repo, _):
        pending = asyncio.create_task(_analyze(client, "timed-out"))
        try:
            await asyncio.wait_for(started.wait(), timeout=1)
            health = await asyncio.wait_for(client.get("/api/v1/health"), timeout=1)
            assert health.status_code == 200
            assert health.json()["moss_status"] == "ok"

            response = await asyncio.wait_for(asyncio.shield(pending), timeout=1)
            defaults = NetworkInfo().model_dump()
            assert _assert_recorded_network(response, repo, "timed-out") == defaults
            response = await asyncio.wait_for(_analyze(client, "waiting-for-slot"), timeout=1)
            assert _assert_recorded_network(response, repo, "waiting-for-slot") == defaults
            assert lookups == ["gate-host"]
            assert not finished.is_set()
        finally:
            release.set()
            await pending

        response = await _analyze(client, "after-timeout")
        assert _assert_recorded_network(response, repo, "after-timeout") == {
            "interfaces": ["test0"], "active_connections": 7, "has_public_ip": False,
        }
        assert lookups == ["gate-host", "gate-host"]
        assert json.loads(repo.get_latest_snapshot("timed-out")["network_info"]) == defaults


async def test_network_disabled_skips_hostname_and_legacy_synchronous_collection_works(
    open_gate, monkeypatch,
):
    lookups = []

    def resolve(name, port):
        lookups.append(name)
        return _addresses("192.0.2.10")

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    async with open_gate(enabled=False) as (client, repo, _):
        response = await _analyze(client, "disabled")
        assert _assert_recorded_network(response, repo, "disabled") == NetworkInfo().model_dump()
        assert lookups == []

    monkeypatch.setitem(collector.get_config().collector, "network_info", True)
    context = collector.CollectorOrchestrator().collect()
    assert context.network.model_dump() == {
        "interfaces": ["test0"], "active_connections": 7, "has_public_ip": True,
    }
    assert lookups == ["gate-host"]


async def test_timed_out_collectors_hold_process_slots_until_work_finishes(monkeypatch):
    from agent_gate.shared.collector.hostname_cache import HostnamePublicIpCache

    config = {
        "system_info": False, "process_info": False, "env_info": False,
        "network_info": False, "user_info": True, "timeout": 0.05, "pool_size": 1,
    }
    monkeypatch.setattr(collector, "get_config", lambda: SimpleNamespace(collector=config))
    monkeypatch.setattr(collector, "_pool", None)
    started = []
    release = threading.Event()

    def collect_user():
        started.append(threading.get_ident())
        release.wait(2)
        return {"user": {"username": "collector-test"}}

    monkeypatch.setattr(collector.UserInfoCollector, "collect", collect_user)
    cache = HostnamePublicIpCache()
    try:
        for _ in range(6):
            orchestrator = collector.CollectorOrchestrator()
            context = await orchestrator.collect_async(cache)
            assert context.user.username == ""
        assert len(started) == 1
    finally:
        release.set()

    config["timeout"] = 1.0
    context = await collector.CollectorOrchestrator().collect_async(cache)
    assert context.user.username == "collector-test"
    assert len(started) == 2


async def test_hostname_lookup_starts_before_preceding_collector_finishes(monkeypatch):
    from agent_gate.shared.collector.hostname_cache import HostnamePublicIpCache

    config = {
        "system_info": True, "process_info": False, "env_info": False,
        "network_info": True, "user_info": False, "timeout": 0.4, "pool_size": 2,
    }
    monkeypatch.setattr(collector, "get_config", lambda: SimpleNamespace(collector=config))
    monkeypatch.setattr(collector, "_pool", None)
    loop = asyncio.get_running_loop()
    lookup_started = asyncio.Event()
    release_system = threading.Event()

    def collect_system():
        release_system.wait(2)
        return {"os": {"system": "linux"}}

    def resolve(name, port):
        loop.call_soon_threadsafe(lookup_started.set)
        return _addresses("192.0.2.10")

    monkeypatch.setattr(collector.SystemInfoCollector, "collect", collect_system)
    monkeypatch.setattr(network_info, "_get_interfaces", lambda: ["test0"])
    monkeypatch.setattr(network_info, "_count_active_connections", lambda: 7)
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    cache = HostnamePublicIpCache()
    collecting = asyncio.create_task(collector.CollectorOrchestrator().collect_async(cache))
    try:
        await asyncio.wait_for(lookup_started.wait(), timeout=1)
        release_system.set()
        context = await collecting
    finally:
        release_system.set()
        await asyncio.gather(collecting, return_exceptions=True)
        cache.close()

    assert context.os.system == "linux"
    assert context.network.model_dump() == {
        "interfaces": ["test0"], "active_connections": 7, "has_public_ip": True,
    }


async def test_network_read_and_lookup_share_budget_started_after_preceding_collector(monkeypatch):
    config = {
        "system_info": True, "process_info": False, "env_info": False,
        "network_info": True, "user_info": False, "timeout": 1.0,
    }
    monkeypatch.setattr(collector, "get_config", lambda: SimpleNamespace(collector=config))
    loop = asyncio.get_running_loop()
    local_started = asyncio.Event()
    network_budget_started = asyncio.Event()
    release_system = threading.Event()
    release_local = threading.Event()
    now = 100.0
    lookups = []

    def collect_system():
        release_system.wait(2)
        return {"os": {"system": "linux"}}

    def count_connections():
        loop.call_soon_threadsafe(local_started.set)
        release_local.wait(2)
        return 7

    def monotonic():
        if now == 100.5:
            network_budget_started.set()
        return now

    async def resolve(deadline):
        lookups.append((deadline(), now))
        return True

    monkeypatch.setattr(collector.SystemInfoCollector, "collect", collect_system)
    monkeypatch.setattr(collector, "time", SimpleNamespace(monotonic=monotonic))
    monkeypatch.setattr(network_info, "_get_interfaces", lambda: ["test0"])
    monkeypatch.setattr(network_info, "_count_active_connections", count_connections)
    orchestrator = collector.CollectorOrchestrator()
    collecting = asyncio.create_task(orchestrator.collect_async(SimpleNamespace(resolve=resolve)))
    try:
        await asyncio.wait_for(local_started.wait(), timeout=1)
        assert not network_budget_started.is_set()
        now = 100.5
        release_system.set()
        await asyncio.wait_for(network_budget_started.wait(), timeout=1)
        assert lookups == []
        now = 100.75
        release_local.set()
        context = await collecting
    finally:
        release_system.set()
        release_local.set()
        await asyncio.gather(collecting, return_exceptions=True)

    assert lookups == [(101.5, 100.75)]
    assert context.network.model_dump() == {
        "interfaces": ["test0"], "active_connections": 7, "has_public_ip": True,
    }


async def test_canceled_waiter_does_not_discard_answer_needed_by_another(monkeypatch):
    from agent_gate.shared.collector.hostname_cache import HostnamePublicIpCache

    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    shared_name_read = asyncio.Event()
    release = threading.Event()
    lookups = []
    name_reads = count(1)

    def hostname():
        if next(name_reads) == 2:
            loop.call_soon_threadsafe(shared_name_read.set)
        return "gate-host"

    def resolve(name, port):
        lookups.append(name)
        loop.call_soon_threadsafe(started.set)
        release.wait(2)
        return _addresses("192.0.2.10")

    monkeypatch.setattr(socket, "gethostname", hostname)
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    cache = HostnamePublicIpCache()
    deadline = time.monotonic() + 2
    first = asyncio.create_task(cache.resolve(deadline))
    tasks = [first]
    try:
        await asyncio.wait_for(started.wait(), timeout=1)
        second = asyncio.create_task(cache.resolve(deadline))
        tasks.append(second)
        await asyncio.wait_for(shared_name_read.wait(), timeout=1)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        release.set()
        assert await second is True
        assert await cache.resolve(deadline) is True
        assert lookups == ["gate-host"]
    finally:
        release.set()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        cache.close()


async def test_hostname_change_discards_older_inflight_result(monkeypatch):
    from agent_gate.shared.collector.hostname_cache import HostnamePublicIpCache

    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    renamed_name_read = asyncio.Event()
    release = threading.Event()
    lookups = []
    hostname = "gate-host"

    def read_hostname():
        if hostname == "renamed-host":
            loop.call_soon_threadsafe(renamed_name_read.set)
        return hostname

    def resolve(name, port):
        lookups.append(name)
        if name == "gate-host":
            loop.call_soon_threadsafe(started.set)
            release.wait(2)
            return _addresses("192.0.2.10")
        return _addresses("10.0.0.1")

    monkeypatch.setattr(socket, "gethostname", read_hostname)
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    cache = HostnamePublicIpCache()
    deadline = time.monotonic() + 2
    first = asyncio.create_task(cache.resolve(deadline))
    tasks = [first]
    try:
        await asyncio.wait_for(started.wait(), timeout=1)
        hostname = "renamed-host"
        second = asyncio.create_task(cache.resolve(deadline))
        tasks.append(second)
        await asyncio.wait_for(renamed_name_read.wait(), timeout=1)
        assert lookups == ["gate-host"]
        release.set()
        assert await first is False
        assert await second is False
        assert await cache.resolve(deadline) is False
        assert lookups == ["gate-host", "renamed-host"]
    finally:
        release.set()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        cache.close()
