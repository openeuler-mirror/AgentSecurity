import asyncio
import json
import threading
from concurrent.futures import Future
from types import SimpleNamespace

import pytest

from agent_gate.shared import collector
from agent_gate.shared.collector import env_info
from agent_gate.tests.v1.test_hostname_cache import _analyze, open_gate


@pytest.fixture
def zero_timeout_gate(open_gate, monkeypatch):
    config = SimpleNamespace(
        collector={
            "system_info": False, "process_info": False, "env_info": True,
            "network_info": False, "user_info": False, "timeout": 0,
        },
        security={"env_whitelist": [r"^PATH$"]},
    )
    monkeypatch.setattr(collector, "get_config", lambda: config)
    monkeypatch.setattr(collector, "_pool", None)
    monkeypatch.setattr(env_info, "get_config", lambda: config)
    monkeypatch.setattr(env_info, "_env_collector", None)
    monkeypatch.setenv("PATH", "/collector-test-bin")
    return open_gate, config.collector


async def test_zero_timeout_keeps_current_environment_in_response_and_snapshot(zero_timeout_gate, monkeypatch):
    connect, _ = zero_timeout_gate
    async with connect() as (client, repo, _):
        for index in range(3):
            session = f"zero-env-{index}"
            expected = {"PATH": f"/collector-test-bin-{index}"}
            monkeypatch.setenv("PATH", expected["PATH"])
            response = await _analyze(client, session)
            assert response.status_code == 200
            assert response.json()["decision"] == "Allow"
            assert response.json()["collected_context"]["env"] == expected
            assert json.loads(repo.get_latest_snapshot(session)["env_info"]) == expected


async def test_zero_timeout_keeps_completed_work_without_waiting_for_blocked_worker(
    zero_timeout_gate, monkeypatch,
):
    connect, config = zero_timeout_gate
    config.update(process_info=True, user_info=True, pool_size=2)
    started = threading.Event()
    release = threading.Event()
    finished = threading.Event()

    def collect_user():
        started.set()
        try:
            assert release.wait(3)
            return {"user": {"username": "delayed-user"}}
        finally:
            finished.set()

    def collect_process():
        return {"process": {"name": "ready-process"}}

    pool = collector._CollectorPool(2)
    submit_worker = pool._executor.submit

    def submit(fn):
        if fn is collect_process:
            ready = Future()
            ready.set_result(fn())
            return ready
        return submit_worker(fn)

    monkeypatch.setattr(pool._executor, "submit", submit)
    monkeypatch.setattr(collector, "_pool", pool)
    monkeypatch.setattr(collector.UserInfoCollector, "collect", collect_user)
    monkeypatch.setattr(collector.ProcessInfoCollector, "collect", collect_process)
    try:
        async with connect() as (client, repo, _):
            response = await asyncio.wait_for(_analyze(client, "zero-blocked"), timeout=1)
            assert response.status_code == 200
            assert response.json()["decision"] == "Allow"
            assert await asyncio.to_thread(started.wait, 1)
            assert not finished.is_set()
            context = response.json()["collected_context"]
            assert context["process"]["name"] == "ready-process"
            assert context["user"]["username"] == ""
            snapshot = repo.get_latest_snapshot("zero-blocked")
            assert json.loads(snapshot["process_info"]) == context["process"]
            assert json.loads(snapshot["user_info"]) == context["user"]
    finally:
        release.set()
        pool._executor.shutdown(wait=True)
