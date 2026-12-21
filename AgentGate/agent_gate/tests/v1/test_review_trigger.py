"""低频回顾（``POST /api/v1/review``）的 Python 实现。

- ``MossClient.review`` 发对地址/字段/凭证，且**失败不抛异常**（fire-and-forget）；
- V1 路由按「每 100 条触发一次」节流；
- ``get_agent_gate_db_path`` 返回 AgentMoss 可直读的存储路径。
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi import HTTPException, Request

from agent_gate.shared.client import moss_client as moss_module
from agent_gate.shared.client.moss_client import MossClient
from agent_gate.shared.normalizer import Normalizer
from agent_gate.shared.server import routes
from agent_gate.shared.server.app import create_app
from agent_gate.shared.server.models import SystemContext
from agent_gate.shared.storage.db import Database, get_agent_gate_db_path
from agent_gate.shared.storage.repository import Repository


# ----------------------------------------------------------------------
# MossClient.review
# ----------------------------------------------------------------------


async def test_review_posts_expected_payload():
    """地址、JSON 字段与凭证携带方式保持稳定。"""
    client = MossClient(base_url="http://127.0.0.1:9999", timeout=5.0)
    post = AsyncMock(return_value=httpx.Response(200, json={}))
    try:
        with patch.object(client._client, "post", post):
            await client.review(agent_id="qwenpaw:host-1", db_path="/tmp/ag.db")
    finally:
        await client.close()

    args, kwargs = post.call_args
    assert args[0] == "http://127.0.0.1:9999/api/v1/review"
    assert kwargs["json"] == {"agent_id": "qwenpaw:host-1", "db_path": "/tmp/ag.db"}


async def test_review_carries_bearer_token():
    """AgentMoss 默认开鉴权，回顾请求同样必须带 Bearer。"""
    client = MossClient(base_url="http://127.0.0.1:9999", timeout=5.0)
    post = AsyncMock(return_value=httpx.Response(200, json={}))
    try:
        with patch.object(client._client, "post", post), patch(
            "agent_gate.shared.client.moss_client.resolve_moss_token",
            return_value="tok-abc",
        ):
            await client.review(agent_id="a", db_path="/tmp/ag.db")
    finally:
        await client.close()

    assert post.call_args.kwargs["headers"]["Authorization"] == "Bearer tok-abc"


@pytest.mark.parametrize("failure", [httpx.Response(403), httpx.ReadTimeout("review timed out")])
async def test_review_failure_still_closes_scheduled_client(failure, monkeypatch):
    client = MossClient(base_url="http://127.0.0.1:9999", timeout=5.0)
    close = client.close
    closed = asyncio.Event()

    async def tracked_close():
        await close()
        closed.set()

    monkeypatch.setattr(routes, "_review_counter", 99)
    monkeypatch.setattr(client, "close", AsyncMock(side_effect=tracked_close))
    post = AsyncMock()
    if isinstance(failure, Exception):
        post.side_effect = failure
    else:
        post.return_value = failure
    try:
        with patch.object(client._client, "post", post):
            assert routes._maybe_trigger_review(
                client, "a", SimpleNamespace(db_path="/tmp/ag.db"), close_client=True,
            )
            await asyncio.wait_for(closed.wait(), 2)
    finally:
        await routes.shutdown_reviews()

    post.assert_awaited_once()
    client.close.assert_awaited_once()


async def test_review_skips_without_db_path():
    """没给存储路径就不发请求。"""
    client = MossClient(base_url="http://127.0.0.1:9999", timeout=5.0)
    post = AsyncMock()
    try:
        with patch.object(client._client, "post", post):
            await client.review(agent_id="a", db_path="")
    finally:
        await client.close()

    post.assert_not_called()


# ----------------------------------------------------------------------
# 触发节流
# ----------------------------------------------------------------------


async def test_cancelled_review_closes_before_it_starts(monkeypatch):
    monkeypatch.setattr(routes, "_review_counter", 99)
    fake = MagicMock()
    fake.review = AsyncMock()
    fake.close = AsyncMock()
    repo = MagicMock()
    repo.db_path = "/tmp/ag.db"

    assert routes._maybe_trigger_review(fake, "agent-1", repo, close_client=True)
    await routes.shutdown_reviews()

    fake.review.assert_not_awaited()
    fake.close.assert_awaited_once()


@pytest.fixture
async def gate(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_GATE_AUTH_MODE", "off")
    monkeypatch.delenv("AGENT_GATE_MOSS_GATE_TOKEN", raising=False)
    monkeypatch.setattr(routes, "_review_counter", 0)
    db = Database(str(tmp_path / "audit.db"))
    db.init_schema()
    repo = Repository(db)
    app = create_app()
    app.dependency_overrides[routes.get_repo] = lambda: repo
    app.dependency_overrides[routes.get_normalizer] = lambda: Normalizer(repo)
    app.dependency_overrides[routes.get_orchestrator] = lambda: SimpleNamespace(collect=SystemContext)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gate.test") as api:
            yield app, api, repo
    finally:
        db.close()


ANALYZE = {"session_id": "review", "agent_type": "test", "tool_name": "read", "command": "notes.txt"}


def _fake_client():
    return SimpleNamespace(
        analyze=AsyncMock(return_value={"decision": "Allow"}),
        health=AsyncMock(return_value={"moss_version": "", "moss_status": "unreachable"}),
        review=AsyncMock(),
        close=AsyncMock(),
    )


@pytest.mark.parametrize("shutdown", [False, True])
async def test_review_uses_request_client_until_completion_or_shutdown(gate, monkeypatch, shutdown):
    app, api, repo = gate
    call_count = 1 if shutdown else 100
    monkeypatch.setattr(routes, "_review_counter", 100 - call_count)
    clients = []
    started = asyncio.Event()
    release = asyncio.Event()
    closed = asyncio.Event()
    cancelled = asyncio.Event()

    async def review(**kwargs):
        assert len(repo.get_session_traces(ANALYZE["session_id"])) == call_count
        assert not closed.is_set()
        started.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise

    async def close():
        closed.set()

    def create_client():
        client = _fake_client()
        clients.append(client)
        if len(clients) == call_count:
            client.review.side_effect = review
            client.close.side_effect = close
        return client

    monkeypatch.setattr(moss_module, "MossClient", create_client)
    async with app.router.lifespan_context(app):
        for _ in range(call_count):
            response = await asyncio.wait_for(api.post("/api/v1/analyze", json=ANALYZE), 2)
            assert response.status_code == 200
            assert response.json()["decision"] == "Allow"
        for client in clients[:-1]:
            client.analyze.assert_awaited_once()
            client.review.assert_not_awaited()
            client.close.assert_awaited_once()
        last = clients[-1]
        await asyncio.wait_for(started.wait(), 2)
        last.analyze.assert_awaited_once()
        last.review.assert_awaited_once_with(
            agent_id=repo.get_session(ANALYZE["session_id"])["agent_id"], db_path=repo.db_path,
        )
        last.close.assert_not_awaited()
        if not shutdown:
            release.set()
            await asyncio.wait_for(closed.wait(), 2)

    assert cancelled.is_set() == shutdown
    last.close.assert_awaited_once()


@pytest.mark.parametrize("shutdown", [False, True])
async def test_review_leaves_shared_client_open(gate, monkeypatch, shutdown):
    app, api, _ = gate
    monkeypatch.setattr(routes, "_review_counter", 99)
    started = asyncio.Event()
    release = asyncio.Event()
    cancelled = asyncio.Event()

    async def handle(request):
        if request.url.path == "/api/v1/health":
            return httpx.Response(200, json={"version": "test", "status": "ok"})
        if request.url.path == "/api/v1/analyze":
            return httpx.Response(200, json={"decision": "Allow"})
        assert request.url.path == "/api/v1/review"
        started.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise
        return httpx.Response(200, json={})

    shared = MossClient(base_url="http://moss.test")
    await shared.close()
    shared._client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    app.dependency_overrides[routes.get_moss_client] = lambda: shared
    try:
        async with app.router.lifespan_context(app):
            assert (await api.get("/api/v1/health")).json()["moss_status"] == "ok"
            response = await api.post("/api/v1/analyze", json=ANALYZE)
            assert response.status_code == 200
            assert response.json()["decision"] == "Allow"
            await asyncio.wait_for(started.wait(), 2)
            if not shutdown:
                review, = routes._review_tasks
                release.set()
                await asyncio.wait_for(review, 2)

        assert cancelled.is_set() == shutdown
        assert (await api.get("/api/v1/health")).json()["moss_status"] == "ok"
        assert not shared._client.is_closed
    finally:
        await shared.close()


async def test_review_scheduling_failure_keeps_decision_and_closes(gate, monkeypatch):
    _, api, _ = gate
    client = _fake_client()
    monkeypatch.setattr(moss_module, "MossClient", lambda: client)
    monkeypatch.setattr(routes, "_review_counter", 99)

    async def review(**kwargs):
        pass

    def reject_review(coro, *args, **kwargs):
        if coro.cr_code is review.__code__:
            raise RuntimeError("review scheduler unavailable")
        return create_task(coro, *args, **kwargs)

    create_task = asyncio.create_task
    client.review = review
    monkeypatch.setattr(asyncio, "create_task", reject_review)
    response = await api.post("/api/v1/analyze", json=ANALYZE)

    assert response.status_code == 200
    assert response.json()["decision"] == "Allow"
    client.close.assert_awaited_once()


async def test_health_and_early_analysis_failure_close_clients(gate, monkeypatch):
    app, api, _ = gate
    health, rejected = _fake_client(), _fake_client()
    health.close.side_effect = RuntimeError("close failed")
    clients = iter((health, rejected))
    monkeypatch.setattr(moss_module, "MossClient", lambda: next(clients))

    def reject():
        raise HTTPException(status_code=403)

    app.dependency_overrides[routes.get_normalizer] = reject
    response = await api.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["moss_status"] == "unreachable"
    health.health.assert_awaited_once()
    health.close.assert_awaited_once()

    response = await api.post("/api/v1/analyze", json=ANALYZE)
    assert response.status_code == 403
    rejected.analyze.assert_not_awaited()
    rejected.close.assert_awaited_once()


async def test_request_cancelled_during_client_construction_closes_client(monkeypatch):
    client = _fake_client()
    building = asyncio.Event()
    release = asyncio.Event()

    async def construct(_factory):
        building.set()
        await release.wait()
        return client

    monkeypatch.setattr(routes, "run_in_threadpool", construct)
    dependency = routes.get_moss_client(Request({"type": "http"}))
    pending = asyncio.create_task(anext(dependency))
    try:
        await asyncio.wait_for(building.wait(), timeout=1)
        pending.cancel()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await pending
    finally:
        release.set()
        await asyncio.gather(pending, return_exceptions=True)
        await dependency.aclose()
    client.close.assert_awaited_once()


async def test_analysis_retries_with_request_client_then_closes(gate, monkeypatch):
    _, api, _ = gate
    client = MossClient(base_url="http://moss.test", max_retries=1)
    client._retry_delay = 0
    post = AsyncMock(side_effect=[
        httpx.ReadTimeout("initial attempt"),
        httpx.Response(200, json={"decision": "Allow"}, request=httpx.Request("POST", "http://moss.test/api/v1/analyze")),
    ])
    monkeypatch.setattr(client._client, "post", post)
    monkeypatch.setattr(client, "close", AsyncMock(wraps=client.close))
    monkeypatch.setattr(moss_module, "MossClient", lambda: client)

    response = await api.post("/api/v1/analyze", json=ANALYZE)

    assert response.status_code == 200
    assert response.json()["decision"] == "Allow"
    assert post.await_count == 2
    client.close.assert_awaited_once()
    assert client._client.is_closed


@pytest.mark.parametrize("fail_review", [False, True])
def test_archive_review_creates_and_closes_client_on_same_loop(monkeypatch, fail_review):
    from agent_gate.shared.storage import archive, maintenance

    client = _fake_client()
    repo = MagicMock(db_path="/tmp/archive-review.db")
    repo.get_storage_stats.return_value = {"toolCalls": 2}
    monkeypatch.setattr(maintenance, "Repository", lambda: repo)
    monkeypatch.setattr(maintenance.sp, "proxy_archive_threshold", lambda: 0)
    monkeypatch.setattr(maintenance.sp, "archive_threshold_records", lambda: 2)
    monkeypatch.setattr(archive, "archive_tool_calls", lambda *_: (1, "/tmp/archive.jsonl.gz"))
    monkeypatch.setattr(archive, "cleanup_archives", lambda *_: {})
    events = []

    def create_client():
        events.append(("create", asyncio.get_running_loop()))
        return client

    async def review(**kwargs):
        events.append(("review", asyncio.get_running_loop()))
        if fail_review:
            raise RuntimeError("review failed")

    async def close():
        events.append(("close", asyncio.get_running_loop()))

    client.review.side_effect = review
    client.close.side_effect = close
    monkeypatch.setattr(moss_module, "MossClient", create_client)

    assert maintenance.run_storage_maintenance("archive-agent")["archived"] == 1
    client.review.assert_awaited_once_with(agent_id="archive-agent", db_path=repo.db_path)
    client.close.assert_awaited_once()
    assert events == [(name, events[0][1]) for name in ("create", "review", "close")]


# ----------------------------------------------------------------------
# 存储路径
# ----------------------------------------------------------------------


def test_db_path_points_at_sqlite_file():
    path = get_agent_gate_db_path()
    assert path.endswith(".db")
    assert "agent_gate" in path
