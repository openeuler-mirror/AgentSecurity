"""Gate -> Moss request body limit and resulting audit records."""

import json
from copy import deepcopy
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI

from agent_gate.shared.client.moss_client import MossClient
from agent_gate.shared.normalizer import Normalizer
from agent_gate.shared.server import routes
from agent_gate.shared.server.models import SystemContext
from agent_gate.shared.storage.db import Database
from agent_gate.shared.storage.repository import Repository


ANALYZE = "/api/v1/analyze"
DEFAULT_LIMIT = 16 * 1024 * 1024


def _body(payload):
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _action(detail):
    return {"action_type": "bash", "action_detail": detail}


def _size(request):
    assert request.headers["content-type"] == "application/json"
    assert int(request.headers["content-length"]) == len(request.content)
    return len(request.content)


@pytest.fixture
async def moss_client(monkeypatch):
    monkeypatch.delenv("AGENT_GATE_MOSS_GATE_TOKEN", raising=False)
    monkeypatch.setenv("AGENT_GATE_MOSS_TOKEN", "test-moss-token")
    monkeypatch.setenv("AGENT_GATE_MOSS_FAIL_MODE", "closed")
    clients = []

    async def connect(handler, retries=0):
        client = MossClient(base_url="http://moss.test", max_retries=retries)
        await client.close()
        client._retry_delay = 0
        client._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        clients.append(client)
        return client

    yield connect
    for client in clients:
        await client.close()


@pytest.fixture
async def gate_route(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_GATE_INSTANCE_ID", "budget-test")
    monkeypatch.setenv("AGENT_GATE_MULTI_SESSION", "1")
    monkeypatch.setattr(routes, "_review_counter", 0)
    db = Database(str(tmp_path / "audit.db"))
    db.init_schema()
    repo = Repository(db)

    def mount(moss):
        app = FastAPI()
        app.include_router(routes.router)
        app.dependency_overrides[routes.get_repo] = lambda: repo
        app.dependency_overrides[routes.get_moss_client] = lambda: moss
        app.dependency_overrides[routes.get_normalizer] = lambda: Normalizer(repo)
        app.dependency_overrides[routes.get_orchestrator] = lambda: SimpleNamespace(collect=SystemContext)
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gate.test")

    yield mount, repo
    db.close()


@pytest.mark.parametrize("excess", [0, 1])
async def test_utf8_budget_boundary_preserves_or_compacts_only_prompt_actions(moss_client, monkeypatch, excess):
    repeated = {
        **_action('echo "你好\\目录"\n'),
        "output": "工具输出",
        "called_at": "2026-12-01T00:00:00Z",
    }
    invalid_detail = _action("unchanged\x00")
    payload = {
        "session_id": "utf8",
        "a_next": _action("pwd"),
        "prompt_session": "继续",
        "prompt_history": [{"text": "只查看文件", "actions": [repeated, invalid_detail, repeated]}],
        "action_history": [repeated],
        "session_history": [{"session_id": "previous", "action_history": [repeated]}],
    }
    original = deepcopy(payload)
    expected = deepcopy(payload)
    if excess:
        expected["prompt_history"][0]["actions"] = [_action(""), invalid_detail, _action("")]
    limit = len(_body(payload)) - excess
    monkeypatch.setenv("AGENT_MOSS_MAX_BODY_BYTES", str(limit))
    sent = []

    def upstream(request):
        sent.append(request)
        return httpx.Response(200, json={"decision": "Allow", "reason": "checked"})

    moss = await moss_client(upstream)
    result = await moss.analyze(payload)

    [request] = sent
    assert _size(request) <= limit
    assert request.content == _body(expected)
    assert json.loads(request.content) == expected
    assert payload == original
    assert result == {"decision": "Allow", "reason": "checked"}


async def test_each_history_class_stops_independently_and_preserves_source_order(moss_client, monkeypatch):
    older = _action("older but small")
    too_large = _action("x" * 4000)
    current_history = [older, too_large, _action("C"), _action("D")]
    latest_turn = {"text": "只看这个文件", "actions": []}
    payload = {
        "session_id": "mixed",
        "a_next": _action("E"),
        "prompt_session": "继续",
        "action_history": current_history,
        "prompt_history": [
            {"text": "older but small", "actions": []},
            {"text": "x" * 4000, "actions": []},
            latest_turn,
        ],
        "session_history": [
            {"session_id": "recent", "agent_id": "one", "extra": "保留", "action_history": [
                older, too_large, _action("retained before newest"), _action("newest"),
            ]},
            {"session_id": "older", "action_history": [older]},
        ],
    }
    original = deepcopy(payload)
    expected = {
        **payload,
        "action_history": current_history[-2:],
        "prompt_history": [latest_turn],
        "session_history": [{
            **payload["session_history"][0],
            "action_history": payload["session_history"][0]["action_history"][-2:],
        }],
    }
    limit = len(_body(expected)) + 50
    monkeypatch.setenv("AGENT_MOSS_MAX_BODY_BYTES", str(limit))
    sent = []

    def upstream(request):
        sent.append(request)
        return httpx.Response(200, json={"decision": "Allow", "degraded": ["existing warning"]})

    moss = await moss_client(upstream)
    result = await moss.analyze(payload)

    [request] = sent
    assert _size(request) <= limit
    assert json.loads(request.content) == expected
    assert payload == original
    assert result["decision"] == "Allow"
    original_warning, budget_warning = result["degraded"]
    assert original_warning == "existing warning"
    for count in ("2 条当前会话历史", "2 轮对话历史", "3 条跨会话动作", "1 个跨会话"):
        assert count in budget_warning


@pytest.mark.parametrize("setting", [None, "  ", "invalid", "0", "-1"])
async def test_limit_default_and_disabled_configuration(moss_client, monkeypatch, setting):
    if setting is None:
        monkeypatch.delenv("AGENT_MOSS_MAX_BODY_BYTES", raising=False)
    else:
        monkeypatch.setenv("AGENT_MOSS_MAX_BODY_BYTES", setting)
    payload = {"session_id": "setting", "action_history": [_action("x" * DEFAULT_LIMIT)]}
    seen = []

    def upstream(request):
        seen.append((_size(request), json.loads(request.content)))
        return httpx.Response(200, json={"decision": "Allow"})

    moss = await moss_client(upstream)
    result = await moss.analyze(payload)

    [(size, forwarded)] = seen
    if setting in ("0", "-1"):
        assert size > DEFAULT_LIMIT
        assert forwarded == payload
        assert not result.get("degraded")
    else:
        assert size <= DEFAULT_LIMIT
        assert forwarded == {**payload, "action_history": []}
        assert result["degraded"]


@pytest.mark.parametrize("fail_mode", ["closed", "open", "readonly_open"])
async def test_oversized_base_package_denies_locally_and_audits_unsubmitted_attempt(
    moss_client, gate_route, monkeypatch, fail_mode,
):
    monkeypatch.setenv("AGENT_MOSS_MAX_BODY_BYTES", "1024")
    monkeypatch.setenv("AGENT_GATE_MOSS_FAIL_MODE", fail_mode)
    monkeypatch.setenv("AGENT_GATE_MOSS_GATE_TOKEN", "dedicated-test-token")
    sent = []

    def upstream(request):
        sent.append(request)
        return httpx.Response(200, json={"decision": "Allow"})

    moss = await moss_client(upstream)
    mount, repo = gate_route
    async with mount(moss) as gate:
        response = await gate.post(ANALYZE, json={
            "session_id": "local-deny",
            "agent_type": "test",
            "tool_name": "read",
            "command": "read-only check",
            "user_prompt": "x" * 2048,
        })

    assert response.status_code == 200
    assert sent == []
    verdict = response.json()
    assert verdict["decision"] == "Deny"
    assert verdict["risk_type"] == "request_too_large"
    assert verdict["source"] == "gateway_request_too_large"
    assert "1024" in verdict["reason"]
    assert verdict["ask_recommended"] is False
    [row] = repo.get_session_traces("local-deny")
    stored = json.loads(row["moss_response"])
    assert row["decision"] == "Deny"
    assert stored["source"] == verdict["source"]
    assert stored["risk_type"] == verdict["risk_type"]
    assert "_gate_call_id" not in stored and "_gate_call_time_us" not in stored
    assert "_gate_protocol_rejected" not in stored


@pytest.mark.parametrize("outcome", ["Allow", "Deny", "413", "wrong-echo"])
async def test_cropped_verdict_and_notice_reach_response_and_audit(moss_client, gate_route, monkeypatch, outcome):
    monkeypatch.setenv("AGENT_MOSS_MAX_BODY_BYTES", "1400")
    if outcome == "wrong-echo":
        monkeypatch.setenv("AGENT_GATE_MOSS_GATE_TOKEN", "dedicated-test-token")
    sent = []

    def upstream(request):
        sent.append(request)
        if outcome == "413":
            return httpx.Response(413)
        if outcome == "wrong-echo":
            return httpx.Response(200, json={
                "gate_call_id": "f" * 32,
                "decision": "Allow",
                "reason": "different call evidence",
                "degraded": ["different call warning"],
            })
        return httpx.Response(200, json={"decision": outcome, "reason": "Moss result", "degraded": ["Moss warning"]})

    moss = await moss_client(upstream, retries=1)
    mount, repo = gate_route
    async with mount(moss) as gate:
        response = await gate.post(ANALYZE, json={
            "session_id": "verdict",
            "agent_type": "test",
            "tool_name": "bash",
            "command": "pwd",
            "user_prompt": "继续",
            "action_history": [_action("x" * 4000)],
            "prompt_history": [{"text": "只看这个文件", "actions": []}],
        })

    assert response.status_code == 200
    [request] = sent
    assert _size(request) <= 1400
    forwarded = json.loads(request.content)
    assert forwarded["a_next"]["action_detail"] == "pwd"
    assert forwarded["action_history"] == []
    assert forwarded["prompt_session"] == "继续"
    assert forwarded["prompt_history"] == [{"text": "只看这个文件", "actions": []}]
    verdict = response.json()
    if outcome == "413":
        assert verdict["decision"] == "Deny"
        assert "HTTP 413" in verdict["reason"]
        [budget_warning] = verdict["degraded"]
    elif outcome == "wrong-echo":
        assert verdict["decision"] == "Deny"
        assert verdict["source"] == "gateway_gate_protocol_rejected"
        assert "different call" not in response.text
        protocol_warning, budget_warning = verdict["degraded"]
        assert "unconfirmed analysis response" in protocol_warning
    else:
        assert verdict["decision"] == outcome
        assert verdict["reason"] == "Moss result"
        upstream_warning, budget_warning = verdict["degraded"]
        assert upstream_warning == "Moss warning"
    assert "1 条当前会话历史" in budget_warning
    [row] = repo.get_session_traces("verdict")
    stored = json.loads(row["moss_response"])
    assert row["decision"] == verdict["decision"]
    assert stored["degraded"] == verdict["degraded"]
    if outcome == "wrong-echo":
        assert stored["_gate_protocol_rejected"] is True
        assert "_gate_call_id" not in stored
        assert "different call" not in row["moss_response"]


async def test_dedicated_retries_reuse_history_at_exact_initial_budget(moss_client, monkeypatch):
    monkeypatch.setenv("AGENT_GATE_MOSS_GATE_TOKEN", "dedicated-test-token")
    payload = {
        "session_id": "retry-budget",
        "a_next": _action("pwd"),
        "action_history": [_action("x" * 4000), _action("最近的工具调用")],
        "metadata": {"gate_delivery_uncertain": True, "caller": "retained"},
    }
    original = deepcopy(payload)
    call_time = 123456
    limit = len(_body({
        **payload,
        "action_history": payload["action_history"][-1:],
        "metadata": {"caller": "retained"},
        "gate_call_id": "0" * 32,
        "gate_call_time_us": call_time,
        "gate_delivery_uncertain": False,
    }))
    monkeypatch.setenv("AGENT_MOSS_MAX_BODY_BYTES", str(limit))
    sent = []

    def upstream(request):
        sent.append(request)
        payload = json.loads(request.content)
        if len(sent) == 1:
            raise httpx.ReadTimeout("first response lost", request=request)
        return httpx.Response(200, json={"gate_call_id": payload["gate_call_id"], "decision": "Allow"})

    moss = await moss_client(upstream, retries=1)
    result = await moss.analyze(payload, accepted_at_us=call_time)

    first, retried = sent
    assert _size(first) == limit
    assert _size(retried) == limit - 1
    first_body, retried_body = (json.loads(request.content) for request in sent)
    assert first_body["gate_delivery_uncertain"] is False
    assert retried_body == {**first_body, "gate_delivery_uncertain": True}
    assert first_body["action_history"] == payload["action_history"][-1:]
    assert first_body["metadata"] == {"caller": "retained"}
    assert first_body["gate_call_time_us"] == call_time
    assert all(request.headers["Authorization"] == "Bearer dedicated-test-token" for request in sent)
    assert all(request.headers["X-AgentGate-Call-Id"] == first_body["gate_call_id"] for request in sent)
    assert result["decision"] == "Allow"
    assert result["_gate_call_id"] == first_body["gate_call_id"]
    [budget_warning] = result["degraded"]
    assert "1 条当前会话历史" in budget_warning
    assert payload == original
