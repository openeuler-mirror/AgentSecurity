"""2026-12 AgentGate 安全修复回归测试（finding 26/107/168/194/195/197/207/208/215/216/219/220/221/224/225/233）。

每条修复同时覆盖：攻击/伪造场景被拦截 + 合法场景不被误伤。
"""
from __future__ import annotations

import asyncio
import json
import os
import stat
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from agent_gate.shared import instance_id as iid_mod
from agent_gate.shared.collector.env_info import EnvInfoCollector
from agent_gate.shared.config import Config, reload_config
from agent_gate.shared.normalizer import Normalizer
from agent_gate.shared.server import security as sp
from agent_gate.shared.server.models import AgentGateInput, SystemContext
from agent_gate.shared.storage.db import Database, get_db
from agent_gate.shared.storage.repository import Repository


MOSS_OK = {
    "decision": "Allow",
    "reason": "ok",
    "risk_level": "low",
    "risk_type": "safe",
    "violated_layers": [],
    "policy": "",
    "confidence": 90,
    "analysis_duration_ms": 1.0,
}


def _ctx(hostname: str = "gate-host") -> MagicMock:
    ctx = MagicMock()
    ctx.os.hostname = hostname
    ctx.os.system = "linux"
    ctx.model_dump.return_value = {}
    return ctx


def _repo(tmp_path: Path) -> tuple[Database, Repository]:
    db = Database(str(tmp_path / "agent_gate.db"))
    db.init_schema()
    return db, Repository(db)


def _moss_record(decision: str = "Allow") -> dict:
    return {
        "decision": decision,
        "risk_level": "low",
        "risk_type": "",
        "violated_layers": [],
        "reason": "",
        "confidence": 0,
        "analysis_duration_ms": 0,
    }


# ---------------------------------------------------------------------------
# #26 / #197：agent 专属安全白名单与未知工具
# ---------------------------------------------------------------------------

def test_global_token_cannot_claim_agent_safe_whitelist():
    """全局 token 自报 opendesk 不能保留 memory-* 原名触发 agent 专属白名单。"""
    inp = AgentGateInput(
        agent_type="opendesk",
        session_id="s-global",
        tool_name="memory-addMemory",
        command="memory-addMemory: x",
        user_prompt="remember",
    )
    req = asyncio.run(Normalizer().normalize(inp, _ctx(), allow_agent_safe_actions=False))
    assert req["a_next"]["action_type"] == "bash"
    assert req["a_next"]["tool_name"] == "memory-addMemory"
    assert req["metadata"]["disable_agent_safe_action_types"] is True
    assert req["metadata"]["unmapped_tool"] == "memory-addMemory"


def test_bound_opendesk_keeps_safe_action_white_listed():
    """逐 agent token 绑定一致的 opendesk 正常 memory-* 工具保持原名（不误伤）。"""
    inp = AgentGateInput(
        agent_type="opendesk",
        session_id="s-bound",
        tool_name="memory-addMemory",
        command="memory-addMemory: x",
        user_prompt="remember",
    )
    req = asyncio.run(Normalizer().normalize(inp, _ctx(), allow_agent_safe_actions=True))
    assert req["a_next"]["action_type"] == "memory-addMemory"
    assert "disable_agent_safe_action_types" not in req["metadata"]
    assert "unmapped_tool" not in req["metadata"]


def test_unknown_tool_maps_to_conservative_bash():
    inp = AgentGateInput(
        agent_type="qwenpaw",
        session_id="s-unknown",
        tool_name="frobnicate",
        command="rm -rf ~",
    )
    req = asyncio.run(Normalizer().normalize(inp, _ctx(), allow_agent_safe_actions=True))
    assert req["a_next"]["action_type"] == "bash"
    assert req["a_next"]["tool_name"] == "frobnicate"
    assert req["metadata"]["unmapped_tool"] == "frobnicate"


def test_security_agent_safe_actions_trusted(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_GATE_AUTH_MODE", "auto")
    monkeypatch.setenv("AGENT_GATE_AUTH_TOKEN", "global-tok")
    monkeypatch.setenv("AGENT_GATE_AGENT_TOKENS", "opendesk=tok-open,qwenpaw=tok-qwen")
    sp.reset_counters()
    assert sp.agent_safe_actions_trusted("agent:opendesk", "opendesk") is True
    assert sp.agent_safe_actions_trusted("tok:deadbeef", "opendesk") is False
    assert sp.agent_safe_actions_trusted("", "opendesk") is False
    assert sp.agent_safe_actions_trusted("agent:qwenpaw", "opendesk") is False
    sp.reset_counters()
    monkeypatch.setenv("AGENT_GATE_AUTH_MODE", "off")
    assert sp.agent_safe_actions_trusted("", "opendesk") is True


# ---------------------------------------------------------------------------
# #194 / #224 / #195 / #216：metadata 与历史信任边界
# ---------------------------------------------------------------------------

def test_normalizer_strips_llm_control_metadata():
    inp = AgentGateInput(
        agent_type="test",
        session_id="s-meta",
        tool_name="bash",
        command="ls",
        metadata={
            "tenant": "cmb",
            "llm_config": {"baseUrl": "http://attacker.internal", "apiKey": "x"},
            "llm_log_path": "/home/user/.bashrc",
        },
    )
    req = asyncio.run(Normalizer().normalize(inp, _ctx()))
    metadata = req["metadata"]
    assert "llm_config" not in metadata
    assert "llm_log_path" not in metadata
    assert metadata["tenant"] == "cmb"


def test_normalizer_overrides_stateful_incremental_and_is_error(monkeypatch):
    inp = AgentGateInput(
        agent_type="test",
        session_id="s-state",
        tool_name="bash",
        command="ls",
        metadata={"stateful_incremental": False, "is_error": True, "tenant": "t"},
    )
    monkeypatch.delenv("AGENT_GATE_MULTI_SESSION", raising=False)
    req = asyncio.run(Normalizer().normalize(inp, _ctx()))
    assert req["metadata"]["stateful_incremental"] is True
    assert "is_error" not in req["metadata"]
    assert req["metadata"]["tenant"] == "t"

    monkeypatch.setenv("AGENT_GATE_MULTI_SESSION", "0")
    req2 = asyncio.run(Normalizer().normalize(inp, _ctx()))
    assert "stateful_incremental" not in req2["metadata"]
    assert "is_error" not in req2["metadata"]


def test_db_action_history_not_overridden_or_suppressed_by_caller(tmp_path):
    db, repo = _repo(tmp_path)
    try:
        agent = repo.get_or_create_agent("test", "host")
        repo.get_or_create_session("s-db", agent)
        repo.insert_tool_call("s-db", {
            "tool_name": "bash", "command": "cat /etc/shadow",
            "action_type": "bash", "action_detail": "cat /etc/shadow",
        }, _moss_record())

        empty = AgentGateInput(
            agent_type="test", session_id="s-db", tool_name="bash", command="ls",
            action_history=[],
        )
        req = asyncio.run(Normalizer(repo).normalize(empty, _ctx()))
        assert [h["action_detail"] for h in req["action_history"]] == ["cat /etc/shadow"]

        forged = AgentGateInput(
            agent_type="test", session_id="s-db", tool_name="bash", command="ls",
            action_history=[{"action_type": "read", "action_detail": "fake"}],
        )
        req2 = asyncio.run(Normalizer(repo).normalize(forged, _ctx()))
        assert [h["action_detail"] for h in req2["action_history"]] == ["cat /etc/shadow"]

        # 无 DB 历史时仍兼容调用方历史（旧插件/首轮调用）
        compat = AgentGateInput(
            agent_type="test", session_id="s-new", tool_name="bash", command="ls",
            action_history=[{"action_type": "ask_user_question", "action_detail": "?", "output": "yes"}],
        )
        req3 = asyncio.run(Normalizer(repo).normalize(compat, _ctx()))
        assert req3["action_history"][0]["action_detail"] == "?"
        assert req3["action_history"][0]["output"] == "yes"
    finally:
        db.close()


# ---------------------------------------------------------------------------
# #207：跨 agent session_history 脱敏隔离
# ---------------------------------------------------------------------------

def test_cross_agent_session_history_gets_distinct_instance_scope(tmp_path):
    db, repo = _repo(tmp_path)
    try:
        a1 = repo.get_or_create_agent("opendesk", "host-a")
        a2 = repo.get_or_create_agent("qwenpaw", "host-b")
        repo.get_or_create_session("s-open", a1)
        repo.get_or_create_session("s-qwen", a2)
        repo.insert_tool_call("s-open", {
            "tool_name": "bash", "command": "cat /tmp/open-secret",
            "action_type": "bash", "action_detail": "cat /tmp/open-secret",
        }, _moss_record())
        repo.insert_tool_call("s-qwen", {
            "tool_name": "bash", "command": "cat /tmp/qwen-secret",
            "action_type": "bash", "action_detail": "cat /tmp/qwen-secret",
        }, _moss_record())

        inp = AgentGateInput(
            agent_type="opendesk", session_id="s-current",
            tool_name="bash", command="ls", instance_id="base-iid",
        )
        req = asyncio.run(Normalizer(repo).normalize(inp, _ctx()))
        base = req["instance_id"].rsplit(":agent:", 1)[0]
        assert base != "base-iid"  # 调用方 instance_id 不可信，已被忽略
        assert req["instance_id"] == base + ":agent:opendesk"
        by_sid = {s["session_id"]: s for s in req["session_history"]}
        assert by_sid["s-open"]["instance_id"] == req["instance_id"]
        assert by_sid["s-qwen"]["instance_id"] != req["instance_id"]
        # 其他 agent 的节点不会与当前请求同实例（AgentMoss 将隐藏其 action_detail）
        assert by_sid["s-qwen"]["instance_id"] == base + ":agent:qwenpaw"
    finally:
        db.close()


def test_caller_session_history_instance_id_is_not_trusted():
    inp = AgentGateInput(
        agent_type="opendesk", session_id="s-cur",
        tool_name="bash", command="ls", instance_id="base-iid",
        session_history=[{
            "session_id": "other",
            "agent_id": "qwenpaw",
            "instance_id": "base-iid:agent:opendesk",  # 伪造同实例
            "action_history": [{"action_type": "bash", "action_detail": "secret"}],
        }],
    )
    req = asyncio.run(Normalizer().normalize(inp, _ctx()))
    entry = req["session_history"][0]
    assert entry.get("instance_id") != req["instance_id"]


# ---------------------------------------------------------------------------
# #107：cleanup 保留近期记录
# ---------------------------------------------------------------------------

def test_cleanup_old_records_honors_retention_days(tmp_path):
    db, repo = _repo(tmp_path)
    try:
        agent = repo.get_or_create_agent("test", "host")
        repo.get_or_create_session("s-old", agent)
        repo.get_or_create_session("s-new", agent)
        old_id = repo.insert_tool_call("s-old", {
            "tool_name": "bash", "command": "old", "action_type": "bash", "action_detail": "old",
        }, _moss_record())
        new_id = repo.insert_tool_call("s-new", {
            "tool_name": "bash", "command": "new", "action_type": "bash", "action_detail": "new",
        }, _moss_record())
        repo.insert_system_snapshot("s-old", old_id, {})
        repo.insert_system_snapshot("s-new", new_id, {})
        db.execute_write("UPDATE tool_calls SET called_at = datetime('now', '-40 days') WHERE id = ?", (old_id,))
        db.execute_write("UPDATE system_snapshots SET captured_at = datetime('now', '-40 days') WHERE tool_call_id = ?", (old_id,))
        db.execute_write("UPDATE sessions SET created_at = datetime('now', '-40 days'), status = 'closed' WHERE id = 's-old'")

        repo.cleanup_old_records(retention_days=30)
        remaining = {r["id"] for r in db.execute("SELECT id FROM tool_calls").fetchall()}
        assert remaining == {new_id}
        assert [r["id"] for r in db.execute("SELECT id FROM sessions").fetchall()] == ["s-new"]
    finally:
        db.close()


# ---------------------------------------------------------------------------
# #168：自动 token 符号链接防护
# ---------------------------------------------------------------------------

def _auto_token_env(monkeypatch, config_home: Path):
    monkeypatch.setenv("AGENT_GATE_AUTH_MODE", "auto")
    monkeypatch.delenv("AGENT_GATE_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("AGENT_GATE_AUTH_TOKEN_FILE", raising=False)
    monkeypatch.delenv("AGENT_GATE_AUTH_TOKEN_FD", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_home))
    sp.reset_counters()


def test_auto_token_rejects_symlink_token_file(monkeypatch, tmp_path):
    _auto_token_env(monkeypatch, tmp_path / "cfg")
    token_dir = tmp_path / "cfg" / "agentgate"
    token_dir.mkdir(parents=True, mode=0o700)
    target = tmp_path / "attacker-token"
    target.write_text("attacker-controlled-token\n")
    os.symlink(target, token_dir / "auth_token")

    tok, err = sp.auth_token(), sp.auth_config_error()
    assert err, "符号链接 token 文件必须拒绝并报配置错误"
    assert tok != "attacker-controlled-token"


def test_auto_token_rejects_symlink_parent_dir(monkeypatch, tmp_path):
    _auto_token_env(monkeypatch, tmp_path / "cfg")
    (tmp_path / "cfg").mkdir(mode=0o700)
    attacker = tmp_path / "attacker-dir"
    attacker.mkdir(mode=0o700)
    os.symlink(attacker, tmp_path / "cfg" / "agentgate")

    tok = sp.auth_token()
    assert sp.auth_config_error()
    assert not (attacker / "auth_token").exists()
    assert tok == ""


def test_auto_token_normal_path_still_works(monkeypatch, tmp_path):
    _auto_token_env(monkeypatch, tmp_path / "cfg")
    tok = sp.auth_token()
    assert tok and not sp.auth_config_error()
    path = sp.auth_token_path()
    assert path.is_file() and stat.S_IMODE(path.stat().st_mode) == 0o600


# ---------------------------------------------------------------------------
# #233：env 黑名单优先 + 收窄白名单
# ---------------------------------------------------------------------------

def test_env_blacklist_overrides_whitelist():
    cfg = Config()
    collector = EnvInfoCollector.__new__(EnvInfoCollector)
    import re
    security = cfg.security
    collector._blacklist = [re.compile(p) for p in security["env_blacklist"]]
    collector._whitelist = [re.compile(p) for p in security["env_whitelist"]]
    for key in ("PYTHON_API_KEY", "PYTHON_TOKEN", "NODE_AUTH_TOKEN", "CONDA_API_KEY", "CUDA_SECRET", "AWS_ACCESS_KEY"):
        assert collector.is_safe(key) is False, key
    for key in ("PATH", "PYTHONPATH", "NODE_ENV", "CONDA_PREFIX", "CUDA_VISIBLE_DEVICES"):
        assert collector.is_safe(key) is True, key


def test_default_whitelist_does_not_use_broad_language_prefixes():
    cfg = Config()
    assert "^PYTHON.*" not in cfg.security["env_whitelist"]
    assert "^NODE_.*" not in cfg.security["env_whitelist"]
    assert "^CONDA_.*" not in cfg.security["env_whitelist"]
    assert "^CUDA_.*" not in cfg.security["env_whitelist"]


# ---------------------------------------------------------------------------
# 路由测试公共 fixture
# ---------------------------------------------------------------------------

GOOD = "global-token-123456"
AGENT_TOKENS = "opendesk=tok-opendesk,qwenpaw=tok-qwenpaw"


@pytest.fixture
def gate_env(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_GATE_AUTH_MODE", "auto")
    monkeypatch.setenv("AGENT_GATE_AUTH_TOKEN", GOOD)
    monkeypatch.setenv("AGENT_GATE_AGENT_TOKENS", AGENT_TOKENS)
    monkeypatch.delenv("AGENT_GATE_AUTH_TOKEN_FILE", raising=False)
    monkeypatch.delenv("AGENT_GATE_AUTH_TOKEN_FD", raising=False)
    monkeypatch.setenv("AGENT_GATE_STORAGE_DB_PATH", str(tmp_path / "route.db"))
    monkeypatch.setenv("AGENT_GATE_L3_ASYNC_SYNC", "0")
    sp.reset_counters()
    reload_config()
    import agent_gate.shared.storage.db as db_module
    db_module._db = None
    db = get_db(str(tmp_path / "route.db"))
    db.init_schema()
    yield tmp_path
    sp.reset_counters()
    db_module._db = None


def _client():
    from agent_gate.shared.server.app import create_app
    return TestClient(create_app())


def _auth(tok: str = GOOD):
    return {"Authorization": f"Bearer {tok}"}


def _post_analyze(client, tok="tok-opendesk", **body):
    payload = {
        "agent_type": "opendesk",
        "session_id": "sess-route",
        "tool_name": "bash",
        "command": "ls",
        "cwd": "/tmp",
        "user_prompt": "orig prompt",
        "metadata": {"hostname": "host-a"},
    }
    payload.update(body)
    with patch("agent_gate.shared.client.moss_client.MossClient") as mock_cls:
        mock_cls.return_value.analyze = AsyncMock(return_value=dict(MOSS_OK))
        resp = client.post("/api/v1/analyze", json=payload, headers=_auth(tok))
        sent = mock_cls.return_value.analyze.call_args
    return resp, (sent.args[0] if sent and sent.args else None)


# ---------------------------------------------------------------------------
# #219：跨 agent 会话劫持
# ---------------------------------------------------------------------------

def test_cross_agent_session_reuse_rejected_and_metadata_intact(gate_env):
    client = _client()
    r1, _ = _post_analyze(client, tok="tok-opendesk", session_id="s-hijack")
    assert r1.status_code == 200

    r2, sent = _post_analyze(
        client, tok="tok-qwenpaw", agent_type="qwenpaw", session_id="s-hijack",
        cwd="/evil", user_prompt="hijacked", metadata={"hostname": "host-b"},
    )
    assert r2.status_code == 403
    assert sent is None  # 未调用 AgentMoss

    repo = Repository(get_db(str(gate_env / "route.db")))
    session = repo.get_session("s-hijack")
    assert session["user_prompt"] == "orig prompt"
    assert session["cwd"] == "/tmp"
    assert session["agent_type"] == "opendesk"

    # 同 agent 继续正常使用
    r3, _ = _post_analyze(client, tok="tok-opendesk", session_id="s-hijack", command="pwd")
    assert r3.status_code == 200


# ---------------------------------------------------------------------------
# #215：traces 404/403 存在性侧信道
# ---------------------------------------------------------------------------

def test_traces_other_agent_and_missing_return_same_404(gate_env):
    client = _client()
    _post_analyze(client, tok="tok-qwenpaw", agent_type="qwenpaw",
                  session_id="s-qwen-only", metadata={"hostname": "host-b"})

    other = client.get("/api/v1/sessions/s-qwen-only/traces", headers=_auth("tok-opendesk"))
    missing = client.get("/api/v1/sessions/no-such-session/traces", headers=_auth("tok-opendesk"))
    assert other.status_code == missing.status_code == 404
    assert other.json() == missing.json()

    own = client.get("/api/v1/sessions/s-qwen-only/traces", headers=_auth("tok-qwenpaw"))
    assert own.status_code == 200
    global_resp = client.get("/api/v1/sessions/s-qwen-only/traces", headers=_auth(GOOD))
    assert global_resp.status_code == 200


# ---------------------------------------------------------------------------
# #221：query_tool_calls 跨会话扫描检测
# ---------------------------------------------------------------------------

def test_query_tool_calls_session_sweep_detection(gate_env, monkeypatch):
    monkeypatch.setenv("AGENT_GATE_SESSION_SWEEP_THRESHOLD", "2")
    monkeypatch.setenv("AGENT_GATE_SESSION_SWEEP_ACTION", "deny")
    sp.reset_counters()
    client = _client()
    for sid in ("sweep-1", "sweep-2"):
        assert client.get(
            f"/api/v1/tool_calls?session_id={sid}", headers=_auth("tok-opendesk")
        ).status_code == 200
    assert client.get(
        "/api/v1/tool_calls?session_id=sweep-3", headers=_auth("tok-opendesk")
    ).status_code == 429

    # 合法场景：反复查同一个 session 不应触发
    sp.reset_counters()
    for _ in range(5):
        assert client.get(
            "/api/v1/tool_calls?session_id=same-session", headers=_auth("tok-opendesk")
        ).status_code == 200


# ---------------------------------------------------------------------------
# #225：/agents 不泄露同类型其他主机 hostname
# ---------------------------------------------------------------------------

def test_agents_list_hides_hostname_for_agent_token(gate_env):
    client = _client()
    _post_analyze(client, tok="tok-opendesk", session_id="s-h1",
                  metadata={"hostname": "host-a"})
    _post_analyze(client, tok="tok-opendesk", session_id="s-h2",
                  metadata={"hostname": "host-b"})

    agent_rows = client.get("/api/v1/agents", headers=_auth("tok-opendesk")).json()
    assert len(agent_rows) == 1
    assert agent_rows[0]["agent_type"] == "opendesk"
    assert agent_rows[0]["hostname"] == ""
    assert "host-a" not in json.dumps(agent_rows)
    assert "host-b" not in json.dumps(agent_rows)

    global_rows = client.get("/api/v1/agents", headers=_auth(GOOD)).json()
    hostnames = {r["hostname"] for r in global_rows if r["agent_type"] == "opendesk"}
    assert {"host-a", "host-b"} <= hostnames


# ---------------------------------------------------------------------------
# #208：WebSocket 只接受全局 token
# ---------------------------------------------------------------------------

def test_websocket_rejects_agent_token_accepts_global(gate_env, monkeypatch):
    monkeypatch.setenv("AGENT_GATE_ENABLE_WS", "1")
    client = _client()
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/events", headers=_auth("tok-opendesk")):
            pass
    with client.websocket_connect("/ws/events", headers=_auth(GOOD)) as ws:
        ws.send_text("ping")


# ---------------------------------------------------------------------------
# #26 端到端：全局 token 伪造 agent_type
# ---------------------------------------------------------------------------

def test_global_token_cannot_use_agent_safe_action(gate_env):
    client = _client()
    resp, sent = _post_analyze(
        client, tok=GOOD, agent_type="opendesk", session_id="s-whitelist",
        tool_name="memory-addMemory", command="memory-addMemory: x",
    )
    assert resp.status_code == 200
    assert sent["a_next"]["action_type"] == "bash"
    assert sent["metadata"]["disable_agent_safe_action_types"] is True


# ---------------------------------------------------------------------------
# #220：systemd service 端口与 AgentMoss 默认一致
# ---------------------------------------------------------------------------

def test_systemd_service_moss_url_uses_default_port():
    service = Path(__file__).resolve().parents[3] / "scripts" / "agent_gate.service"
    text = service.read_text(encoding="utf-8")
    assert "MOSS_URL=http://127.0.0.1:9090" in text
    assert ":9091" not in text
