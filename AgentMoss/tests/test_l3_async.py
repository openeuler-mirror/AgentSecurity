"""L3 异步审计（默认关闭）：入队、worker、有界队列、接口与安全边界。"""
import pytest
from fastapi.testclient import TestClient

from agent_moss.engine import l3_async as la
from agent_moss.engine import llm_analyzer
from agent_moss.engine.types import SecurityJudgment
from agent_moss.infra.config import (
    Config,
    LLMConfig,
    RetryConfig,
    SecurityConfig,
    TimeoutConfig,
)
from agent_moss.server.app import create_app


def _config() -> Config:
    return Config(
        llm=LLMConfig(api_key="", model="", base_url=""),
        timeout=TimeoutConfig(
            total_timeout=5, prompt1_timeout=3, prompt2_timeout=2, step_interval=0
        ),
        retry=RetryConfig(max_retries=1, retry_interval=0),
        security=SecurityConfig(
            enabled=True,
            heuristic_enabled=True,
            logic_rules_enabled=True,
            llm_analysis_enabled=True,
        ),
    )


def _payload() -> dict:
    return {
        "prompt_session": "read files",
        "action_history": [],
        "a_next": {"action_type": "bash", "action_detail": "ls -la /tmp"},
        "reason": "inspect",
        "prompt_history": [],
        "path_context": "/tmp",
    }


@pytest.fixture(autouse=True)
def _async_env(monkeypatch):
    la._STOP.clear()
    monkeypatch.setenv("AGENT_MOSS_L3_ASYNC", "1")
    # 不让后台 worker 抢任务，便于确定性测试
    monkeypatch.setattr(la, "_ensure_workers", lambda: None)
    yield
    la.shutdown()


def test_disabled_by_default(monkeypatch):
    monkeypatch.delenv("AGENT_MOSS_L3_ASYNC", raising=False)
    assert la.is_async_enabled() is False
    assert la.enqueue(_payload()) is None
    assert la.snapshot()["enabled"] is False


def test_enqueue_and_worker_result():
    task_id = la.enqueue(_payload())
    assert task_id
    task = la.get_result(task_id)
    assert task["status"] == "pending"

    def fake_analyze(self, **_kwargs):
        return SecurityJudgment(
            allowed=True, reason="ok", risk_level="low", confidence=95, source="llm"
        )

    original = llm_analyzer.LLMAnalyzer.analyze
    llm_analyzer.LLMAnalyzer.analyze = fake_analyze
    try:
        la._run_task(task_id, _payload())
    finally:
        llm_analyzer.LLMAnalyzer.analyze = original
    task = la.get_result(task_id)
    assert task["status"] == "done"
    assert task["result"]["allowed"] is True
    assert task["result"]["l3_outcome"] == "ok"


def test_queue_is_bounded(monkeypatch):
    monkeypatch.setattr(la, "_QUEUE_MAX", 1)
    first = la.enqueue(_payload())
    second = la.enqueue(_payload())
    assert first and second
    # 队列上限 1：最旧任务标记 failed（不能删，AgentGate 还要靠 id 回填 error）
    dropped = la.get_result(first)
    assert dropped["status"] == "failed"
    assert dropped["error"] == "queue_full"
    assert la.get_result(second)["status"] == "pending"


def test_stale_running_task_is_requeued(monkeypatch):
    """进程在 LLM 调用中途崩溃：running 任务超过租约必须重新入队。"""
    task_id = la.enqueue(_payload())
    con = la._connect()
    try:
        con.execute(
            "UPDATE l3_async_tasks SET status='running', started_at=? WHERE id=?",
            (0.0, task_id),
        )
        con.commit()
    finally:
        con.close()
    assert la._recover_stale(force=True) == 1
    task = la.get_result(task_id)
    assert task["status"] == "pending"
    assert task["started_at"] is None


def test_coordinator_returns_pending(monkeypatch):
    from agent_moss.engine.analyzer import analyze

    # 本用例要走 L3 分支：测试进程默认可能带 AGENT_MOSS_DISABLE_LLM=1
    monkeypatch.delenv("AGENT_MOSS_DISABLE_LLM", raising=False)
    monkeypatch.setattr(la, "enqueue", lambda _payload: "task-123")
    result = analyze(
        session_id="async-case",
        prompt_session="inspect files",
        action_history=[],
        # 不用 ls（白名单会直接放行、不进 L3）；写新建文件会走到 L3 分支
        a_next={"action_type": "bash", "action_detail": "touch /tmp/async-case"},
        reason="inspect",
        config=_config(),
        scenario_id="",
    )
    assert result["decision"] == "Allow"
    assert result["source"] == "l3_async_pending"
    assert result["l3_outcome"] == "pending"
    assert result["l3_async_id"] == "task-123"


def test_oversized_task_falls_back(monkeypatch):
    monkeypatch.setattr(la, "_MAX_TASK_BYTES", 100)
    assert la.enqueue(_payload()) is None


def test_db_file_permissions():
    import stat

    task_id = la.enqueue(_payload())
    assert task_id
    mode = stat.S_IMODE(la._db_path().stat().st_mode)
    assert mode == 0o600


def test_query_endpoint():
    task_id = la.enqueue(_payload())
    client = TestClient(create_app())
    response = client.get(f"/api/v1/l3-async/{task_id}")
    assert response.status_code == 200
    assert response.json()["status"] == "pending"
    assert client.get("/api/v1/l3-async/not-exist").status_code == 404
