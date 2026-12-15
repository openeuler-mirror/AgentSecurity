"""L3 并发上限 + observe 观测：默认不限，observe 只建议不改变并发。"""
import threading
import time

from agent_moss.engine import llm_analyzer as la


def test_unlimited_by_default(monkeypatch):
    monkeypatch.delenv("AGENT_MOSS_LLM_MAX_CONCURRENCY", raising=False)
    lim = la._LlmConcurrencyLimiter()
    assert lim.limit == 0
    assert lim.acquire() is True
    lim.release()
    assert lim.snapshot()["limit"] == 0


def test_blocks_and_times_out(monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_LLM_MAX_CONCURRENCY", "1")
    monkeypatch.setenv("AGENT_MOSS_LLM_CONCURRENCY_WAIT_SEC", "0.05")
    lim = la._LlmConcurrencyLimiter()
    assert lim.acquire() is True
    result = {}

    def second():
        result["ok"] = lim.acquire()

    thread = threading.Thread(target=second)
    thread.start()
    thread.join()
    assert result["ok"] is False
    lim.release()
    assert lim.acquire() is True
    lim.release()


def test_observe_only_suggests(monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_LLM_MAX_CONCURRENCY", "1")
    monkeypatch.setenv("AGENT_MOSS_LLM_ADAPTIVE_CONCURRENCY", "observe")
    monkeypatch.setenv("AGENT_MOSS_LLM_CONCURRENCY_WINDOW_SEC", "5")
    lim = la._LlmConcurrencyLimiter()
    lim._last_report = time.monotonic() - 10  # 让窗口立即结算
    for _ in range(20):
        lim.record(False, "timeout", 1.0)
    snap = lim.snapshot()
    assert snap["mode"] == "observe"
    assert snap["limit"] == 1        # observe 不改实际并发
    assert snap["suggested"] < 16    # 但建议值下降
