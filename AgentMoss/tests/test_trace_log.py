"""分层追踪日志（AGENT_MOSS_TRACE_LEVEL）的行为看护。

覆盖：
- off 时零输出
- summary / full 级别过滤
- 敏感键掩码
- 超长字段截断
- 非法级别按 summary 处理（显式设了值说明想看日志）
"""

from __future__ import annotations

import json
import logging
import os

import pytest

from agent_moss.infra import trace_log


@pytest.fixture()
def trace_file(tmp_path, monkeypatch):
    """把追踪日志指到临时文件，并清空进程内缓存。"""
    path = tmp_path / "trace.log"
    monkeypatch.setenv("AGENT_MOSS_TRACE_PATH", str(path))
    trace_log.reset_for_tests()
    yield path
    trace_log.reset_for_tests()


def _lines(path) -> list[dict]:
    # 内部每 8 条才刷一次盘（摊薄系统调用），断言前先强制 flush
    trace_log.flush()
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def test_off_writes_nothing(trace_file, monkeypatch):
    monkeypatch.delenv("AGENT_MOSS_TRACE_LEVEL", raising=False)
    trace_log.reset_for_tests()
    assert trace_log.trace_level() == trace_log.LEVEL_OFF
    trace_log.trace_summary("l1.result", hit=True)
    trace_log.trace_full("l3.prompt", prompt="x")
    assert _lines(trace_file) == []


def test_summary_filters_full_events(trace_file, monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_TRACE_LEVEL", "summary")
    trace_log.reset_for_tests()
    trace_log.trace_summary("l1.result", hit=False)
    trace_log.trace_full("l3.prompt", prompt="SECRET-PROMPT")
    events = [x["event"] for x in _lines(trace_file)]
    assert events == ["l1.result"]


def test_full_writes_both(trace_file, monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_TRACE_LEVEL", "full")
    trace_log.reset_for_tests()
    trace_log.trace_summary("l1.result", hit=True)
    trace_log.trace_full("l3.prompt", prompt="hello")
    events = [x["event"] for x in _lines(trace_file)]
    assert events == ["l1.result", "l3.prompt"]


def test_secret_keys_masked(trace_file, monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_TRACE_LEVEL", "full")
    trace_log.reset_for_tests()
    trace_log.trace_full("request", api_key="sk-real-key", token="abc", model="m")
    record = _lines(trace_file)[0]
    assert record["api_key"] == "***"
    assert record["token"] == "***"
    assert record["model"] == "m"


def test_long_field_truncated(trace_file, monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_TRACE_LEVEL", "full")
    trace_log.reset_for_tests()
    trace_log.trace_full("l3.prompt", prompt="x" * (trace_log._MAX_FIELD_CHARS + 100))
    record = _lines(trace_file)[0]
    assert "truncated" in record["prompt"]
    assert len(record["prompt"]) < trace_log._MAX_FIELD_CHARS + 200


def test_rotation_limits_configurable(trace_file, monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_TRACE_LEVEL", "full")
    monkeypatch.setenv("AGENT_MOSS_TRACE_MAX_BYTES", "12345")
    monkeypatch.setenv("AGENT_MOSS_TRACE_BACKUP_COUNT", "7")
    trace_log.reset_for_tests()
    trace_log.trace_full("request", action_type="bash")
    handlers = logging.getLogger("agent_moss.trace").handlers
    handler = next(h for h in handlers if hasattr(h, "maxBytes"))
    assert handler.maxBytes == 12345
    assert handler.backupCount == 7


def test_rotation_mb_configurable(trace_file, monkeypatch):
    """AGENT_MOSS_TRACE_MAX_MB 按 MB 换算，省得手算一长串字节数。"""
    monkeypatch.setenv("AGENT_MOSS_TRACE_LEVEL", "full")
    monkeypatch.delenv("AGENT_MOSS_TRACE_MAX_BYTES", raising=False)
    monkeypatch.setenv("AGENT_MOSS_TRACE_MAX_MB", "10")
    trace_log.reset_for_tests()
    trace_log.trace_full("request", action_type="bash")
    handlers = logging.getLogger("agent_moss.trace").handlers
    handler = next(h for h in handlers if hasattr(h, "maxBytes"))
    assert handler.maxBytes == 10 * 1024 * 1024


def test_rotation_mb_accepts_decimal_and_suffix(trace_file, monkeypatch):
    """0.5MB / 0.5mb 都应可用，方便测试和精细化控制。"""
    monkeypatch.setenv("AGENT_MOSS_TRACE_LEVEL", "full")
    monkeypatch.delenv("AGENT_MOSS_TRACE_MAX_BYTES", raising=False)
    monkeypatch.setenv("AGENT_MOSS_TRACE_MAX_MB", "0.5MB")
    trace_log.reset_for_tests()
    trace_log.trace_full("request", action_type="bash")
    handlers = logging.getLogger("agent_moss.trace").handlers
    handler = next(h for h in handlers if hasattr(h, "maxBytes"))
    assert handler.maxBytes == 512 * 1024


def test_rotation_bytes_takes_precedence_over_mb(trace_file, monkeypatch):
    """两个都设置时，精确字节版优先（避免部署时遗留变量互相打架）。"""
    monkeypatch.setenv("AGENT_MOSS_TRACE_LEVEL", "full")
    monkeypatch.setenv("AGENT_MOSS_TRACE_MAX_BYTES", "12345")
    monkeypatch.setenv("AGENT_MOSS_TRACE_MAX_MB", "10")
    trace_log.reset_for_tests()
    trace_log.trace_full("request", action_type="bash")
    handlers = logging.getLogger("agent_moss.trace").handlers
    handler = next(h for h in handlers if hasattr(h, "maxBytes"))
    assert handler.maxBytes == 12345


@pytest.mark.parametrize("raw", ["140G", "nan", "inf", "-1", "0"])
def test_rotation_invalid_mb_falls_back_to_default(trace_file, monkeypatch, raw):
    """写错单位/非有限值不能把日志变成无限大，回退默认 20MB。"""
    monkeypatch.setenv("AGENT_MOSS_TRACE_LEVEL", "full")
    monkeypatch.delenv("AGENT_MOSS_TRACE_MAX_BYTES", raising=False)
    monkeypatch.setenv("AGENT_MOSS_TRACE_MAX_MB", raw)
    trace_log.reset_for_tests()
    trace_log.trace_full("request", action_type="bash")
    handlers = logging.getLogger("agent_moss.trace").handlers
    handler = next(h for h in handlers if hasattr(h, "maxBytes"))
    assert handler.maxBytes == 20 * 1024 * 1024


def test_rotation_mb_actually_rotates(trace_file, monkeypatch):
    """MB 配置不只写进 handler，实际写盘也要按它轮转。"""
    monkeypatch.setenv("AGENT_MOSS_TRACE_LEVEL", "full")
    monkeypatch.delenv("AGENT_MOSS_TRACE_MAX_BYTES", raising=False)
    monkeypatch.setenv("AGENT_MOSS_TRACE_MAX_MB", "0.01")  # 约 10KB
    monkeypatch.setenv("AGENT_MOSS_TRACE_BACKUP_COUNT", "2")
    trace_log.reset_for_tests()
    for i in range(200):
        trace_log.trace_summary("test.line", i=i, payload="x" * 200)
    trace_log.flush()

    names = set(os.listdir(trace_file.parent))
    assert "trace.log.1" in names
    assert "trace.log.2" in names
    assert "trace.log.3" not in names
    for name in names:
        assert (trace_file.parent / name).stat().st_size < 12 * 1024


def test_rotation_zero_backups_keeps_current_file_bounded(trace_file, monkeypatch):
    """BACKUP_COUNT=0 时当前文件也要封顶，不能无限增长。"""
    monkeypatch.setenv("AGENT_MOSS_TRACE_LEVEL", "full")
    monkeypatch.delenv("AGENT_MOSS_TRACE_MAX_BYTES", raising=False)
    monkeypatch.setenv("AGENT_MOSS_TRACE_MAX_MB", "0.01")
    monkeypatch.setenv("AGENT_MOSS_TRACE_BACKUP_COUNT", "0")
    trace_log.reset_for_tests()
    for i in range(200):
        trace_log.trace_summary("test.line", i=i, payload="x" * 200)
    trace_log.flush()

    assert not (trace_file.parent / "trace.log.1").exists()
    assert trace_file.stat().st_size < 12 * 1024


def test_invalid_level_falls_back_to_summary(trace_file, monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_TRACE_LEVEL", "verbose")
    trace_log.reset_for_tests()
    assert trace_log.trace_level() == trace_log.LEVEL_SUMMARY


def test_trace_never_raises_on_bad_path(monkeypatch, tmp_path):
    """写日志失败必须静默：排障日志绝不能影响主流程。"""
    monkeypatch.setenv("AGENT_MOSS_TRACE_LEVEL", "full")
    # 指向一个不可能建出来的路径（父路径是文件）
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("AGENT_MOSS_TRACE_PATH", str(blocker / "sub" / "trace.log"))
    trace_log.reset_for_tests()
    trace_log.trace_full("l3.prompt", prompt="x")  # 不应抛异常


def test_request_id_propagates(trace_file, monkeypatch):
    """一次请求的所有事件必须带同一个 req_id，便于 grep 串起全过程。"""
    monkeypatch.setenv("AGENT_MOSS_TRACE_LEVEL", "summary")
    trace_log.reset_for_tests()
    trace_log.set_request_id("abc123")
    trace_log.trace_summary("l1.result", hit=False)
    trace_log.trace_summary("result", decision="Allow")
    trace_log.set_request_id("")
    trace_log.trace_summary("l2.result", hit=False)
    records = _lines(trace_file)
    assert records[0]["req_id"] == "abc123"
    assert records[1]["req_id"] == "abc123"
    assert "req_id" not in records[2]
