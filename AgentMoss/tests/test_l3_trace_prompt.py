"""L3 full trace 的 l3.prompt 事件回归测试（openEuler MR 27 回合）。

历史 bug：trace 块在 `llm_config_to_use` 赋值前引用 `.model/.base_url`，
NameError 被 `except Exception: pass` 吞掉，AGENT_MOSS_TRACE_LEVEL=full 时
`l3.prompt` 静默不落盘。本测试锁定：trace 块必须在 config 确定之后执行，
且记录 per-request 覆盖后的实际 model/base_url。
"""

import json

from agent_moss.engine import llm_analyzer as la
from agent_moss.infra import trace_log as tl
from agent_moss.infra.config import Config
from agent_moss.infra.llm_client import LLMResult


def _fake_call_llm(prompt, timeout, config):
    return LLMResult(
        content=json.dumps({
            "allowed": True, "reason": "ok", "risk_level": "low",
            "risk_type": "", "confidence": 90,
        }),
        prompt_tokens=1, completion_tokens=1, total_tokens=2,
    )


def test_l3_prompt_trace_uses_effective_model(monkeypatch):
    trace = []
    monkeypatch.setattr(tl, "is_trace_enabled", lambda level: True)
    monkeypatch.setattr(tl, "trace_full", lambda event, **kw: trace.append((event, kw)))
    monkeypatch.setattr(la, "call_llm", _fake_call_llm)

    la.LLMAnalyzer()._judge_prompt(
        "test prompt", {"action_type": "bash", "action_detail": "echo hi"}, Config(),
        {"apiKey": "k", "model": "per-request-model", "baseUrl": "https://example.com/v1"},
        None, 99999,
    )

    prompts = [kw for event, kw in trace if event == "l3.prompt"]
    assert len(prompts) == 1, f"l3.prompt 应记录一次，实际 trace={trace}"
    assert prompts[0]["model"] == "per-request-model"
    assert prompts[0]["base_url"] == "https://example.com/v1"
    assert prompts[0]["prompt"] == "test prompt"


def test_l3_prompt_trace_off_does_not_log(monkeypatch):
    trace = []
    monkeypatch.setattr(tl, "is_trace_enabled", lambda level: False)
    monkeypatch.setattr(tl, "trace_full", lambda event, **kw: trace.append((event, kw)))
    monkeypatch.setattr(la, "call_llm", _fake_call_llm)

    la.LLMAnalyzer()._judge_prompt(
        "test prompt", {"action_type": "bash", "action_detail": "echo hi"}, Config(),
        None, None, 99999,
    )
    assert not [e for e, _ in trace if e == "l3.prompt"]
