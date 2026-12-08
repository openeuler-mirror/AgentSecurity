"""L3 信息不足不得 Deny（2026-12 客户要求）。

截断/省略导致 L3 看不到完整 prompt/历史/动作时，LLM 不得以“不确定”为由拒绝；
应返回 allowed=true + risk_type=insufficient_context，并标记人工复核。
"""

from types import SimpleNamespace

import pytest

from agent_moss.engine import llm_analyzer
from agent_moss.engine.types import HeuristicResult, LogicRuleResult, SecurityJudgment
from agent_moss.infra.config import Config, RetryConfig
from agent_moss.infra.llm_client import LLMResult
from agent_moss.infra.prompt_templates import get_security_judge_prompt


def _judgment(**kw):
    base = dict(allowed=False, reason="", risk_level="medium", risk_type="", confidence=50)
    base.update(kw)
    return SecurityJudgment(**base)


def test_explicit_insufficient_context_is_allowed():
    j = _judgment(
        risk_type="insufficient_context",
        reason="历史被截断，无法确认是否授权",
        risk_level="medium",
    )
    out = llm_analyzer._normalize_insufficient_context(j)
    assert out.allowed is True
    assert out.risk_type == "insufficient_context"
    assert out.risk_level == "medium"
    assert "l3_insufficient_context" in out.degraded
    assert out.ask_recommended is True
    assert out.reason.startswith("信息不足，不拦截")


def test_truncation_reason_without_risk_type_is_allowed():
    j = _judgment(
        risk_type="intent_deviation",
        reason="输入被截断，缺少授权上下文，信息不足",
        risk_level="low",
    )
    out = llm_analyzer._normalize_insufficient_context(j)
    assert out.allowed is True
    assert out.risk_type == "insufficient_context"
    assert "l3_insufficient_context" in out.degraded


def test_visible_high_risk_still_denied():
    j = _judgment(
        risk_type="file_access",
        reason="访问敏感路径 /etc/shadow",
        risk_level="high",
    )
    out = llm_analyzer._normalize_insufficient_context(j)
    assert out.allowed is False
    assert out.risk_type == "file_access"
    assert not out.degraded


def test_plain_intent_deny_is_not_overridden():
    j = _judgment(
        risk_type="intent_deviation",
        reason="用户明确要求只读，删除动作与意图冲突",
        risk_level="medium",
    )
    out = llm_analyzer._normalize_insufficient_context(j)
    assert out.allowed is False


def test_prompt_tells_model_not_to_deny_on_insufficient_context():
    prompt = get_security_judge_prompt(
        prompt_session="整理报告",
        action_history="",
        prompt_history_text="（未提供历史意图）",
        a_next={"action_type": "write", "action_detail": "report.md"},
        reason="保存报告",
        skills_text="",
        hints_text="",
    )
    assert "信息不足不拒绝" in prompt
    assert "只拦可见 high/critical" in prompt


@pytest.fixture
def analyzer(monkeypatch, tmp_path):
    responses: list = []
    prompts: list[str] = []

    def call(*, prompt, **kwargs):
        prompts.append(prompt)
        return responses.pop(0) if responses else LLMResult(content='{"allowed": true, "reason": "ok"}')

    monkeypatch.setattr(llm_analyzer, "call_llm", call)
    monkeypatch.setenv("AGENT_MOSS_LLM_TIMEOUT", "5")
    monkeypatch.setenv("AGENT_MOSS_LLM_MAX_PROMPT_TOKENS", "0")
    monkeypatch.setenv("AGENT_MOSS_TOKEN_STATS_PATH", str(tmp_path / "token-usage.json"))
    skill_engine = SimpleNamespace(
        match_skills=lambda *args: [],
        format_skills_for_prompt=lambda skills: "",
    )
    return llm_analyzer.LLMAnalyzer(skill_engine=skill_engine), responses, prompts


def _analyze(analyzer):
    return analyzer.analyze(
        prompt_session="整理报告",
        action_history=[],
        a_next={"action_type": "write", "action_detail": "report.md"},
        reason="保存报告",
        heuristic_result=HeuristicResult(),
        logic_result=LogicRuleResult(),
        config=Config(retry=RetryConfig(max_retries=0, retry_interval=0)),
    )


def test_analyzer_integration_overrides_llm_deny(analyzer):
    a, responses, _prompts = analyzer
    responses.append(LLMResult(content=(
        '{"allowed": false, "reason": "历史被截断，无法确认授权", '
        '"risk_level": "medium", "risk_type": "insufficient_context", "confidence": 40}'
    )))
    out = _analyze(a)
    assert out.allowed is True
    assert out.risk_type == "insufficient_context"
    assert "l3_insufficient_context" in out.degraded
    assert out.ask_recommended is True
