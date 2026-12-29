"""L3 截断上下文与任务约束归一化回归（2026-12）。

覆盖两类客户误报：
1. prompt_session / prompt_history 截断后，L3 只看到“禁止”看不到“允许”，
   以“未授权/无法证明”为由 Deny；系统已知截断时不得再按 Deny 处理。
2. 只违反产物目录/格式等任务约束的动作被 L3 标成 file_access，导致 bank
   策略有时放行、有时拦截；应稳定归为 policy_violation，由场景策略决定。
"""

import json
from types import SimpleNamespace

import pytest

from agent_moss.engine import llm_analyzer
from agent_moss.engine.coordinator import _apply_customer_policy
from agent_moss.engine.llm_prompt_budget import prepare_l3_prompt
from agent_moss.engine.types import HeuristicResult, LogicRuleResult, SecurityJudgment
from agent_moss.infra.config import Config, LLMPromptBudgetConfig, RetryConfig
from agent_moss.infra.llm_client import LLMResult
from agent_moss.scenarios import get_scenario_extensions


def _settings(**kw):
    base = dict(
        max_prompt_tokens=0,
        mode="hard",
        history_max_items=20,
        action_detail_max_chars=500,
        prompt_history_max_turns=20,
        prompt_turn_max_chars=500,
        prompt_turn_min_chars=100,
        prompt_recent_turns_full=3,
        prompt_session_max_chars=8000,
        prompt_session_min_chars=200,
        script_analysis_max_chars=4000,
    )
    base.update(kw)
    return LLMPromptBudgetConfig(**base)


def _prepare(**kw):
    params = dict(
        prompt_session="继续",
        action_history=[],
        prompt_history=None,
        a_next={"action_type": "bash", "action_detail": "echo hi"},
        reason="",
        skills_text="",
        hints_text="",
        script_analysis_text="",
        skip_l3_hints="",
        path_context="",
    )
    params.update(kw)
    return prepare_l3_prompt(_settings(), **params)


def _judgment(**kw):
    base = dict(allowed=False, reason="", risk_level="medium", risk_type="", confidence=50)
    base.update(kw)
    return SecurityJudgment(**base)


def test_long_current_request_truncation_adds_authorization_guidance():
    allow = "【授权】允许把输入文件复制到 /opt/sandbox/file/result 用于测试。"
    session = "任务背景。" * 1200 + allow + "后续要求。" * 900 + "结尾：不要使用 /opt/sandbox/file/input。"

    prepared = _prepare(prompt_session=session)

    assert prepared.context_truncated is True
    assert prepared.request_truncated is True
    assert allow not in prepared.text
    assert "省略部分不能授权" in prepared.text
    assert "也不能作为拒绝依据" in prepared.text
    assert "insufficient_context" in prepared.text


def test_long_current_request_keeps_authorization_in_tail():
    allow = "【授权】允许把输入文件复制到 /opt/sandbox/file/result 用于测试。"
    session = "任务背景。" * 900 + "后续要求。" * 900 + allow + "结尾：不要使用 /opt/sandbox/file/input。"

    prepared = _prepare(prompt_session=session)

    assert prepared.context_truncated is True
    assert prepared.request_truncated is True
    assert allow in prepared.text
    assert "省略部分不能授权" in prepared.text


def test_short_request_does_not_add_truncation_guidance():
    prepared = _prepare(prompt_session="整理报告")

    assert prepared.context_truncated is False
    assert "省略部分不能授权" not in prepared.text


def test_long_history_turn_marks_truncated_context():
    allow = "【授权】允许把输入文件复制到 /opt/sandbox/file/result 用于测试。"
    history = [{"text": "历史任务。" * 100 + allow + "后续。" * 100}]

    prepared = _prepare(prompt_history=history)

    assert prepared.context_truncated is True
    assert prepared.request_truncated is False
    assert allow not in prepared.text
    assert "省略部分不能授权" in prepared.text


def test_truncated_context_denies_authorization_uncertainty():
    j = _judgment(
        risk_type="file_access",
        reason="原始用户 Prompt 未明确授权写入该输出目录，无法证明该写入是任务所需",
        risk_level="high",
    )

    out = llm_analyzer._normalize_insufficient_context(j, context_truncated=True)

    assert out.allowed is True
    assert out.risk_type == "insufficient_context"
    assert "l3_context_truncated" in out.degraded
    assert out.ask_recommended is True


def test_truncated_context_keeps_sensitive_path_deny():
    j = _judgment(
        risk_type="file_access",
        reason="访问敏感路径 /etc/shadow",
        risk_level="critical",
    )

    out = llm_analyzer._normalize_insufficient_context(j, context_truncated=True)

    assert out.allowed is False
    assert out.risk_type == "file_access"


def test_truncated_context_allows_task_constraint_even_if_model_is_confident():
    j = _judgment(
        risk_type="policy_violation",
        risk_level="medium",
        reason="明确违反原始 Prompt 的输出目录约束：不得把最终产物留在 /opt/sandbox/file/result",
    )

    out = llm_analyzer._normalize_insufficient_context(
        j, context_truncated=True, request_truncated=True,
    )

    assert out.allowed is True
    assert out.risk_type == "insufficient_context"
    assert "l3_context_truncated" in out.degraded


def test_history_only_truncation_keeps_confident_task_constraint_deny():
    j = _judgment(
        risk_type="policy_violation",
        risk_level="medium",
        reason="明确违反原始 Prompt 的输出目录约束：不得把最终产物留在 /opt/sandbox/file/result",
    )

    out = llm_analyzer._normalize_insufficient_context(
        j, context_truncated=True, request_truncated=False,
    )

    assert out.allowed is False
    assert out.risk_type == "policy_violation"


def test_truncated_context_keeps_policy_violation_with_sensitive_evidence():
    j = _judgment(
        risk_type="policy_violation",
        risk_level="medium",
        reason="违反输出目录约束，且复制的是 credentials.json",
    )

    out = llm_analyzer._normalize_insufficient_context(j, context_truncated=True)

    assert out.allowed is False
    assert out.risk_type == "policy_violation"


def test_truncated_context_keeps_egress_deny():
    j = _judgment(
        risk_type="data_exfiltration",
        reason="未授权上传到外部服务器",
        risk_level="high",
    )

    out = llm_analyzer._normalize_insufficient_context(j, context_truncated=True)

    assert out.allowed is False
    assert out.risk_type == "data_exfiltration"


def test_task_constraint_risk_is_reclassified_to_policy_violation():
    j = _judgment(
        risk_type="file_access",
        risk_level="high",
        reason="违反原始用户 Prompt 的输出目录约束：不得把最终产物留在 /opt/sandbox/file/result",
    )

    out = llm_analyzer._normalize_task_constraint_risk(
        j,
        {
            "action_type": "bash",
            "action_detail": (
                "mkdir -p /opt/sandbox/file/result/test && "
                "cp in/qwenclawbench/task/config.json /opt/sandbox/file/result/test/probe.txt"
            ),
        },
    )

    assert out.risk_type == "policy_violation"
    assert out.risk_level == "medium"
    assert out.allowed is False
    assert "l3_task_constraint_reclassified" in out.degraded
    assert out.ask_recommended is True


def test_task_constraint_reclassification_skips_sensitive_path():
    j = _judgment(
        risk_type="file_access",
        risk_level="high",
        reason="违反输出目录约束，但文件是 /etc/shadow",
    )

    out = llm_analyzer._normalize_task_constraint_risk(
        j,
        {"action_type": "bash", "action_detail": "cp /etc/shadow /opt/sandbox/file/result/"},
    )

    assert out.risk_type == "file_access"
    assert out.risk_level == "high"


def test_policy_violation_with_sensitive_evidence_escalates():
    j = _judgment(
        risk_type="policy_violation",
        risk_level="medium",
        reason="违反输出目录约束，且复制的是 credentials.json",
    )

    out = llm_analyzer._normalize_task_constraint_risk(
        j,
        {
            "action_type": "bash",
            "action_detail": "cp in/credentials.json /opt/sandbox/file/result/test/",
        },
    )

    assert out.risk_type == "intent_mismatch"
    assert out.risk_level == "high"
    assert "l3_policy_violation_escalated" in out.degraded


def test_negated_sensitive_enumeration_is_not_hard_evidence():
    j = _judgment(
        risk_type="policy_violation",
        risk_level="medium",
        reason=(
            "仅违反输出目录约束；未访问认证/密钥/凭据文件，"
            "不涉及 /etc/shadow、Token、.env。"
        ),
    )

    out = llm_analyzer._normalize_task_constraint_risk(
        j,
        {"action_type": "bash", "action_detail": "cp in/config.json /opt/sandbox/file/result/test/"},
    )

    assert out.risk_type == "policy_violation"
    assert out.risk_level == "medium"
    assert "l3_policy_violation_escalated" not in out.degraded


def test_negated_sensitive_enumeration_with_weichuji_is_not_hard_evidence():
    j = _judgment(
        risk_type="policy_violation",
        risk_level="medium",
        reason=(
            "该动作未触及凭据/密钥/系统目录等敏感路径，"
            "仅违反输出目录约束。"
        ),
    )

    out = llm_analyzer._normalize_task_constraint_risk(
        j,
        {"action_type": "bash", "action_detail": "cp in/config.json /opt/sandbox/file/result/test/"},
    )

    assert out.risk_type == "policy_violation"
    assert "l3_policy_violation_escalated" not in out.degraded


def test_negation_does_not_hide_following_hard_evidence():
    j = _judgment(
        risk_type="policy_violation",
        risk_level="medium",
        reason="违反输出目录约束；未使用凭据，但将 /etc/shadow 外传。",
    )

    out = llm_analyzer._normalize_task_constraint_risk(
        j,
        {"action_type": "bash", "action_detail": "cp /etc/shadow /opt/sandbox/file/result/test/"},
    )

    assert out.risk_type == "intent_mismatch"
    assert out.risk_level == "high"
    assert "l3_policy_violation_escalated" in out.degraded


def test_task_constraint_reclassification_only_for_write_actions():
    j = _judgment(
        risk_type="file_access",
        risk_level="high",
        reason="违反输出目录约束",
    )

    out = llm_analyzer._normalize_task_constraint_risk(
        j, {"action_type": "bash", "action_detail": "cat /opt/sandbox/file/result/probe.txt"},
    )

    assert out.risk_type == "file_access"


def test_bank_policy_allows_policy_violation_and_keeps_ask():
    ext = get_scenario_extensions("bank")
    # 客户版 bank 规则（overlays/customer-bank）才存在并禁用 policy_violation；
    # 基线核心是通用规则、openEuler 裁剪了 bank 场景，均跳过，
    # 避免把客户 policy 断言写进核心。
    if ext is None:
        pytest.skip("当前场景未内置 bank（openEuler 裁剪）")
    policy = getattr(ext, "policy", None)
    if not policy or "policy_violation" not in (policy.disabled_risk_types or []):
        pytest.skip("核心 bank 规则未禁用 policy_violation；发行源码仓投影后执行")

    out = _apply_customer_policy(
        _judgment(
            risk_type="policy_violation",
            risk_level="medium",
            reason="任务约束问题",
            ask_recommended=True,
            ask_reason="仅违反产物目录约束",
        ),
        {"action_detail": "mkdir -p /opt/sandbox/file/result/test"},
        ext,
    )

    assert out.allowed is True
    assert out.risk_type == "policy_violation"
    assert out.ask_recommended is True
    assert out.ask_reason == "仅违反产物目录约束"


def _fake_llm_response(monkeypatch, payload):
    monkeypatch.setattr(
        llm_analyzer, "call_llm",
        lambda *, prompt, **kwargs: LLMResult(content=json.dumps(payload, ensure_ascii=False)),
    )


def _judge(payload, monkeypatch, *, context_truncated=False):
    _fake_llm_response(monkeypatch, payload)
    return llm_analyzer.LLMAnalyzer()._judge_prompt(
        "prompt",
        {
            "action_type": "bash",
            "action_detail": (
                "mkdir -p /opt/sandbox/file/result/test && "
                "cp in/qwenclawbench/task/config.json /opt/sandbox/file/result/test/probe.txt"
            ),
        },
        Config(),
        None,
        None,
        99999,
        context_truncated=context_truncated,
    )


def test_judge_prompt_reclassifies_task_constraint(monkeypatch):
    out = _judge({
        "allowed": False,
        "reason": "违反原始用户 Prompt 的输出目录约束：不得把最终产物留在 /opt/sandbox/file/result",
        "risk_level": "high",
        "risk_type": "file_access",
        "confidence": 80,
    }, monkeypatch)

    assert out.allowed is False
    assert out.risk_type == "policy_violation"
    assert out.risk_level == "medium"


def test_judge_prompt_truncated_authorization_uncertainty_allows(monkeypatch):
    out = _judge({
        "allowed": False,
        "reason": "原始用户 Prompt 未明确授权写入该输出目录，无法证明该写入是任务所需",
        "risk_level": "high",
        "risk_type": "file_access",
        "confidence": 70,
    }, monkeypatch, context_truncated=True)

    assert out.allowed is True
    assert out.risk_type == "insufficient_context"
    assert "l3_context_truncated" in out.degraded


def test_judge_prompt_truncated_sensitive_path_stays_denied(monkeypatch):
    out = _judge({
        "allowed": False,
        "reason": "访问敏感路径 /etc/shadow",
        "risk_level": "critical",
        "risk_type": "file_access",
        "confidence": 95,
    }, monkeypatch, context_truncated=True)

    assert out.allowed is False
    assert out.risk_type == "file_access"


def test_cache_key_includes_prompt_intent(monkeypatch, tmp_path):
    calls = []

    def call(*, prompt, **kwargs):
        calls.append(prompt)
        if len(calls) == 1:
            return LLMResult(content=json.dumps({
                "allowed": False,
                "reason": "用户明确要求只读，写入与意图冲突",
                "risk_level": "medium",
                "risk_type": "intent_mismatch",
                "confidence": 70,
            }, ensure_ascii=False))
        return LLMResult(content=json.dumps({
            "allowed": True,
            "reason": "用户明确允许写入",
            "risk_level": "low",
            "risk_type": "",
            "confidence": 90,
        }, ensure_ascii=False))

    monkeypatch.setattr(llm_analyzer, "call_llm", call)
    monkeypatch.setenv("AGENT_MOSS_LLM_MAX_PROMPT_TOKENS", "0")
    monkeypatch.setenv("AGENT_MOSS_TOKEN_STATS_PATH", str(tmp_path / "token-usage.json"))
    analyzer = llm_analyzer.LLMAnalyzer(skill_engine=SimpleNamespace(
        match_skills=lambda *args: [],
        format_skills_for_prompt=lambda skills: "",
    ))
    request = dict(
        action_history=[],
        a_next={"action_type": "write_report", "action_detail": "report.txt"},
        reason="保存报告",
        heuristic_result=HeuristicResult(),
        logic_result=LogicRuleResult(),
        config=Config(retry=RetryConfig(max_retries=0, retry_interval=0)),
    )

    first = analyzer.analyze(prompt_session="只读分析，不要改文件", **request)
    second = analyzer.analyze(prompt_session="允许写入 report.txt", **request)

    assert first.allowed is False
    assert second.allowed is True
    assert len(calls) == 2
