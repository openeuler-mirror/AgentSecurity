"""判定档位（judgment_strength）与 Brain 入库分（2026-12）。

档位语义见 docs/process/DECISION_PRINCIPLES.md：confidence 只是兼容展示字段，
新代码看 strength（结论是谁给的）与 brain_admission_score（是否值得 Brain 学习）。
"""

import os

from agent_moss.engine.types import SecurityJudgment, derive_judgment_strength
from agent_moss.infra.parsers import parse_security_judgment


def test_derive_mapping():
    # 规则直接 Deny（L1/L2）→ confirmed（L1 与 L2 不应有层级差异）
    assert derive_judgment_strength(False, "heuristic", 95) == "confirmed"
    assert derive_judgment_strength(False, "logic_rule", 100) == "confirmed"
    assert derive_judgment_strength(False, "brain_rule", 100) == "confirmed"
    # L3 结论 → model（是否入库由 coordinator 的 Deny + 来源 + confidence>=90 条件决定）
    assert derive_judgment_strength(False, "llm", 95) == "model"
    assert derive_judgment_strength(True, "llm", 95) == "model"
    # 确定性放行 / 降级
    assert derive_judgment_strength(True, "whitelist_bypass", 100) == "fastpath"
    assert derive_judgment_strength(True, "disabled", 100) == "degraded"
    assert derive_judgment_strength(True, "llm_failure_fallback", 50) == "degraded"
    assert derive_judgment_strength(False, "llm_failure_fallback", 50) == "degraded"


def test_judgment_post_init():
    j = SecurityJudgment(allowed=False, reason="x", source="heuristic", confidence=95)
    assert j.strength == "confirmed"
    # 显式传入的档位不被覆盖
    j2 = SecurityJudgment(
        allowed=True, reason="x", source="heuristic_and_logic_only", strength="degraded",
    )
    assert j2.strength == "degraded"


def test_l3_missing_confidence_is_model_unknown():
    j = parse_security_judgment('{"allowed": true, "reason": "ok"}')
    assert j.strength == "model_unknown"
    j2 = parse_security_judgment('{"allowed": true, "reason": "ok", "confidence": 95}')
    assert j2.strength == "model"


def _run(cmd: str) -> dict:
    from agent_moss.engine.analyzer import analyze
    from agent_moss.profiles import get_profile

    return analyze(
        session_id=f"strength-{abs(hash(cmd))}",
        prompt_session="",
        action_history=[],
        a_next={"action_type": "bash", "action_detail": cmd},
        reason="",
        profile=get_profile("linux"),
        cwd="/tmp",
    )


def test_analyze_exposes_strength_fields():
    r = _run("cat /etc/shadow")
    assert r["judgment_strength"] == "confirmed"

    r2 = _run("ls -la")
    assert r2["judgment_strength"] == "fastpath"


def test_advisory_hits_recorded_for_medium_lead():
    """L1 medium 命中但未拦截（交 L3）→ advisory_hits 记录，不入库。"""
    r = _run("export TOKEN=abc")
    assert r.get("advisory_hits"), "medium 命中应记录为 advisory"
    assert r["judgment_strength"] in ("model", "degraded")
