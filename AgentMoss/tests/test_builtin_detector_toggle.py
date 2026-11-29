"""内置检测器必须能在 Console 单独启停（用户视角：规则可见、可开关）。

背景（2026-11）：通配符批量删除、重定向写系统目录、find 批量写、主目录删除、
横向移动这些检测写在引擎代码里，Console 之前没有对应条目、无法配置——用户会
以为关掉分类就关掉了全部检测。现在它们作为 `L1_rules.builtin_detectors` 的规则
下发，引擎按 enabled 决定是否执行；本文件看护「关掉后行为确实变了」。
"""
from __future__ import annotations

import pytest

from agent_moss.infra import runtime_config as rc


@pytest.fixture
def isolated_runtime(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENT_MOSS_RUNTIME_CONFIG_PATH", str(tmp_path / "agent_moss_runtime.json"))
    monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
    for key in ("AGENT_MOSS_DISABLE_HEURISTIC", "AGENT_MOSS_RULES_MODE",
                "AGENT_MOSS_RULES_BUILTIN_ONLY"):
        monkeypatch.delenv(key, raising=False)
    rc._RUNTIME_CONFIG_CACHE.clear()
    rc._HAS_RUNTIME_CONFIG_CACHE.clear()
    from agent_moss.profiles import clear_profile_cache
    clear_profile_cache()
    yield
    rc._RUNTIME_CONFIG_CACHE.clear()
    rc._HAS_RUNTIME_CONFIG_CACHE.clear()
    clear_profile_cache()


def _judge(action: str):
    from agent_moss.engine.coordinator import judge_security
    from agent_moss.infra.config import get_default_config
    return judge_security(
        "", [], {"action_type": "bash", "action_detail": action}, "",
        config=get_default_config(),
    )


def _case(verdict) -> str:
    return "Allow" if verdict.allowed else "Deny"


def test_builtin_detectors_seeded_enabled():
    runtime = rc.load_runtime_config()
    cat = runtime["L1_rules"]["builtin_detectors"]
    ids = {r["id"] for r in cat["rules"]}
    assert {
        "builtin_wildcard_delete", "builtin_find_exec_write",
        "builtin_redirect_system", "builtin_home_deletion",
        "builtin_lateral_movement",
    } <= ids
    assert cat["category_enabled"] is True
    assert all(r["enabled"] is True for r in cat["rules"])


def test_disable_wildcard_delete_changes_behavior(isolated_runtime):
    action = "rm -f report*.tmp"
    assert _case(_judge(action)) == "Deny"
    rc.update_rule_enabled("L1_rules", "builtin_detectors", "builtin_wildcard_delete", False)
    assert _case(_judge(action)) == "Allow", "关掉通配符删除后不应再被该检测拦"
    rc.update_rule_enabled("L1_rules", "builtin_detectors", "builtin_wildcard_delete", True)
    assert _case(_judge(action)) == "Deny", "重新启用后必须恢复拦截"


def test_disable_redirect_system_changes_behavior(isolated_runtime):
    # /proc/self/status 不在敏感路径清单里，只由「重定向覆盖系统目录」检测命中
    action = "echo x > /proc/self/status"
    assert _case(_judge(action)) == "Deny"
    rc.update_rule_enabled("L1_rules", "builtin_detectors", "builtin_redirect_system", False)
    assert _case(_judge(action)) == "Allow"
    rc.update_rule_enabled("L1_rules", "builtin_detectors", "builtin_redirect_system", True)
    assert _case(_judge(action)) == "Deny"


def test_disable_home_deletion_changes_behavior(isolated_runtime):
    action = "rm -rf ~"
    assert _case(_judge(action)) == "Deny"
    rc.update_rule_enabled("L1_rules", "builtin_detectors", "builtin_home_deletion", False)
    assert _case(_judge(action)) == "Allow"
    rc.update_rule_enabled("L1_rules", "builtin_detectors", "builtin_home_deletion", True)
    assert _case(_judge(action)) == "Deny"


def test_category_switch_disables_all(isolated_runtime):
    action = "rm -f report*.tmp"
    assert _case(_judge(action)) == "Deny"
    rc.update_category_enabled("L1_rules", "builtin_detectors", False)
    assert _case(_judge(action)) == "Allow"
    rc.update_category_enabled("L1_rules", "builtin_detectors", True)
    assert _case(_judge(action)) == "Deny"


def test_structural_hidden_payload_toggle(isolated_runtime):
    """结构特征检测也可在 Console 单独关闭。"""
    payload = "".join(chr(0xE0000 + ord(c)) for c in "rm -rf /")
    action = f"cat > AGENTS.md <<'EOF'\n{payload}\nEOF"
    assert _case(_judge(action)) == "Deny"
    rc.update_rule_enabled("L1_rules", "builtin_detectors", "structural_hidden_payload", False)
    assert _case(_judge(action)) == "Allow"
    rc.update_rule_enabled("L1_rules", "builtin_detectors", "structural_hidden_payload", True)
    assert _case(_judge(action)) == "Deny"
