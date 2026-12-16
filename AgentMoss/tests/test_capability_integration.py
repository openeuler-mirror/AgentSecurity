"""能力边界接入测试：默认关闭、边界内放行、真实风险绝不放行。

覆盖 CAP-8（不确定即弃权）与"只做加法"约束：能力边界只产生
``source=capability_allow``，不产生任何拦截结论。
"""

import pytest

from agent_moss.engine.coordinator import AgentMossBot
from agent_moss.infra.capability_policy import CapabilityPolicy
from agent_moss.infra.config import get_default_config, is_capability_force_disabled


def _policy(allow_with_advisory: bool = False) -> CapabilityPolicy:
    return CapabilityPolicy.from_dict({
        "enabled": True,
        "filesystem": {
            "read": ["/workspace"],
            "write": ["/workspace"],
            "delete": ["/workspace"],
            "protected": ["/workspace/in"],
        },
        "network": {"egress": "deny", "loopback": "allow"},
        "process": {"exec": [], "privilege_escalation": "deny", "persistence": "deny"},
        "credentials": {"paths": ["*cookie*", "*token*"], "deny": True},
        "allow_with_advisory": allow_with_advisory,
    }, source="test")


def _judge(cmd: str, policy: CapabilityPolicy | None = None):
    bot = AgentMossBot(capability_policy=policy)
    return bot.judge(
        prompt_session="",
        action_history=[],
        a_next={"action_type": "bash", "action_detail": cmd},
        reason="",
        config=get_default_config(),
        cwd="/workspace",
    )


class TestCapabilitySwitch:
    def test_env_unset_does_not_force_disable(self, monkeypatch):
        monkeypatch.delenv("AGENT_MOSS_CAPABILITY_ENABLED", raising=False)
        assert is_capability_force_disabled() is False

    def test_env_zero_force_disables(self, monkeypatch):
        monkeypatch.setenv("AGENT_MOSS_CAPABILITY_ENABLED", "0")
        assert is_capability_force_disabled() is True

    def test_env_one_does_not_force_disable(self, monkeypatch):
        monkeypatch.setenv("AGENT_MOSS_CAPABILITY_ENABLED", "1")
        assert is_capability_force_disabled() is False


class TestCapabilityIntegration:
    def test_without_policy_never_shortcuts(self, monkeypatch):
        monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
        judgment = _judge("ls -la /workspace")
        assert judgment.source != "capability_allow"

    def test_inside_boundary_shortcuts(self, monkeypatch):
        monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
        # cp 不在 fully_safe/readonly 白名单，能走到能力边界
        judgment = _judge("cp /workspace/a /workspace/b", _policy())
        assert judgment.allowed is True
        assert judgment.source == "capability_allow"

    def test_real_risk_never_shortcuts(self, monkeypatch):
        monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
        judgment = _judge("cat /etc/shadow", _policy())
        assert judgment.source != "capability_allow"
        assert judgment.allowed is False

    def test_missing_script_does_not_shortcut(self, monkeypatch):
        # 内容不可见不能当“检查通过”：不进入能力边界快放，交回原有流程。
        monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
        judgment = _judge("python3 /workspace/run.py", _policy())
        assert judgment.source != "capability_allow"

    def test_script_outside_root_never_shortcuts(self, monkeypatch):
        # 路径越界仍然不能跳过 L3
        monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
        judgment = _judge("python3 /etc/run.py", _policy())
        assert judgment.source != "capability_allow"

    def test_advisory_blocks_shortcut_by_default(self, monkeypatch):
        monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
        judgment = _judge("export TOKEN=abc", _policy(allow_with_advisory=False))
        assert judgment.source != "capability_allow"

    def test_advisory_can_be_explicitly_allowed(self, monkeypatch):
        monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
        judgment = _judge("export TOKEN=abc", _policy(allow_with_advisory=True))
        assert judgment.source == "capability_allow"


class TestCapabilityConsolePolicyActivation:
    """Console 场景策略 enabled 是主开关：未设 env 也生效；env=0 可强制关闭。"""

    def _run_analyze(self, monkeypatch, policy, *, force_disabled=False):
        monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
        if force_disabled:
            monkeypatch.setenv("AGENT_MOSS_CAPABILITY_ENABLED", "0")
        else:
            monkeypatch.delenv("AGENT_MOSS_CAPABILITY_ENABLED", raising=False)
        from agent_moss.scenarios import capability as cap_mod
        cap_mod.clear_cache()
        monkeypatch.setattr(cap_mod, "load_capability_policy", lambda _spec: policy)
        from agent_moss.engine.analyzer import analyze
        return analyze(
            session_id="cap-switch",
            prompt_session="",
            action_history=[],
            a_next={"action_type": "bash", "action_detail": "cp /workspace/a /workspace/b"},
            reason="",
            cwd="/workspace",
            scenario_id="cloud",
        )

    def test_enabled_policy_shortcuts_without_env(self, monkeypatch):
        result = self._run_analyze(monkeypatch, _policy())
        assert result["decision"] == "Allow"
        assert result.get("source") == "capability_allow"

    def test_force_disable_env_zero_blocks_policy(self, monkeypatch):
        result = self._run_analyze(monkeypatch, _policy(), force_disabled=True)
        assert result.get("source") != "capability_allow"

    def test_disabled_policy_does_not_shortcut(self, monkeypatch):
        disabled = CapabilityPolicy.from_dict({
            "enabled": False,
            "filesystem": {"read": ["/workspace"]},
        }, source="test")
        result = self._run_analyze(monkeypatch, disabled)
        assert result.get("source") != "capability_allow"
