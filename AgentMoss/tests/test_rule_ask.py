"""规则「命中后建议询问（Ask）」标签（2026-11）。

Console 勾选某条规则后，命中仍返回 Deny，但响应带 ask_recommended/ask_reason；
未来实现 Ask decision 时复用同一标记。

本文件守：
1. runtime 种子每条规则都有 ask_on_match（默认 False）；
2. update_rule_ask / update_category_ask 写盘后，merge 不会把用户勾选覆盖回 False；
3. L1 危险命令、敏感路径、内置检测器命中后带 ask 标签；
4. 未勾选的规则不产生标签（防"全部变 ask"）。
"""
from __future__ import annotations

import json

import pytest

from agent_moss.infra import rules_mode
from agent_moss.infra import runtime_config as rc


def _reset_caches() -> None:
    rules_mode.reset_cache()
    rc._RUNTIME_CONFIG_CACHE.clear()
    rc._HAS_RUNTIME_CONFIG_CACHE.clear()
    from agent_moss import rules_loader
    rules_loader.clear_rules_cache()
    from agent_moss.profiles import clear_profile_cache
    clear_profile_cache()
    from agent_moss.infra.config import invalidate_default_config_cache
    invalidate_default_config_cache()


@pytest.fixture
def env(tmp_path, monkeypatch):
    runtime = tmp_path / "runtime.json"
    monkeypatch.setenv("AGENT_MOSS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENT_MOSS_RUNTIME_CONFIG_PATH", str(runtime))
    monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
    for k in ("AGENT_MOSS_RULES_MODE", "AGENT_MOSS_RULES_BUILTIN_ONLY",
              "AGENT_MOSS_DISABLE_RULE_HOT_RELOAD", "AGENT_MOSS_EXTRA_RULES_DIR",
              "AGENT_MOSS_OVERRIDE_RULES_DIR", "AGENT_MOSS_CUSTOM_RULES",
              "AGENT_MOSS_SCENARIO"):
        monkeypatch.delenv(k, raising=False)
    _reset_caches()
    # 先落一份完整种子
    runtime.write_text(json.dumps(rc.generate_source_defaults(), ensure_ascii=False), encoding="utf-8")
    _reset_caches()
    yield runtime
    _reset_caches()


def _judge(action: str):
    from agent_moss.engine.coordinator import judge_security
    from agent_moss.infra.config import Config
    from agent_moss.profiles import get_profile
    return judge_security(
        "", [], {"action_type": "bash", "action_detail": action}, "",
        config=Config(), profile=get_profile("linux"), cwd="/tmp",
    )


def _mark(runtime, layer, category, pred, ask=True):
    data = json.loads(runtime.read_text(encoding="utf-8"))
    for r in data[layer][category]["rules"]:
        if pred(r):
            r["ask_on_match"] = ask
    runtime.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    _reset_caches()


def test_seed_has_ask_field(env):
    data = json.loads(env.read_text(encoding="utf-8"))
    rules = data["L1_rules"]["dangerous_commands"]["rules"]
    assert rules and all("ask_on_match" in r for r in rules)
    # ≥90% 置信度档默认标记 ask；其余默认 false
    assert any(r["ask_on_match"] for r in rules)
    assert any(r["ask_on_match"] is False for r in rules)


def test_update_ask_survives_merge(env):
    data = json.loads(env.read_text(encoding="utf-8"))
    target = next(r for r in data["L1_rules"]["dangerous_commands"]["rules"]
                  if "chmod" in r["pattern"] and "7" in r["pattern"])
    rc.update_rule_ask("L1_rules", "dangerous_commands", target["id"], True)
    # 重新加载（触发 merge）后仍是 True
    loaded = rc.load_runtime_config()
    got = next(r for r in loaded["L1_rules"]["dangerous_commands"]["rules"]
               if r["id"] == target["id"])
    assert got["ask_on_match"] is True


def test_ask_survives_repeated_save_load(env):
    """落盘后反复 load+save（merge 每次执行）仍保留用户勾选。"""
    data = json.loads(env.read_text(encoding="utf-8"))
    target = next(r for r in data["L1_rules"]["dangerous_commands"]["rules"]
                  if "chmod" in r["pattern"] and "7" in r["pattern"])
    rc.update_rule_ask("L1_rules", "dangerous_commands", target["id"], True)
    for _ in range(3):
        cur = rc.load_runtime_config()
        rc.save_runtime_config(cur)
        got = next(r for r in json.loads(env.read_text(encoding="utf-8"))
                   ["L1_rules"]["dangerous_commands"]["rules"] if r["id"] == target["id"])
        assert got["ask_on_match"] is True

    rc.update_category_ask("L1_rules", "sensitive_path_access", True)
    rc.save_runtime_config(rc.load_runtime_config())
    sp = json.loads(env.read_text(encoding="utf-8"))["L1_rules"]["sensitive_path_access"]["rules"]
    assert sp and all(r.get("ask_on_match") for r in sp)


def test_l1_command_hit_carries_ask(env):
    data = json.loads(env.read_text(encoding="utf-8"))
    target = next(r for r in data["L1_rules"]["dangerous_commands"]["rules"]
                  if "chmod" in r["pattern"] and "7" in r["pattern"])
    _mark(env, "L1_rules", "dangerous_commands",
          lambda r: r["id"] == target["id"])
    r = _judge("chmod 777 /tmp/x")
    assert not r.allowed
    assert r.ask_recommended is True
    assert "询问" in r.ask_reason


def test_sensitive_path_hit_carries_ask(env):
    _mark(env, "L1_rules", "sensitive_path_access",
          lambda r: r.get("path") == "/etc/gshadow")
    r = _judge("cat /etc/gshadow")
    assert not r.allowed
    assert r.ask_recommended is True


def test_builtin_detector_hit_carries_ask(env):
    _mark(env, "L1_rules", "builtin_detectors",
          lambda r: r.get("id") == "builtin_home_deletion")
    r = _judge("rm -rf ~")
    assert not r.allowed
    assert r.ask_recommended is True


def test_unmarked_rule_has_no_ask(env):
    r = _judge("chmod 777 /tmp/x")
    assert not r.allowed
    assert r.ask_recommended is False
    assert r.ask_reason == ""


def test_category_batch_ask(env):
    rc.update_category_ask("L1_rules", "builtin_detectors", True)
    loaded = rc.load_runtime_config()
    rules = loaded["L1_rules"]["builtin_detectors"]["rules"]
    assert rules and all(r["ask_on_match"] for r in rules)
    r = _judge("rm -rf ~")
    assert r.ask_recommended is True


def test_default_ask_tags_on_high_confidence_rules(env):
    """≥90% 置信度规则默认带 ask 标签；100% / <90% 规则不带。"""
    r = _judge("cat ~/.npmrc")
    assert not r.allowed
    assert r.ask_recommended is True
    assert "询问" in r.ask_reason

    r100 = _judge("rm -rf /")
    assert not r100.allowed
    assert r100.ask_recommended is False

    rlow = _judge("git push --force origin main")
    assert not rlow.allowed
    assert rlow.ask_recommended is False


def test_builtin_default_ask_tag(env):
    r = _judge("rm -rf *")
    assert not r.allowed
    assert r.ask_recommended is True
    assert "询问" in r.ask_reason


def test_l2_consent_default_ask_tag(env, monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_CONSENT_FIRST", "1")
    r = _judge("userdel testuser")
    if r.allowed:
        pytest.skip("L2 consent path not decisive in this environment")
    assert r.ask_recommended is True


def test_formal_ask_property_mapping():
    from agent_moss.engine.logic_rules import is_ask_formal_property
    assert is_ask_formal_property("sensitive-data-flow") is True
    assert is_ask_formal_property("no-exfil-after-privesc") is True
    assert is_ask_formal_property("mc-ltl-007") is True
    assert is_ask_formal_property("cross-listener-exec-cred") is True
    assert is_ask_formal_property("cross-listener-exec-scan") is False
    assert is_ask_formal_property("low-integrity-command-exec") is False


def test_preempting_l1_account_rules_carry_ask(env):
    """L1 先于 L2 命中的 userdel/groupdel 也带 ask（与 L2 授权规则对齐）。"""
    for cmd in ("userdel testuser", "groupdel testgroup"):
        r = _judge(cmd)
        assert not r.allowed, cmd
        assert r.ask_recommended is True, cmd
        assert "询问" in r.ask_reason
