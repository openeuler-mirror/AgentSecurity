"""规则集/编译缓存不得影响热更新（2026-11 性能优化看护）。

性能优化给「生效规则集 + 编译后的正则 / 敏感路径」加了进程级缓存，键含
runtime 文件指纹（path/mtime_ns/size）与规则目录指纹。本文件守：
1. Console（或手工）改 runtime 后，**下一次判定**立即使用新规则，不会因为
   缓存继续用旧规则；
2. 禁用/启用、改 pattern 都立即生效；
3. 删除 runtime 文件后回到源码默认，不残留旧规则。
"""
from __future__ import annotations

import json

import pytest

from agent_moss.infra import runtime_config as rc

_REAL_HAS_RUNTIME_CONFIG = rc.has_runtime_config


@pytest.fixture
def hot_env(tmp_path, monkeypatch):
    cfg = tmp_path / "agent_moss_runtime.json"
    monkeypatch.setenv("AGENT_MOSS_RUNTIME_CONFIG_PATH", str(cfg))
    monkeypatch.setenv("AGENT_MOSS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
    monkeypatch.delenv("AGENT_MOSS_RULES_BUILTIN_ONLY", raising=False)
    monkeypatch.delenv("AGENT_MOSS_DISABLE_RULE_HOT_RELOAD", raising=False)
    monkeypatch.setattr(rc, "has_runtime_config", _REAL_HAS_RUNTIME_CONFIG)

    from agent_moss.infra import rules_mode
    rules_mode.reset_cache()
    rc._RUNTIME_CONFIG_CACHE.clear()
    rc._HAS_RUNTIME_CONFIG_CACHE.clear()
    from agent_moss.infra.config import invalidate_default_config_cache
    invalidate_default_config_cache()

    yield cfg

    from agent_moss.infra.config import invalidate_default_config_cache
    invalidate_default_config_cache()
    rules_mode.reset_cache()


def _write(cfg, rule_enabled=True, pattern="cache-probe"):
    data = {
        "version": 1,
        "layers": dict(rc.DEFAULT_LAYERS),
        "L1_rules": {
            "dangerous_commands": {
                "category_enabled": True,
                "rules": [{
                    "id": "cache-probe",
                    "pattern": pattern,
                    "risk_level": "critical",
                    "risk_type": "custom_rule",
                    "reason": "cache hot reload probe",
                    "enabled": rule_enabled,
                    "builtin": False,
                }],
            },
        },
    }
    cfg.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _judge(action: str):
    from agent_moss.engine.coordinator import judge_security
    from agent_moss.infra.config import Config
    from agent_moss.profiles import get_profile
    return judge_security(
        "", [], {"action_type": "bash", "action_detail": action}, "",
        config=Config(), profile=get_profile("linux"), cwd="/tmp",
    )


def test_rule_edit_is_hot_despite_cache(hot_env):
    """改 runtime 后下一次判定立即生效（缓存按文件指纹失效）。"""
    _write(hot_env, rule_enabled=True)
    assert not _judge("echo cache-probe").allowed

    # 禁用 → 下一次判定不再命中（缓存不得继续返回旧规则集）
    _write(hot_env, rule_enabled=False)
    assert _judge("echo cache-probe").allowed

    # 重新启用 → 立即恢复拦截
    _write(hot_env, rule_enabled=True)
    assert not _judge("echo cache-probe").allowed


def test_pattern_edit_is_hot(hot_env):
    """改规则内容（pattern）后立即按新正则匹配。"""
    _write(hot_env, pattern="cache-probe-v1")
    assert not _judge("echo cache-probe-v1").allowed
    assert _judge("echo cache-probe-v2").allowed

    _write(hot_env, pattern="cache-probe-v2")
    assert _judge("echo cache-probe-v1").allowed
    assert not _judge("echo cache-probe-v2").allowed


def test_runtime_removed_falls_back_to_source(hot_env):
    """删除 runtime 后回到源码默认，旧自定义规则不残留。"""
    _write(hot_env)
    assert not _judge("echo cache-probe").allowed
    hot_env.unlink()
    rc._RUNTIME_CONFIG_CACHE.clear()
    rc._HAS_RUNTIME_CONFIG_CACHE.clear()
    assert _judge("echo cache-probe").allowed
