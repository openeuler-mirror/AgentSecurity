"""敏感路径 Console 归属回归测试（2026-11）。

**背景**：敏感路径判定已从 L2 搬到 L1（`SensitivePathChecker`），runtime 种子也
放在 `L1_rules.sensitive_path_access`。但 Console 的 deny_mode 下拉条件写死
`layer === 'L2_rules'`，导致 L1 下的敏感路径规则看不到「仅拦截写入 / 仅拦截读取 /
读写均拦截」选项；同时在 L2 表单新增敏感路径会写进 `L2_rules`，而引擎的
`_sensitive_path_category` 只在 L1 为空时才回退 L2 —— 两条并存时新规则静默失效。

本文件守三件事：
1. 从 L2 表单新增敏感路径，必须落到 `L1_rules.sensitive_path_access`；
2. 历史 L2 条目不能因 L1 非空而被忽略（按指纹合并）；
3. L1 条目的 deny_mode 可改、且引擎能读到。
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
    from agent_moss.agents import clear_agent_extensions_cache
    from agent_moss.scenarios import clear_scenario_extensions_cache
    clear_agent_extensions_cache()
    clear_scenario_extensions_cache()
    from agent_moss.infra.config import invalidate_default_config_cache
    invalidate_default_config_cache()


@pytest.fixture
def console_client(tmp_path, monkeypatch):
    """隔离数据目录 + 默认（hot）规则来源模式的 Console 客户端。"""
    runtime = tmp_path / "agent_moss_runtime.json"
    monkeypatch.setenv("AGENT_MOSS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENT_MOSS_RUNTIME_CONFIG_PATH", str(runtime))
    monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
    for k in ("AGENT_MOSS_RULES_MODE", "AGENT_MOSS_RULES_BUILTIN_ONLY",
              "AGENT_MOSS_DISABLE_RULE_HOT_RELOAD", "AGENT_MOSS_EXTRA_RULES_DIR",
              "AGENT_MOSS_OVERRIDE_RULES_DIR", "AGENT_MOSS_CUSTOM_RULES",
              "AGENT_MOSS_SCENARIO"):
        monkeypatch.delenv(k, raising=False)
    _reset_caches()
    try:
        from fastapi.testclient import TestClient
        from agent_moss.server.app import create_app
        with TestClient(create_app()) as client:
            yield client, runtime
    finally:
        _reset_caches()


def test_add_sensitive_path_from_l2_lands_in_l1(console_client):
    """L2 表单新增敏感路径 → 统一存到 L1（引擎实际读取的位置）。"""
    client, runtime = console_client
    client.get("/console/api/config")  # 前端加载配置（种子落盘）

    resp = client.post("/console/api/rules", json={
        "layer": "L2_rules",
        "category": "sensitive_path_access",
        "path": "/tmp/agentmoss-sentinel",
        "desc": "测试哨兵路径",
        "deny_mode": "deny_both",
        "risk_level": "high",
    })
    assert resp.status_code == 200, resp.text[:300]

    on_disk = json.loads(runtime.read_text(encoding="utf-8"))
    l1_paths = [r.get("path") for r in
                on_disk["L1_rules"]["sensitive_path_access"]["rules"]]
    l2_paths = [r.get("path") for r in
                on_disk.get("L2_rules", {}).get("sensitive_path_access", {}).get("rules", [])]
    assert "/tmp/agentmoss-sentinel" in l1_paths
    assert "/tmp/agentmoss-sentinel" not in l2_paths


def test_legacy_l2_sensitive_path_is_merged(monkeypatch):
    """历史 L2 条目在 L1 非空时仍要生效（按指纹合并，L1 优先）。"""
    monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
    runtime = {
        "L1_rules": {"sensitive_path_access": {
            "category_enabled": True,
            "rules": [{"id": "l1-a", "path": "/tmp/l1-only", "desc": "L1", "deny_mode": "deny_write"}],
        }},
        "L2_rules": {"sensitive_path_access": {
            "category_enabled": True,
            "rules": [{"id": "l2-b", "path": "/tmp/l2-only", "desc": "L2", "deny_mode": "deny_read"}],
        }},
    }
    paths = {r["path"] for r in rc.get_enabled_l2_sensitive_paths(runtime, "linux")}
    assert "/tmp/l1-only" in paths
    assert "/tmp/l2-only" in paths


def test_l1_sensitive_path_deny_mode_update(console_client):
    """L1 敏感路径条目的 deny_mode 可改，且引擎 getter 读到的就是新值。"""
    client, runtime = console_client
    cfg = client.get("/console/api/config").json()
    rules = cfg["L1_rules"]["sensitive_path_access"]["rules"]
    assert rules, "L1 敏感路径种子不应为空"
    target = rules[0]
    rid = target["id"]
    assert target.get("deny_mode"), "敏感路径规则应带 deny_mode"

    resp = client.put("/console/api/rules/deny_mode", json={
        "layer": "L1_rules",
        "category": "sensitive_path_access",
        "rule_id": rid,
        "deny_mode": "deny_read",
    })
    assert resp.status_code == 200, resp.text[:300]

    on_disk = json.loads(runtime.read_text(encoding="utf-8"))
    got = next(r for r in on_disk["L1_rules"]["sensitive_path_access"]["rules"]
               if r["id"] == rid)
    assert got["deny_mode"] == "deny_read"

    rc._RUNTIME_CONFIG_CACHE.clear()
    loaded = {r["path"]: r for r in
              rc.get_enabled_l2_sensitive_paths(json.loads(runtime.read_text(encoding="utf-8")), "linux")}
    assert loaded[target["path"]]["deny_mode"] == "deny_read"
