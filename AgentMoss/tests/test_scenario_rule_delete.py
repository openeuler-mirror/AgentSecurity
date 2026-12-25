"""场景规则删除保护：活跃 builtin 场景规则不可删除，自定义/source_removed 可删除。"""

from agent_moss.infra import runtime_config as rc


def _setup_runtime(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_MOSS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv(
        "AGENT_MOSS_RUNTIME_CONFIG_PATH", str(tmp_path / "agent_moss_runtime.json")
    )
    rc._RUNTIME_CONFIG_CACHE.clear()
    rc._HAS_RUNTIME_CONFIG_CACHE.clear()
    return rc.load_runtime_config()


def _scenario_rules(runtime, category="extra_command_patterns"):
    return runtime["scenario_rules"]["bank"][category]["rules"]


def test_delete_scenario_rule_rejects_active_builtin(monkeypatch, tmp_path):
    runtime = _setup_runtime(monkeypatch, tmp_path)
    builtin = next(r for r in _scenario_rules(runtime) if r.get("builtin") is True)

    after = rc.delete_scenario_rule(
        "bank", "extra_command_patterns", {"pattern": builtin["pattern"]}
    )

    remaining = [
        r for r in _scenario_rules(after)
        if rc._rule_fingerprint(r) == rc._rule_fingerprint(builtin)
    ]
    assert len(remaining) == 1, "活跃 builtin 场景规则不应被删除"


def test_delete_scenario_rule_allows_custom_rule(monkeypatch, tmp_path):
    _setup_runtime(monkeypatch, tmp_path)
    rc.add_scenario_rule(
        "bank",
        "extra_command_patterns",
        {
            "pattern": "custom-scenario-cmd",
            "risk_level": "high",
            "risk_type": "custom",
        },
    )

    after = rc.delete_scenario_rule(
        "bank", "extra_command_patterns", {"pattern": "custom-scenario-cmd"}
    )

    assert not any(
        r.get("pattern") == "custom-scenario-cmd" for r in _scenario_rules(after)
    )


def test_delete_scenario_rule_allows_source_removed_builtin(monkeypatch, tmp_path):
    runtime = _setup_runtime(monkeypatch, tmp_path)
    cat = runtime["scenario_rules"]["bank"]["extra_command_patterns"]
    cat["rules"].append({
        "pattern": "removed-scenario-cmd",
        "risk_level": "high",
        "risk_type": "legacy",
        "enabled": False,
        "builtin": True,
        "source_removed": True,
    })
    rc.save_runtime_config(runtime)

    after = rc.delete_scenario_rule(
        "bank", "extra_command_patterns", {"pattern": "removed-scenario-cmd"}
    )

    assert not any(
        r.get("pattern") == "removed-scenario-cmd" for r in _scenario_rules(after)
    )
