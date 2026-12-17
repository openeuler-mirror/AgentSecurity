"""Console 能力边界配置：GET / PUT / DELETE 契约。

覆盖：
- GET /api/scenarios 返回 capability_policies（runtime > rules.json > none）；
- PUT 非法配置返回 400 且不落盘；
- PUT 合法配置写入 runtime 分区；
- DELETE 删除 runtime 分区、回退 rules.json。
"""

import pytest
from fastapi import HTTPException

from agent_moss.console import router
from agent_moss.infra import edition_scope


@pytest.fixture
def allow_cloud(monkeypatch):
    monkeypatch.setattr(edition_scope, "_load_scope", lambda: {"scenarios": ["cloud"]})
    monkeypatch.setattr(router, "_enabled_scenario_ids", lambda: ["cloud"])
    monkeypatch.setattr(router, "_runtime_for_view", lambda: {})
    monkeypatch.setattr(router, "get_scenario_rules", lambda _runtime: {"cloud": {}})


def test_get_scenarios_includes_runtime_policy(allow_cloud, monkeypatch):
    policy = {"enabled": True, "filesystem": {"read": ["/workspace"]}}
    monkeypatch.setattr(router, "get_scenario_capability_policy", lambda _sid: policy)

    result = router.get_scenarios()

    assert result["capability_policies"]["cloud"]["source"] == "runtime"
    assert result["capability_policies"]["cloud"]["policy"] == policy


def test_get_scenarios_falls_back_to_rules_file(allow_cloud, monkeypatch, tmp_path):
    monkeypatch.setattr(router, "get_scenario_capability_policy", lambda _sid: None)
    rules = tmp_path / "rules.json"
    rules.write_text(
        '{"capability_policy": {"enabled": true, "filesystem": {"read": ["/w"]}}}',
        encoding="utf-8",
    )
    monkeypatch.setattr(router, "resolve_scenario_rules_file", lambda _sid: rules)

    result = router.get_scenarios()

    assert result["capability_policies"]["cloud"]["source"] == "rules.json"
    assert result["capability_policies"]["cloud"]["policy"]["enabled"] is True


def test_get_scenarios_unconfigured(allow_cloud, monkeypatch, tmp_path):
    monkeypatch.setattr(router, "get_scenario_capability_policy", lambda _sid: None)
    rules = tmp_path / "rules.json"
    rules.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(router, "resolve_scenario_rules_file", lambda _sid: rules)

    result = router.get_scenarios()

    assert result["capability_policies"]["cloud"] == {"policy": None, "source": "none"}


def test_save_rejects_invalid_policy(allow_cloud, monkeypatch):
    called = []
    monkeypatch.setattr(
        router, "update_scenario_capability_policy",
        lambda sid, policy: called.append((sid, policy)),
    )

    with pytest.raises(HTTPException) as exc:
        router.save_scenario_capability_policy(router.ScenarioCapabilityPolicy(
            scenario_id="cloud",
            policy={"enabled": True, "network": {"egress": "maybe"}},
        ))

    assert exc.value.status_code == 400
    assert called == []


def test_save_rejects_enabled_without_roots(allow_cloud, monkeypatch):
    called = []
    monkeypatch.setattr(
        router, "update_scenario_capability_policy",
        lambda sid, policy: called.append((sid, policy)),
    )

    with pytest.raises(HTTPException) as exc:
        router.save_scenario_capability_policy(router.ScenarioCapabilityPolicy(
            scenario_id="cloud",
            policy={"enabled": True, "filesystem": {"read": [], "write": [], "delete": []}},
        ))

    assert exc.value.status_code == 400
    assert "目录" in exc.value.detail
    assert called == []


def test_save_rejects_enabled_when_force_disabled(allow_cloud, monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_CAPABILITY_ENABLED", "0")
    called = []
    monkeypatch.setattr(
        router, "update_scenario_capability_policy",
        lambda sid, policy: called.append((sid, policy)),
    )
    policy = {"enabled": True, "filesystem": {"read": ["/workspace"]}}
    with pytest.raises(HTTPException) as exc:
        router.save_scenario_capability_policy(router.ScenarioCapabilityPolicy(
            scenario_id="cloud", policy=policy,
        ))
    assert exc.value.status_code == 400
    assert called == []


def test_save_allows_disabled_without_roots(allow_cloud, monkeypatch):
    stored = {}
    monkeypatch.setattr(
        router, "update_scenario_capability_policy",
        lambda sid, policy: stored.setdefault(sid, policy),
    )
    monkeypatch.setattr(router, "get_scenario_capability_policy", lambda sid: stored.get(sid))
    policy = {"enabled": False, "filesystem": {"read": []}}
    result = router.save_scenario_capability_policy(router.ScenarioCapabilityPolicy(
        scenario_id="cloud", policy=policy,
    ))
    assert stored["cloud"] == policy
    assert result["capability_policies"]["cloud"]["policy"] == policy


def test_get_scenarios_reports_force_disabled(allow_cloud, monkeypatch):
    monkeypatch.setattr(router, "get_scenario_capability_policy", lambda _sid: None)
    monkeypatch.setattr(router, "resolve_scenario_rules_file", lambda _sid: None)
    monkeypatch.delenv("AGENT_MOSS_CAPABILITY_ENABLED", raising=False)
    assert router.get_scenarios()["capability_force_disabled"] is False
    monkeypatch.setenv("AGENT_MOSS_CAPABILITY_ENABLED", "0")
    assert router.get_scenarios()["capability_force_disabled"] is True


def test_save_persists_valid_policy(allow_cloud, monkeypatch):
    stored = {}
    monkeypatch.setattr(
        router, "update_scenario_capability_policy",
        lambda sid, policy: stored.setdefault(sid, policy),
    )
    monkeypatch.setattr(
        router, "get_scenario_capability_policy", lambda sid: stored.get(sid),
    )
    policy = {
        "enabled": True,
        "filesystem": {"read": ["/workspace"], "write": ["/workspace"]},
    }

    result = router.save_scenario_capability_policy(router.ScenarioCapabilityPolicy(
        scenario_id="cloud", policy=policy,
    ))

    assert stored["cloud"] == policy
    assert result["capability_policies"]["cloud"]["source"] == "runtime"


def test_reset_clears_runtime(allow_cloud, monkeypatch):
    called = []
    monkeypatch.setattr(router, "reset_scenario_capability_policy", lambda sid: called.append(sid))
    monkeypatch.setattr(router, "get_scenario_capability_policy", lambda _sid: None)
    monkeypatch.setattr(router, "resolve_scenario_rules_file", lambda _sid: None)

    result = router.reset_scenario_capability_policy_route("cloud")

    assert called == ["cloud"]
    assert result["capability_policies"]["cloud"]["source"] == "none"


def test_scope_guard_blocks_out_of_scope_scenario(allow_cloud):
    with pytest.raises(HTTPException) as exc:
        router.save_scenario_capability_policy(router.ScenarioCapabilityPolicy(
            scenario_id="other-scenario", policy={"enabled": True},
        ))

    assert exc.value.status_code == 404
