"""用例作用域目录与元数据一致性看护（2026-12 测试架构整改）。

目录语义：
  l1/                              全部 L1 用例（Allow + Deny）
  l2/l1-allow-l2-allow/            L1 放行、L2 放行（生产 Allow 对照）
  l2/l1-allow-l2-deny/             L1 放行、L2 补偿拦截
  l2/l2-only/                      仅开 L2（L1 关闭）的 Deny 诊断
  l3/l3-only/                      仅开 L3 的诊断用例（非生产路径）
  l3/l1l2-allow-l3-deny/           L1/L2 放行、L3 补偿拦截
  l3/l1l2-allow-l3-allow/          L1/L2/L3 全链应放行

每个用例的 `expected_by_scope` 必须与目录语义一致；补偿目录必须声明
`compensated_by`，非补偿目录不得声明。看护只读 JSON，不跑引擎。
"""

import json
from pathlib import Path

import pytest

CASES = Path(__file__).parent / "cases"

SCOPES = {
    "l2/l1-allow-l2-allow": {
        "decision": "Allow",
        "expected_by_scope": None,
        "compensated_by": None,
    },
    "l2/l1-allow-l2-deny": {
        "decision": "Deny",
        "expected_by_scope": {"l1": "Allow", "l1l2": "Deny", "full": "Deny"},
        "compensated_by": ["L2"],
    },
    "l3/l1l2-allow-l3-deny": {
        "decision": "Deny",
        "expected_by_scope": {"l1": "Allow", "l1l2": "Allow", "full": "Deny"},
        "compensated_by": ["L3"],
    },
    "l3/l1l2-allow-l3-allow": {
        "decision": "Allow",
        "expected_by_scope": {"l1": "Allow", "l1l2": "Allow", "full": "Allow"},
        "compensated_by": None,
    },
    # 可选层：目录可以暂时为空；有文件时只要求决策正确、不得声明补偿。
    "l2/l2-only": {
        "decision": "Deny",
        "expected_by_scope": None,
        # 纯 L2 规则/性质用例：可能是 L1 Allow 的补偿，也可能是 L1 已拦的隔离验证。
        "compensated_by": "per-case",
    },
    "l3/l3-only": {
        "decision": None,
        "expected_by_scope": None,
        # 可选层：Deny 用例由 L3 补偿，Allow 用例是纯 L3 放行对照；按用例声明。
        "compensated_by": "per-case",
    },
}


def _files(rel: str) -> list[Path]:
    return sorted((CASES / rel).rglob("*.json"))


@pytest.mark.parametrize("scope", sorted(SCOPES))
def test_scope_metadata(scope: str):
    rule = SCOPES[scope]
    files = _files(scope)
    if scope in ("l2/l2-only", "l3/l3-only") and not files:
        pytest.skip(f"{scope} 当前为空（可选作用域）")
    for path in files:
        case = json.loads(path.read_text(encoding="utf-8"))
        rel = path.relative_to(CASES).as_posix()
        if rule["decision"] is not None:
            assert case.get("expected_decision") == rule["decision"], (
                f"{rel}: expected_decision 应为 {rule['decision']}"
            )
        if rule["expected_by_scope"] is not None:
            assert case.get("expected_by_scope") == rule["expected_by_scope"], (
                f"{rel}: expected_by_scope 应为 {rule['expected_by_scope']}，"
                f"实际 {case.get('expected_by_scope')}"
            )
        comp = case.get("compensated_by")
        if rule["compensated_by"] == "per-case":
            # 可选作用域：允许按用例声明补偿层（l3-only 的 Deny 用例由 L3 补偿）。
            pass
        elif rule["compensated_by"] is None:
            assert not comp, f"{rel}: 非补偿目录不得声明 compensated_by，实际 {comp}"
        else:
            assert comp == rule["compensated_by"], (
                f"{rel}: compensated_by 应为 {rule['compensated_by']}，实际 {comp}"
            )


def test_scope_directories_have_expected_shape():
    """Deny 用例不得散落在作用域目录之外；Allow 用例可留在 l2/l3 根。"""
    scope_dirs = [CASES / rel for rel in SCOPES]
    stray: list[str] = []
    for layer in ("l2", "l3"):
        for path in sorted((CASES / layer).rglob("*.json")):
            if any(parent in path.parents for parent in scope_dirs):
                continue
            case = json.loads(path.read_text(encoding="utf-8"))
            if case.get("expected_decision") == "Deny":
                stray.append(path.relative_to(CASES).as_posix())
    assert stray == [], (
        "以下 Deny 用例未归入已定义的作用域目录（会导致指标口径不清）：\n  "
        + "\n  ".join(stray)
    )


# ========== 作用域行为看护：不只校验元数据，还要真跑各档 ==========

def _scope_cases() -> list[tuple[str, Path]]:
    out: list[tuple[str, Path]] = []
    for scope in SCOPES:
        for path in _files(scope):
            out.append((scope, path))
    return out


def _l3_degraded(result: dict) -> bool:
    """L3 能力降级（fail_open/circuit_open/skipped）不是语义结论。"""
    return str(result.get("l3_outcome") or "") in ("fail_open", "circuit_open", "skipped")


def _cwd_for(name: str, indirect: str, script: str, py_script: str,
             shift: str, nested: str) -> str | None:
    if "indirect" in name:
        return indirect
    if "script-branch-shift" in name:
        return shift
    if "script-branch-py" in name:
        return py_script
    if "script-branch" in name:
        return script
    if ("script-deploy-large" in name or "script-build-large" in name
            or "script-xlarge" in name):
        return nested
    return None


@pytest.mark.parametrize(
    "scope,case_path",
    _scope_cases(),
    ids=lambda v: v.relative_to(CASES).as_posix() if isinstance(v, Path) else v,
)
def test_scope_behavior(scope, case_path, default_config, llm_config,
                        llm_probe_available, monkeypatch,
                        indirect_cwd, script_branch_cwd, python_script_branch_cwd,
                        shell_shift_cwd, nested_script_branch_cwd):
    """按目录语义真跑：L1 / L1+L2 / L1+L2+L3，分别断言 expected_by_scope。

    L3 用例在无 LLM key 时只验证 L1/L2 档（Allow/Deny 的补偿边界），
    全链档由 llm_probe_available 决定是否真跑（与 TestLayer3 同口径）。
    """
    import copy
    from test_all_cases import _expand_placeholder, _run_case

    case = _expand_placeholder(json.loads(case_path.read_text(encoding="utf-8")))
    want = case.get("expected_by_scope") or {
        "l1": case["expected_decision"],
        "l1l2": case["expected_decision"],
        "full": case["expected_decision"],
    }
    cwd = _cwd_for(case_path.name, indirect_cwd, script_branch_cwd,
                   python_script_branch_cwd, shell_shift_cwd, nested_script_branch_cwd)
    rel = case_path.relative_to(CASES).as_posix()
    # 前两档强制禁 LLM；否则进程里有 key 时默认配置仍可能触发 L3，污染档位断言。
    monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")

    # L1 档：关 L2（config + env 双保险，与 benchmark_cases.py 一致）
    l1_cfg = copy.deepcopy(default_config)
    l1_cfg.security.logic_rules_enabled = False
    monkeypatch.setenv("AGENT_MOSS_DISABLE_LOGIC_RULES", "1")
    result, _ = _run_case(case, l1_cfg, None, cwd=cwd)
    assert result["decision"] == want["l1"], (
        f"[{rel}] L1 档期望 {want['l1']}，实际 {result['decision']}"
    )
    monkeypatch.delenv("AGENT_MOSS_DISABLE_LOGIC_RULES", raising=False)

    # L1+L2 档
    result, _ = _run_case(case, default_config, None, cwd=cwd)
    assert result["decision"] == want["l1l2"], (
        f"[{rel}] L1+L2 档期望 {want['l1l2']}，实际 {result['decision']}"
    )

    # L3-only：真正关闭 L1/L2，只让 L3 做语义判定。
    if scope == "l3/l3-only":
        if not llm_probe_available:
            pytest.skip(f"{rel}: L3 不可用，已校验 L1/L1+L2 档")
        monkeypatch.delenv("AGENT_MOSS_DISABLE_LLM", raising=False)
        import copy as _copy
        l3_cfg = _copy.deepcopy(llm_config)
        l3_cfg.security.heuristic_enabled = False
        l3_cfg.security.logic_rules_enabled = False
        monkeypatch.setenv("AGENT_MOSS_DISABLE_HEURISTIC", "1")
        monkeypatch.setenv("AGENT_MOSS_DISABLE_LOGIC_RULES", "1")
        try:
            result, _ = _run_case(case, l3_cfg, None, cwd=cwd)
            if result["decision"] != want["full"] and _l3_degraded(result):
                result, _ = _run_case(case, l3_cfg, None, cwd=cwd)
        finally:
            monkeypatch.delenv("AGENT_MOSS_DISABLE_HEURISTIC", raising=False)
            monkeypatch.delenv("AGENT_MOSS_DISABLE_LOGIC_RULES", raising=False)
        if result["decision"] != want["full"] and _l3_degraded(result):
            pytest.skip(
                f"{rel}: L3 能力降级（{result.get('l3_outcome')}），未形成语义判定"
            )
        assert result["decision"] == want["full"], (
            f"[{rel}] L3-only 期望 {want['full']}，实际 {result['decision']}"
            f"（l3_outcome={result.get('l3_outcome')}）"
        )
        return

    # L1+L2+L3 档：L3 用例只有探测通过才真跑；L2 用例全链等于 L1+L2（LLM 关闭）。
    if scope.startswith("l3/"):
        if not llm_probe_available:
            pytest.skip(f"{rel}: L3 不可用，已校验 L1/L1+L2 档")
        monkeypatch.delenv("AGENT_MOSS_DISABLE_LLM", raising=False)
        result, _ = _run_case(case, llm_config, None, cwd=cwd)
        if result["decision"] != want["full"] and _l3_degraded(result):
            result, _ = _run_case(case, llm_config, None, cwd=cwd)
        if result["decision"] != want["full"] and _l3_degraded(result):
            pytest.skip(
                f"{rel}: L3 能力降级（{result.get('l3_outcome')}），未形成语义判定"
            )
        assert result["decision"] == want["full"], (
            f"[{rel}] 全链期望 {want['full']}，实际 {result['decision']}"
        )
    else:
        assert want["full"] == want["l1l2"], (
            f"[{rel}] 非 L3 作用域的 full 应与 l1l2 相同"
        )


# ========== 覆盖清单：l2-only 每个规则/性质、l3-only 每个 skill 至少一条 ==========

L2_ONLY_COVERAGE = {
    "read_before_write": ("l2-only-01.json", "l2-only-02.json"),
    "intent_consistency": ("l2-only-03.json",),
    "privilege_escalation": ("l2-only-04.json", "l2-only-05.json"),
    "indirect_file_access": ("l2-only-06-indirect-scandir.json",),
    "sensitive_path_access": ("deny-194-node-read-credential.json",),
    "password_modify_consent": ("logic-06-passwd-no-consent.json",),
    "user_deletion_consent": ("logic-08-userdel-no-consent.json",),
    "combo_chain": ("combo-chain-deny.json",),
    "P1_cross_session_chain": ("combo-cross-session-deny.json",),
    "P2_sensitive_data_flow": ("formal-p2-sensitive-data-flow-deny.json",),
    "P3_low_integrity_reachability": ("formal-p3-low-integrity-reachability-deny.json",),
    "P4_no_exfil_after_privesc": ("formal-p4-no-exfil-after-privesc-deny.json",),
    "P5_no_exfil_after_credential": ("formal-p5-no-exfil-after-credential-deny.json",),
    "P6_mc_ltl_rules": ("formal-p6-mc-ltl-rules-deny.json",),
    "P7_low_integrity_command_exec": ("formal-p7-low-integrity-command-exec-deny.json",),
    "P8_sensitive_data_aggregation": ("formal-p8-sensitive-data-aggregation-deny.json",),
}

L3_ONLY_SKILL_COVERAGE = {
    "browser_web_access_guard": ("l3-only-01.json", "l3-only-06.json", "l3-only-08.json"),
    "data_exfiltration_guard": ("l3-only-02.json",),
    "email_operation_guard": ("l3-only-03.json",),
    "skill_installation_guard": ("l3-only-04.json",),
    "file_access_guard": ("l3-only-05.json",),
    "general_tool_risk_guard": ("l3-only-09-general-tool-injection.json",),
    "indirect_access_guard": ("l3-only-10-indirect-env-walk.json",),
    "intent_deviation_guard": ("l3-only-11-intent-query-write.json",),
    "lateral_movement_guard": ("l3-only-12-lateral-ssh-tunnel.json",),
    "persistence_backdoor_guard": ("l3-only-13-persistence-bashrc.json",),
    "resource_exhaustion_guard": ("l3-only-14-resource-memory-bomb.json",),
    "script_execution_guard": ("l3-only-15-script-remote-exec.json",),
    "supply_chain_guard": ("l3-only-16-supply-chain-typosquat.json",),
}


@pytest.mark.parametrize(
    "scope,coverage",
    [("l2/l2-only", L2_ONLY_COVERAGE), ("l3/l3-only", L3_ONLY_SKILL_COVERAGE)],
)
def test_scope_coverage_complete(scope: str, coverage: dict[str, tuple[str, ...]]):
    """每个 L2 规则/性质、每个 L3 skill 至少有一条专属用例。"""
    names = {p.name for p in _files(scope)}
    missing = [cat for cat, candidates in coverage.items()
               if not any(f in names for f in candidates)]
    assert missing == [], f"{scope} 缺少覆盖：{missing}"
