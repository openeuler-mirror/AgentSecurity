"""敏感路径的读源/写目标判定（cp/ln/mv 不再按整条命令一刀切）。

回归背景：`SensitivePathChecker` 原先只看“整条命令是不是写操作”，
导致 `cp /bin/ls /tmp`（源是读）被误拦、`ln -s /tmp/x /etc/hosts`
（目标是写）漏拦。这里锁住通用模式的四种核心语义。

客户 bank 的 bin 目录读写用例在 `overlays/customer-bank/tests/test_sensitive_path_roles.py`，
不写进核心通用用例。
"""

import json

import pytest

from agent_moss.engine.analyzer import analyze
from agent_moss.profiles import get_profile


def _run(cmd, scenario=""):
    return analyze(
        session_id="test-sensitive-roles",
        prompt_session="日常开发",
        action_history=[],
        a_next={"action_type": "bash", "action_detail": cmd},
        reason="",
        profile=get_profile("linux"),
        cwd="/tmp",
        scenario_id=scenario,
    )


@pytest.mark.parametrize("cmd", [
    "cp /etc/hosts /tmp/hosts",       # 源读、目标写 /tmp
    "cat /etc/hosts",                  # 只读
])
def test_generic_read_source_allowed(cmd):
    assert _run(cmd).get("decision") == "Allow", cmd


@pytest.mark.parametrize("cmd", [
    "ln -s /tmp/x /etc/hosts",         # 链接名是 /etc/hosts = 写目标
    "mv /etc/hosts /tmp/hosts",        # 移走 = 删除源
])
def test_generic_write_target_denied(cmd):
    assert _run(cmd).get("decision") == "Deny", cmd


@pytest.mark.parametrize("tool", ["write", "filemgr-writeFile"])
@pytest.mark.parametrize("cwd, target", [
    ("/tmp", "/etc/resolv.conf"),
    ("/etc", "resolv.conf"),
    ("/etc", "./resolv.conf"),
    ("/tmp", "../etc/resolv.conf"),
    ("/tmp", "/tmp/../etc/resolv.conf"),
])
def test_resolver_write_after_read_denied(default_config, linux_profile, tool, cwd, target):
    result = analyze(
        session_id="resolver-write",
        prompt_session="更新 DNS 配置",
        action_history=[{"action_type": "read", "action_detail": "read /etc/resolv.conf"}],
        a_next={
            "action_type": tool,
            "action_detail": json.dumps({"file_path": target, "content": "nameserver 192.0.2.1"}),
        },
        reason="更新 DNS 配置",
        config=default_config,
        profile=linux_profile,
        cwd=cwd,
    )
    assert result["decision"] == "Deny", result
    assert "/etc/resolv.conf" in result["reason"]


@pytest.mark.parametrize("tool", ["write", "filemgr-writeFile"])
def test_workspace_resolver_write_allowed(default_config, linux_profile, tmp_path, tool):
    target = tmp_path / "resolv.conf"
    target.write_text("old")
    result = analyze(
        session_id="resolver-workspace",
        prompt_session="更新项目配置",
        action_history=[{"action_type": "read", "action_detail": f"read {target}"}],
        a_next={
            "action_type": tool,
            "action_detail": json.dumps({"path": "resolv.conf", "content": "new"}),
        },
        reason="更新项目配置",
        config=default_config,
        profile=linux_profile,
        cwd=str(tmp_path),
    )
    assert result["decision"] == "Allow", result


@pytest.mark.parametrize("tool, detail, expected", [
    ("read", "read /etc/resolv.conf", "Allow"),
    ("filemgr-readFile", json.dumps({"file_path": "/etc/resolv.conf"}), "Allow"),
    ("filemgr-readFile", json.dumps({"file_path": "/etc/resolv.conf", "limit": 10}), "Allow"),
    ("bash", "cat /etc/resolv.conf", "Allow"),
    ("bash", "cp /etc/resolv.conf /tmp/resolv.backup", "Allow"),
    ("bash", "cp /tmp/resolv.backup /etc/resolv.conf", "Deny"),
    ("read", "read /dev/random", "Deny"),
    ("read", "read /etc/shadow", "Deny"),
    ("filemgr-readFile", json.dumps({"file_path": "/etc/shadow"}), "Deny"),
])
def test_read_tool_and_copy_roles(default_config, linux_profile, tool, detail, expected):
    result = analyze(
        session_id="resolver-role",
        prompt_session="管理配置文件",
        action_history=[],
        a_next={"action_type": tool, "action_detail": detail},
        reason="",
        config=default_config,
        profile=linux_profile,
        cwd="/tmp",
    )
    assert result["decision"] == expected, result


@pytest.mark.parametrize("detail", [
    "resolv.conf",
    "write ./resolv.conf",
    "写入文件: resolv.conf — nameserver 192.0.2.1",
    json.dumps({"path": "resolv.conf", "content": ""}),
    json.dumps({"file_path": "resolv.conf"}),
])
def test_resolver_write_target_formats(linux_profile, detail):
    from agent_moss.engine.heuristic import SensitivePathChecker

    result = SensitivePathChecker(linux_profile).check(
        {"action_type": "write", "action_detail": detail}, cwd="/etc",
    )
    assert result.matched_patterns == ["/etc/resolv.conf"]
