"""敏感路径的读源/写目标判定（cp/ln/mv 不再按整条命令一刀切）。

回归背景：`SensitivePathChecker` 原先只看“整条命令是不是写操作”，
导致 `cp /bin/ls /tmp`（源是读）被误拦、`ln -s /tmp/x /bin/link`
（目标是写）漏拦。这里锁住四种核心语义。
"""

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


@pytest.mark.parametrize("cmd", [
    "cp /bin/ls /tmp/",                # 从 bin 读，写到 /tmp
    "ln /bin/ls /tmp/link",            # 源读、目标 /tmp
    "cat /bin/ls",                     # 只读
    "/bin/ls -la",                     # 命令路径，不是文件访问
])
def test_bank_bin_read_source_allowed(cmd):
    assert _run(cmd, scenario="bank").get("decision") == "Allow", cmd


@pytest.mark.parametrize("cmd", [
    "cp file /bin/tool",               # 写目标 /bin
    "ln -s /tmp/file /bin/link",       # 链接名在 /bin
    "mv /bin/ls /tmp/",                # 移走 = 删源
    "echo x > /bin/tool",
    "sed -i s/x/y/ /bin/tool",
    "rm /bin/tool",
])
def test_bank_bin_write_target_denied(cmd):
    assert _run(cmd, scenario="bank").get("decision") == "Deny", cmd
