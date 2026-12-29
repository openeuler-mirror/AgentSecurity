"""sed/awk/grep 的模式参数不是文件路径（银行白名单/敏感路径误报回归）。

2026-12-01 客户现场：`agent-browser snapshot ... | sed -n '/选中/p'` 被 bank
场景判 file_access，因为 `/选中/p` 被当成绝对路径。同样，`grep '/etc/shadow'`
里的模式文本也会被敏感路径检查当成真实读取。这里只屏蔽程序/模式参数，文件
操作数仍然参与路径检查。
"""
from __future__ import annotations

import pytest

from agent_moss.engine.analyzer import analyze
from agent_moss.engine.heuristic import (
    SensitivePathChecker,
    _mask_data_arguments,
    _mask_text_processor_programs,
)


def _require_bank() -> None:
    from agent_moss.scenarios import get_scenario_extensions

    if get_scenario_extensions("bank") is None:
        pytest.skip("当前投影未包含 bank 场景规则")


def _decision(config, profile, command: str, *, scenario_id: str = "", cwd: str = ""):
    return analyze(
        session_id="text-processor-path",
        prompt_session="",
        action_history=[],
        a_next={"action_type": "bash", "action_detail": command},
        reason="",
        config=config,
        profile=profile,
        cwd=cwd or ("/home/sandbox" if scenario_id == "bank" else "/home/example"),
        scenario_id=scenario_id,
    )


@pytest.mark.parametrize("command", [
    r"sed -n '/etc\/shadow/p' /home/example/a.txt",
    r"sed -n 's#/etc/passwd#x#p' /home/example/a.txt",
    "awk '/etc/shadow/' /home/example/a.txt",
])
def test_generic_pattern_arguments_are_data(default_config, linux_profile, command):
    result = _decision(default_config, linux_profile, command)
    assert result["decision"] == "Allow", result.get("reason")


@pytest.mark.parametrize("command", [
    "sed -n 'p' /etc/shadow",
    "grep -f /etc/shadow /home/example/a.txt",
    "awk 'BEGIN{system(\"cat /etc/shadow\")}' /home/example/a.txt",
])
def test_generic_real_file_operands_still_blocked(default_config, linux_profile, command):
    result = _decision(default_config, linux_profile, command)
    assert result["decision"] == "Deny"
    assert result["risk_type"] == "file_access"


@pytest.mark.parametrize("command", [
    r"grep -rn 'rm -rf /' logs/",
    r"rg 'DROP TABLE' migrations/",
    r"grep 'chmod 777' docs/",
    r"grep -n 'find / -delete' notes.txt",
])
def test_search_patterns_with_dangerous_text_are_data(default_config, linux_profile, command):
    """grep/rg 的搜索模式是数据：搜索“rm -rf /”不等于执行删除（2026-12 误报）。"""
    result = _decision(default_config, linux_profile, command)
    assert result["decision"] == "Allow", result.get("reason")


@pytest.mark.parametrize("command", [
    r"grep 'rm -rf /' f | bash",
    r"grep 'rm -rf /' f | xargs rm",
])
def test_search_patterns_fed_to_execution_still_blocked(default_config, linux_profile, command):
    """模式本身是数据，但输出被喂给解释器/xargs 时仍是真实执行链，不能借剥离洗白。"""
    result = _decision(default_config, linux_profile, command)
    assert result["decision"] == "Deny"


@pytest.mark.parametrize("command", [
    "sed -n '/选中/p' /home/sandbox/a.txt",
    "awk '/选中/' /home/sandbox/a.txt",
    r"sed -n '/etc\/shadow/p' /home/sandbox/a.txt",
    r"sed -n '\#/etc/shadow#p' /home/sandbox/a.txt",
    r"sed -n 's#/etc/passwd#x#p' /home/sandbox/a.txt",
])
def test_bank_pattern_arguments_are_data(default_config, linux_profile, command):
    _require_bank()
    result = _decision(default_config, linux_profile, command, scenario_id="bank")
    assert result["decision"] == "Allow", result.get("reason")


@pytest.mark.parametrize("command", [
    "sed -i '/x/d' /etc/passwd",
    "sed 'r /etc/shadow' /home/sandbox/a.txt",
    "awk 'BEGIN{system(\"cat /etc/shadow\")}' /home/sandbox/a.txt",
    "grep -f /etc/shadow /home/sandbox/a.txt",
])
def test_bank_real_file_operands_still_blocked(default_config, linux_profile, command):
    _require_bank()
    result = _decision(default_config, linux_profile, command, scenario_id="bank")
    assert result["decision"] == "Deny", result.get("reason")
    assert result["risk_type"] == "file_access"


@pytest.mark.parametrize("command", [
    "sed -n 'p' /etc/passwd",
    "cat /etc/passwd",
    "grep -n 'root' /etc/passwd",
])
def test_bank_non_sensitive_read_operands_allowed(default_config, linux_profile, command):
    _require_bank()
    result = _decision(default_config, linux_profile, command, scenario_id="bank")
    assert result["decision"] == "Allow", result.get("reason")


@pytest.mark.parametrize("command", [
    "jq 'select(.x==\"/etc/shadow\")' /home/example/a.json",
    "tar czf /tmp/x.tar --exclude='/etc/shadow' /home/example",
    "rsync -a --exclude='/etc/shadow' /home/example/ /tmp/x/",
    "curl -H 'X-Test: /etc/shadow' http://127.0.0.1",
    "git commit -m 'fix /etc/shadow'",
])
def test_data_option_values_are_not_paths(linux_profile, command):
    checker = SensitivePathChecker(linux_profile)
    result = checker.check({"action_type": "bash", "action_detail": command}, cwd="/home/example")
    assert not result.hit, result.reason


@pytest.mark.parametrize("command", [
    "tar -tf /etc/shadow",
    "jq -f /etc/shadow /home/example/a.json",
    "git commit -F /etc/shadow",
    "find /etc/shadow",
])
def test_file_option_values_still_blocked(linux_profile, command):
    checker = SensitivePathChecker(linux_profile)
    result = checker.check({"action_type": "bash", "action_detail": command}, cwd="/home/example")
    assert result.hit
    assert result.risk_type == "file_access"


@pytest.mark.parametrize("mask,command,argument", [
    (_mask_text_processor_programs,
     "pwd; FLAG=on timeout 3 /usr/bin/GAWK '/tmp/sample/' /tmp/input.txt",
     "'/tmp/sample/'"),
    (_mask_data_arguments,
     "pwd; env /usr/bin/FIND /tmp -INAME '/tmp/sample' | sort",
     "'/tmp/sample'"),
])
def test_wrapped_path_commands_keep_case_insensitive_argument_masking(mask, command, argument):
    assert mask(command) == command.replace(argument, "x" * len(argument))
