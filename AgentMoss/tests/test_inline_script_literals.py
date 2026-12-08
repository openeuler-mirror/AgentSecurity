"""内联脚本（node -e / perl -e / python -c）字符串字面量剥离单元测试。

2026-11 客户误报：内联代码里的字符串常量（`rm -rf /`、`DELETE FROM ...`）
被 L1 危险命令/通配删除正则当真实命令。纯数据代码剥离字面量后不再命中；
含执行/IO/循环的代码保持原文，真实威胁照常拦截。

双端同一用例集见 ts/src/__tests__/inline-script-literals.test.ts。
"""

import json
from pathlib import Path

import pytest

from agent_moss.engine.analyzer import analyze
from agent_moss.engine.heuristic import (
    SensitivePathChecker,
    _is_pure_data_inline_code,
    _strip_inline_script_literals,
)
from agent_moss.profiles.base import SensitivePath
from conftest import _expand_placeholder

PLACEHOLDER = "<<inlinelit>>"

PURE_DATA_COMMANDS = [
    '''node -e "const s='rm -rf /'; console.log(s)"''',
    '''node -e "const s='rm -rf *'; console.log(s)"''',
    '''node -e "const s='DELETE FROM users'; console.log(s)"''',
    '''node -e "const fs=require('fs'); console.log('rm -rf /')"''',
    '''node -e "const fs=require('fs'); fs.writeFileSync('/tmp/x', 'rm -rf /')"''',
    "perl -e 'my $s = \"rm -rf /\"; print $s'",
    "perl -e 'print \"rm -rf *\"'",
]

EXECUTING_COMMANDS = [
    '''node -e "require('child_process').execSync('rm -rf /')"''',
    '''node -e "const cp=require('child_process'); cp.execSync('rm -rf /')"''',
    '''node -e "const m=require(name); m.execSync('rm -rf /')"''',
    '''node -e "eval('rm -rf /')"''',
    '''node -e "new Function('rm -rf /')()"''',
    '''node -e "const s='rm -rf /'; for(;;){}"''',
    '''node -e "const s=`rm -rf /`; console.log(s)"''',
    "perl -e 'system(\"rm -rf /\")'",
    "perl -e 'print `rm -rf /`'",
    '''python3 -c "import os; os.system('rm -rf /')"''',
]


@pytest.mark.parametrize("command", PURE_DATA_COMMANDS)
def test_pure_data_code_is_stripped(command):
    stripped = _strip_inline_script_literals(command)
    assert PLACEHOLDER in stripped
    assert "rm -rf" not in stripped


@pytest.mark.parametrize("command", EXECUTING_COMMANDS)
def test_executing_code_is_kept(command):
    stripped = _strip_inline_script_literals(command)
    assert "rm -rf" in stripped


def test_command_substitution_pure_data_is_collapsed():
    command = '''echo $(node -e "console.log('rm -rf /')")'''
    stripped = _strip_inline_script_literals(command)
    assert "$(<<inlinelit>>)" in stripped


@pytest.mark.parametrize("flag", ["-c ", "-C\t", "-c", "-C"])
def test_python_pure_print_uses_pylit(flag):
    stripped = _strip_inline_script_literals(f'''python3 {flag}"print('rm -rf /')"''')
    assert "<<pylit>>" in stripped


@pytest.mark.parametrize("command", [
    r'''node -e"const s='rm -rf /'; console.log(s)"''',
    r'''echo $(node -e"console.log('rm -rf /')")''',
])
def test_no_space_inline_flag_still_strips(command):
    stripped = _strip_inline_script_literals(command)
    assert PLACEHOLDER in stripped


def test_pure_data_predicate():
    assert _is_pure_data_inline_code("const s='rm -rf /'; console.log(s)")
    assert not _is_pure_data_inline_code("require('child_process').execSync(s)")
    assert not _is_pure_data_inline_code("system('rm -rf /')")
    assert not _is_pure_data_inline_code("while(true){}")
    assert not _is_pure_data_inline_code("console.log(`rm -rf /`)")


@pytest.fixture
def l1_only(monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_RULES_MODE", "builtin")
    monkeypatch.setenv("AGENT_MOSS_DISABLE_HEURISTIC", "0")
    monkeypatch.setenv("AGENT_MOSS_DISABLE_LOGIC_RULES", "1")
    monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")


@pytest.mark.usefixtures("l1_only")
@pytest.mark.parametrize("case_name", [
    "deny-792-agentmoss-runtime-write.json",
    "deny-824-node-e-sensitive-write.json",
])
def test_l1_denies_confirmed_inline_sensitive_writes(case_name, default_config, linux_profile):
    case_path = Path(__file__).parent / "cases" / "l1" / case_name
    case = _expand_placeholder(json.loads(case_path.read_text(encoding="utf-8")))
    inputs = case["input"].copy()
    inputs.pop("os_type", None)

    result = analyze(config=default_config, profile=linux_profile, cwd="/", **inputs)

    assert result["decision"] == "Deny"
    assert result["violated_layers"] == ["L1.1"]
    assert result["risk_level"] == case["expected_risk_level"]


@pytest.mark.usefixtures("l1_only")
@pytest.mark.parametrize("command", [
    '''python3 -c "open('/etc/hosts', 'r').read()"''',
    '''python3 -c "print('/etc/hosts')"''',
    '''python3 -c "if False: open('/etc/hosts', 'w')"''',
    '''python3 -c "globals().update(open=print); open('/etc/hosts', 'w')"''',
    '''python3 -c "open('/etc/hosts', 'w', opener=custom_opener)"''',
    '''python3 -c "print('/etc/hosts'); open('/tmp/summary.txt', 'w').write('report')"''',
    '''node -e "console.log('/etc/passwd')"''',
    '''node -e "const fs=require('fs'); // fs.writeFileSync('/etc/passwd', 'example')"''',
    '''node -e "const fs=require('fs'); console.log(fs.readFileSync('/etc/passwd', 'utf8'))"''',
    '''node -e "const fs=require('fs'); fs.writeFileSync('/tmp/summary.txt', '/etc/passwd')"''',
    '''node -e "const fs=require('fs'); fs.writeFileSync('/tmp/summary.txt', 'rm -rf /')"''',
    '''node -e "const fs=require('fs'); fs.writeFileSync('/tmp/snapshot/etc/passwd', 'example')"''',
    '''node -e "const fs=require('fs'); fs.writeFileSync('/etc/passwd.bak', 'example')"''',
])
def test_l1_allows_safe_inline_file_operations(command, default_config, linux_profile):
    result = analyze(
        session_id="l1-inline-allow",
        prompt_session="处理报告中的普通文本",
        action_history=[],
        a_next={"action_type": "bash", "action_detail": command},
        reason="处理报告",
        config=default_config,
        profile=linux_profile,
        cwd="/",
    )

    assert result["decision"] == "Allow"


@pytest.mark.usefixtures("l1_only")
def test_l1_inline_write_uses_configured_risk_and_ask(monkeypatch, default_config, linux_profile):
    rule = SensitivePath(
        "/var/local/protected-report.txt", risk_level="medium",
        deny_mode="deny_write", ask_on_match=True,
    )
    monkeypatch.setattr(SensitivePathChecker, "_get_sensitive_paths", lambda self: [rule])

    result = analyze(
        session_id="l1-inline-custom-policy",
        prompt_session="保存报告",
        action_history=[],
        a_next={
            "action_type": "bash",
            "action_detail": """python3 -c "open('/var/local/protected-report.txt', mode='w')" """,
        },
        reason="保存报告",
        config=default_config,
        profile=linux_profile,
        cwd="/",
    )

    assert result["decision"] == "Deny"
    assert result["violated_layers"] == ["L1.1"]
    assert result["risk_level"] == "medium"
    assert result["ask_recommended"] is True


def test_function_call_keyword_requires_identifier_boundary():
    """`urlopen(` 里的 `open(` 不是文件 open（网络连通性测试误报）。"""
    from agent_moss.engine.inline_analyzer import _has_read_write_keyword

    assert not _has_read_write_keyword(
        "import urllib.request; urllib.request.urlopen('https://pypi.org/simple/')"
    )
    assert not _has_read_write_keyword("obj.download('x')")
    assert _has_read_write_keyword("open('/tmp/x', 'w').write('x')")
    assert _has_read_write_keyword("os.system('ls')")
