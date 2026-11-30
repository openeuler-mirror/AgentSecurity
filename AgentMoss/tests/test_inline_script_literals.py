"""内联脚本（node -e / perl -e / python -c）字符串字面量剥离单元测试。

2026-11 客户误报：内联代码里的字符串常量（`rm -rf /`、`DELETE FROM ...`）
被 L1 危险命令/通配删除正则当真实命令。纯数据代码剥离字面量后不再命中；
含执行/IO/循环的代码保持原文，真实威胁照常拦截。

双端同一用例集见 ts/src/__tests__/inline-script-literals.test.ts。
"""

import pytest

from agent_moss.engine.heuristic import (
    _is_pure_data_inline_code,
    _strip_inline_script_literals,
)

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


def test_python_pure_print_uses_pylit():
    stripped = _strip_inline_script_literals('''python3 -c "print('rm -rf /')"''')
    assert "<<pylit>>" in stripped


def test_pure_data_predicate():
    assert _is_pure_data_inline_code("const s='rm -rf /'; console.log(s)")
    assert not _is_pure_data_inline_code("require('child_process').execSync(s)")
    assert not _is_pure_data_inline_code("system('rm -rf /')")
    assert not _is_pure_data_inline_code("while(true){}")
    assert not _is_pure_data_inline_code("console.log(`rm -rf /`)")
