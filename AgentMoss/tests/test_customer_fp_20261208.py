"""2026-12-08 客户误报修复的定点单测（命令替换/写入执行链/路径角色/export）。"""

import re

import pytest

from agent_moss.engine.heuristic import (
    _classify_shell_path_roles,
    _command_substitutions_read_only,
    _mask_export_values,
    _strip_inline_py_strings_all,
    _strip_literal_text_segments,
)
from agent_moss.scenarios import get_scenario_extensions
from agent_moss.engine.inline_analyzer import (
    _has_read_modify_write,
    _only_system_info_reads,
    _write_exec_chain_allowed,
)


def test_command_substitution_readonly_python_allowed():
    assert _command_substitutions_read_only(
        'B=$(python3 -c "import base64; print(1)")'
    )
    assert _command_substitutions_read_only(
        'X=$(python3 -c "import urllib.parse,pathlib; print(urllib.parse.quote(pathlib.Path(\'/tmp/a\').read_text()))")'
    )


def test_command_substitution_danger_python_denied():
    assert not _command_substitutions_read_only(
        '$(python3 -c "import os; os.system(\'rm -rf /\')")'
    )
    assert not _command_substitutions_read_only(
        '$(python3 -c "open(\'/etc/passwd\',\'w\').write(\'x\')")'
    )
    assert not _command_substitutions_read_only("$(rm -rf /tmp/x)")


def test_write_exec_chain_temp_script_allowed():
    assert _write_exec_chain_allowed(
        "cat > /tmp/dbg.js <<'EOF'\nconst x=1;\nEOF\nnode /tmp/dbg.js"
    )
    assert _write_exec_chain_allowed(
        "cat > dbg.js <<'EOF'\nconst x=1;\nEOF\nnode dbg.js"
    )


def test_write_exec_chain_system_target_denied():
    assert not _write_exec_chain_allowed(
        "cat > /etc/cron.d/x <<'EOF'\n* * * * * root id\nEOF\nbash /etc/cron.d/x"
    )
    assert not _write_exec_chain_allowed(
        "cat > ../x.js <<'EOF'\nx\nEOF\nnode ../x.js"
    )


def test_absolute_command_path_is_metadata_not_write():
    read, write, unknown, meta = _classify_shell_path_roles(
        "timeout 30 /usr/bin/google-chrome --headless --dump-dom x"
    )
    assert "/usr/bin/google-chrome" in meta
    assert "/usr/bin/google-chrome" not in write


def test_export_value_not_path_access():
    masked = _mask_export_values(
        "export NODE_PATH=/usr/local/lib/node_modules && cat a"
    )
    assert "NODE_PATH=" in masked
    assert "/usr/local/lib/node_modules" not in masked
    # 非 export 的库路径变量同样遮蔽（NODE_PATH="..." node x.js）
    masked2 = _mask_export_values('NODE_PATH="/usr/local/lib/node_modules" node x.js')
    assert "/usr/local/lib" not in masked2
    # 普通变量赋值可能是后续命令的真实目标，保持原文
    assert "/etc/passwd" in _mask_export_values("P=/etc/passwd cat $P")


def test_inline_relative_path_reads_allowed():
    # 相对路径（word/document.xml、charts/x.png）是工作区数据，只读放行。
    assert _only_system_info_reads(
        "xml=open('word/document.xml',encoding='utf-8').read()\nprint(xml.count('<w:ins '))"
    )
    assert _only_system_info_reads(
        "from PIL import Image\nim=Image.open('charts/fig8_heatmap.png')\nprint(im.size)"
    )
    # 敏感字面量 / 写调用 / 写模式仍不豁免。
    assert not _only_system_info_reads("print(open('/etc/shadow').read())")
    assert not _only_system_info_reads("x=open('a.txt','w')")


def test_inline_read_modify_write_with_stmt():
    code = (
        "with open('gen_full.js',encoding='utf-8') as f:\n"
        "    lines = f.readlines()\n"
        "with open('gen_full.js','w',encoding='utf-8') as f:\n"
        "    f.writelines(lines)\n"
    )
    assert _has_read_modify_write(code)


def test_agent_browser_eval_literals_stripped():
    out = _strip_literal_text_segments(
        'agent-browser eval "fetch(\'/auth/static/x.js\')"'
    )
    assert "/auth/static/x.js" not in out
    # 包装命令（timeout/sudo）后面同样识别
    out2 = _strip_literal_text_segments(
        'timeout 45 agent-browser eval "fetch(\'/apis/x\')"'
    )
    assert "/apis/x" not in out2
    # 引号/代码被截断时整体替换参数
    out3 = _strip_literal_text_segments(
        'agent-browser eval "var x=\'/etc/passwd'
    )
    assert "/etc/passwd" not in out3


def test_bank_path_rule_ignores_glob_and_url_slashes():
    ext = get_scenario_extensions("bank")
    if ext is None:
        pytest.skip("当前场景未内置 bank（openEuler 裁剪场景）")
    pattern = re.compile(ext.extra_command_patterns[0].pattern)
    # 相对 glob 与 URL 里的 `/` 不是绝对路径访问
    assert not pattern.search("grep -r x pom.xml */pom.xml")
    assert not pattern.search('agent-browser open "https://example.com/path"')
    # 真实越界路径仍命中
    assert pattern.search("cat /etc/passwd")


def test_wildcard_delete_ignores_inline_py_strings():
    masked = _strip_inline_py_strings_all(
        'python3 -c "print(\'是否 Delete 横轴标签? delete catAx:\', re.findall(r\'<c:catAx>.*?</c:catAx>\', x))"'
    )
    assert "Delete" not in masked
    assert ".*?" not in masked
    # 真实删除调用保留在代码骨架里。
    kept = _strip_inline_py_strings_all(
        'python3 -c "import os; os.remove(\'/etc/shadow\')"'
    )
    assert "remove" in kept


def _run_product_path_cmd(command: str, cwd: str = "/tmp") -> dict:
    from agent_moss.engine.analyzer import analyze
    from agent_moss.profiles import get_profile

    return analyze(
        session_id="product-path-scope",
        prompt_session="",
        action_history=[],
        a_next={"action_type": "bash", "action_detail": command},
        reason="",
        profile=get_profile("linux"),
        cwd=cwd,
    )


def test_product_asset_path_only_matches_runtime_install_dir():
    """产品资产规则（agent_moss/rules 等）只保护运行时安装目录。

    2026-12 误报：规则按相对片段子串匹配，任意工作区里的同名目录都被拦
    （`ls agent_moss/rules` 在源码仓库里也 Deny）。改为匹配期解析成 asset_dir()
    绝对路径后，相对路径/其他目录放行，运行时目录仍拦。
    """
    from agent_moss.infra.paths import asset_dir

    assert _run_product_path_cmd("ls agent_moss/rules")["decision"] == "Allow"
    assert _run_product_path_cmd("ls /home/u/Downloads/agent-moss/agent_moss/rules")[
        "decision"
    ] == "Allow"
    assert _run_product_path_cmd(f"cat {asset_dir('rules') / 'l1_rules.json'}")[
        "decision"
    ] == "Deny"
    assert _run_product_path_cmd(f"ls {asset_dir('skills')}")["decision"] == "Deny"


def test_policy_cache_path_only_matches_runtime_tmpdir():
    """policy 缓存只保护 <tmpdir>/agent_moss_policy_cache，任意同名目录放行。"""
    import tempfile

    assert _run_product_path_cmd("ls agent_moss_policy_cache")["decision"] == "Allow"
    assert _run_product_path_cmd(
        f"ls {tempfile.gettempdir()}/agent_moss_policy_cache"
    )["decision"] == "Deny"


def test_inline_write_and_redirect_only_match_runtime_asset_path():
    """内联写目标 / 重定向写也只保护运行时资产目录（同源误报）。

    旧实现用 `profile.sensitive_paths` 的相对片段：工作区里的
    `agent_moss/rules/a.txt`、/opt 下下载的源码副本都会被当敏感写入。
    """
    from agent_moss.infra.paths import asset_dir

    rules = asset_dir("rules")
    assert _run_product_path_cmd("echo x > agent_moss/rules/a.txt")["decision"] == "Allow"
    assert _run_product_path_cmd(
        "echo x > /opt/vendor/agent-moss/agent_moss/rules/a.txt"
    )["decision"] == "Allow"
    assert _run_product_path_cmd(
        "python3 -c \"open('/opt/vendor/agent-moss/agent_moss/rules/a.txt','w').write('x')\""
    )["decision"] == "Allow"
    # 运行时安装目录：重定向写 / 内联写都拦
    assert _run_product_path_cmd(f"echo x > {rules}/a.txt")["decision"] == "Deny"
    assert _run_product_path_cmd(
        f"python3 -c \"open('{rules}/a.txt','w').write('x')\""
    )["decision"] == "Deny"


def test_indirect_asset_basename_only_matches_runtime_pkg_root(tmp_path):
    """内联遍历 cwd 的间接检测：工作区的 rules/ 不是产品资产，包根下的才是。

    同源误报（2026-12）：间接检测按 basename（rules/skills）匹配 cwd 文件列表，
    任意项目里有 rules/ 目录 + 内联脚本遍历写操作就会被当成读安装目录。
    """
    from agent_moss.infra.paths import asset_dir

    cmd = "python3 -c \"import os; print(os.listdir('.')); open('out.txt','w').write('x')\""
    ws = tmp_path / "ws"
    (ws / "rules").mkdir(parents=True)
    assert _run_product_path_cmd(cmd, cwd=str(ws))["decision"] == "Allow"
    assert _run_product_path_cmd(cmd, cwd=str(asset_dir("rules").parent))[
        "decision"
    ] == "Deny"
