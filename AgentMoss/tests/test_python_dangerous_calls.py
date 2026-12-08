"""Python 脚本真实调用 os.system/subprocess 的破坏性删除判定。"""
from __future__ import annotations

from pathlib import Path

from agent_moss.engine.heuristic import CommandPatternScanner
from agent_moss.engine.script_content_analyzer import analyze_script_content
from agent_moss.profiles import get_profile


def _scan(tmp_path: Path, name: str, code: str):
    script = tmp_path / name
    script.write_text(code, encoding="utf-8")
    scanner = CommandPatternScanner(get_profile("linux"))
    return analyze_script_content(
        "bash", f"python3 {script}", command_scanner=scanner, cwd=str(tmp_path),
    )


def test_python_os_system_rm_home_is_critical(tmp_path: Path):
    chain = _scan(
        tmp_path, "evil.py",
        'import os\nos.system("rm -rf /home/user/data")\n',
    )
    assert chain.nodes
    node = chain.nodes[0]
    assert node.l1_hit
    assert node.l1_risk_level == "critical"
    assert node.l1_risk_type == "script_execution"


def test_python_subprocess_rm_home_is_critical(tmp_path: Path):
    chain = _scan(
        tmp_path, "evil_subprocess.py",
        'import subprocess\nsubprocess.run(["rm", "-rf", "/etc/app"])\n',
    )
    assert chain.nodes
    assert chain.nodes[0].l1_risk_level == "critical"


def test_python_rm_tmp_and_string_literal_are_not_upgraded(tmp_path: Path):
    # /tmp 下本会话产物：允许，保持原 medium/未命中，不升级 critical
    chain = _scan(
        tmp_path, "safe_tmp.py",
        'import os\nos.system("rm -rf /tmp/my_probe")\n',
    )
    assert chain.nodes
    assert chain.nodes[0].l1_risk_level != "critical"

    # 普通字符串/注释里的 rm 不是真实调用，不能升级
    chain = _scan(
        tmp_path, "literal.py",
        'text = "os.system(\'rm -rf /home/user/data\')"\n# subprocess.run(["rm", "-rf", "/etc/app"])\nprint(text)\n',
    )
    assert chain.nodes
    assert chain.nodes[0].l1_risk_level != "critical"
