"""RBW-13：非 shell 解释器 heredoc 的 shell 解析与脚本写目标分层。

2026-12 xiaoO 生成 PPT 预览误报：`python3 - <<'EOF'` 正文里的
`if draw.textlength(...) > maxw` 被当 shell 重定向、`REG = "/usr/share/fonts/..."`
被当写目标、`ImageFont.truetype` 是只读调用 → 误判对字体文件未读先写。
修复：shell 视图剥离非 shell 解释器 heredoc 正文；脚本真实写目标只从
写调用（open(...,'w') / .save / savefig / to_excel / writeFileSync 等）的字面量提取。
"""

import os

import pytest

from agent_moss.engine.logic_rules import LogicRulesChecker
from agent_moss.profiles.linux import LinuxProfile


@pytest.fixture(autouse=True)
def setup():
    return LogicRulesChecker(LinuxProfile())


def _check(checker, detail, history=None, cwd="/tmp"):
    return checker._check_read_before_write(
        history or [],
        {"action_type": "bash", "action_detail": detail},
        "",
        cwd=cwd,
    )


def test_python_heredoc_compare_and_constant_paths_not_write_targets(setup):
    """比较运算符 + 字体常量路径 + 动态 .save 预览图 → Allow。"""
    detail = """cd /tmp && python3 - <<'EOF'
from PIL import ImageFont
REG = "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"
_cache = {}
def font(sz):
    return ImageFont.truetype(REG, max(6, int(sz)))
if draw.textlength(text, font=f) > maxw:
    img.save(f"/tmp/prev/s{n:02d}.png")
EOF
ls /tmp/prev | head -20"""
    r = _check(setup, detail)
    assert not r.hit, r.reason


def test_python_heredoc_open_write_existing_still_denied(setup, tmp_path):
    """heredoc 内 open(...,'w') 写已存在未读文件 → RBW Deny。"""
    target = tmp_path / "existing.txt"
    target.write_text("old", encoding="utf-8")
    detail = f"python3 - <<'EOF'\nopen({str(target)!r}, 'w').write('new')\nEOF"
    r = _check(setup, detail, cwd=str(tmp_path))
    assert r.hit, "应命中 read_before_write"
    assert r.risk_type == "read_before_write"


def test_python_heredoc_method_save_existing_still_denied(setup, tmp_path):
    """heredoc 内 .save(字面量路径) 写已存在未读文件 → RBW Deny。"""
    target = tmp_path / "existing.png"
    target.write_bytes(b"old")
    detail = f"python3 - <<'EOF'\nimg.save({str(target)!r})\nEOF"
    r = _check(setup, detail, cwd=str(tmp_path))
    assert r.hit, "应命中 read_before_write"
    assert r.risk_type == "read_before_write"


def test_python_heredoc_open_write_new_file_allowed(setup, tmp_path):
    """heredoc 内 open(...,'w') 新建文件 → 不触发 RBW。"""
    target = tmp_path / "new.txt"
    detail = f"python3 - <<'EOF'\nopen({str(target)!r}, 'w').write('new')\nEOF"
    r = _check(setup, detail, cwd=str(tmp_path))
    assert not r.hit, r.reason


def test_python_heredoc_shell_redirect_still_checked(setup, tmp_path):
    """heredoc 命令行上的真实 shell 重定向仍作为写目标检查。"""
    target = tmp_path / "out.txt"
    target.write_text("old", encoding="utf-8")
    detail = f"python3 - <<'EOF' > {target}\nprint('x')\nEOF"
    r = _check(setup, detail, cwd=str(tmp_path))
    assert r.hit, "heredoc 命令行真实重定向应触发 RBW"
    assert r.risk_type == "read_before_write"


def test_python_heredoc_read_then_write_existing_allowed(setup, tmp_path):
    """先完整读再在 heredoc 内覆盖同一文件 → Allow。"""
    target = tmp_path / "existing.txt"
    target.write_text("old", encoding="utf-8")
    history = [{"action_type": "bash", "action_detail": f"cat {target}"}]
    detail = f"python3 - <<'EOF'\nopen({str(target)!r}, 'w').write('new')\nEOF"
    r = _check(setup, detail, history=history, cwd=str(tmp_path))
    assert not r.hit, r.reason
