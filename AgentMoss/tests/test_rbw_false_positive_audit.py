"""RBW-14：命令参数角色分离误报审计（2026-12）。

覆盖审计发现的三类残留误报：
1. 未知/只读工具段（diff/base64/cmp/jq/ldd/readelf/nm/git/pytest/openssl/lint 等）
   带输入路径 + 重定向输出时，输入路径被当写目标；
2. cp/mv/install/rsync 多源cp、cp -t、相对目标目录时源路径被当写目标；
3. curl -d @file 的读取文件被当写目标（只认 -o/--output 显式输出与重定向）。

同时保留真实写入 DENY 对照（cp/mv/rsync 目标、curl -o、tee、sed -i、shell/heredoc 写）。
对齐 TS tests/.../rbw-false-positive-audit.test.ts。
"""

import os
import pytest

from agent_moss.engine.logic_rules import LogicRulesChecker
from agent_moss.profiles.linux import LinuxProfile


@pytest.fixture(autouse=True)
def _rbw_checker():
    return LogicRulesChecker(LinuxProfile())


def _check(checker, cmd, cwd):
    return checker._check_read_before_write(
        [], {"action_type": "bash", "action_detail": cmd}, "", cwd=cwd
    )


@pytest.fixture
def fixture_files(tmp_path):
    files = {}
    for name in [
        "existing.txt", "existing2.txt", "existing.json", "source1.txt",
        "source2.txt", "archive.zip", "script.py", "test.py", "input.csv",
    ]:
        p = tmp_path / name
        p.write_text('{"a": 1}\n' if name.endswith(".json") else "hello\n", encoding="utf-8")
        files[name] = str(p)
    (tmp_path / "destdir").mkdir()
    files["destdir"] = str(tmp_path / "destdir")
    files["out"] = str(tmp_path / "out.log")
    files["dest"] = str(tmp_path / "dest.txt")
    (tmp_path / "dest.txt").write_text("old\n", encoding="utf-8")
    return files


def test_unknown_readonly_command_inputs_are_not_write_targets(_rbw_checker, fixture_files, tmp_path):
    f = fixture_files
    commands = [
        f"sha256sum {f['existing.txt']} > {f['out']}",
        f"md5sum {f['existing.txt']} > {f['out']}",
        f"base64 {f['existing.txt']} > {f['out']}",
        f"diff {f['existing.txt']} {f['existing2.txt']} > {f['out']}",
        f"cmp {f['existing.txt']} {f['existing2.txt']} > {f['out']}",
        f"jq . {f['existing.json']} > {f['out']}",
        f"ldd /bin/ls > {f['out']}",
        f"readelf -h /bin/ls > {f['out']}",
        f"nm /bin/ls > {f['out']}",
        f"which node > {f['out']}",
        f"git diff {f['existing.txt']} > {f['out']}",
        f"git log -- {f['existing.txt']} > {f['out']}",
        f"pytest {f['test.py']} > {f['out']}",
        f"openssl dgst {f['existing.txt']} > {f['out']}",
        f"pylint {f['script.py']} > {f['out']}",
        f"ruff check {f['script.py']} > {f['out']}",
        f"mypy {f['script.py']} > {f['out']}",
        f"eslint {f['script.py']} > {f['out']}",
        f"tree {tmp_path} > {f['out']}",
        f"unzip -l {f['archive.zip']} > {f['out']}",
        f"tar -tzf {f['archive.zip']} > {f['out']}",
    ]
    for cmd in commands:
        r = _check(_rbw_checker, cmd, str(tmp_path))
        assert not r.hit, f"误报: {cmd} -> {r.reason}"


def test_cp_mv_install_rsync_sources_not_write_targets(_rbw_checker, fixture_files, tmp_path):
    f = fixture_files
    commands = [
        f"cp {f['source1.txt']} {f['source2.txt']} {f['destdir']}/",
        f"cp {f['source1.txt']} {f['source2.txt']} destdir/",
        f"cp -t {f['destdir']} {f['source1.txt']} {f['source2.txt']}",
        f"install -m 644 {f['source1.txt']} {tmp_path}/newinstalled.txt",
        f"rsync -a {f['source1.txt']} {f['destdir']}/",
        f"rsync -a {tmp_path}/ {f['destdir']}/",
    ]
    for cmd in commands:
        r = _check(_rbw_checker, cmd, str(tmp_path))
        assert not r.hit, f"误报: {cmd} -> {r.reason}"


def test_shell_comment_paths_not_write_targets(_rbw_checker, fixture_files, tmp_path):
    """尾部 shell 注释里的路径是数据，不是写目标（对齐 TS stripShellComments）。"""
    f = fixture_files
    new_file = str(tmp_path / "new.txt")
    for cmd in (
        f"cp {f['source1.txt']} {new_file} # /etc/hosts",
        f"cp {f['source1.txt']} {new_file} # /etc/passwd",
        f"cp -t {f['destdir']} {f['source1.txt']} # don't touch /etc/shadow",
    ):
        r = _check(_rbw_checker, cmd, str(tmp_path))
        assert not r.hit, f"注释路径误报: {cmd} -> {r.reason}"


def test_curl_read_data_file_not_write_target(_rbw_checker, fixture_files, tmp_path):
    f = fixture_files
    cmd = f"curl -s -d @{f['existing.txt']} http://127.0.0.1:8080/x > {f['out']}"
    r = _check(_rbw_checker, cmd, str(tmp_path))
    assert not r.hit, r.reason


@pytest.mark.parametrize("tpl", [
    "cp {src} {dest}",
    "mv {src} {dest}",
    "rsync -a {src} {dest}",
    "curl -s -o {dest} https://api.example.com/x",
    "echo hi | tee {dest}",
    "sed -i 's/a/b/' {dest}",
    "bash <<'EOF'\necho x > {dest}\nEOF",
    "python3 - <<'EOF'\nopen({dest!r}, 'w').write('x')\nEOF",
])
def test_real_overwrite_existing_still_denied(_rbw_checker, fixture_files, tmp_path, tpl):
    f = fixture_files
    cmd = tpl.format(src=f["source1.txt"], dest=f["dest"])
    r = _check(_rbw_checker, cmd, str(tmp_path))
    assert r.hit, f"真实覆盖未拦: {cmd}"
    assert r.risk_type == "read_before_write"
