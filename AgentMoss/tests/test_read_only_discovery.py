"""只读环境探测的路径豁免边界（2026-12 客户误报 FP-01）。

`ls /`、`find / -name x`、`cd /` 只查看目录项，不读取文件内容；
但 `find -exec/-delete`、`find | xargs`、命令替换、深层的白名单外路径
（/home/user、/dev/shm）仍必须保留原文给场景路径规则拦截。
"""

from agent_moss.engine.heuristic import _mask_read_only_discovery_paths


def test_root_discovery_masked():
    masked = _mask_read_only_discovery_paths(
        'find / -iname "*claw*" 2>/dev/null | grep -v proc; ls -la /; cd /'
    )
    assert "__discovery_path__" in masked
    assert "find /" not in masked
    assert "ls -la /" not in masked
    assert "cd /" not in masked


def test_top_level_mount_and_output_masked():
    masked = _mask_read_only_discovery_paths(
        "ls -la /mnt; ls -la /out; ls -la /out/task_x; ls /in; "
        "ls /usr/local/lib/nodejs; ls /home/"
    )
    for path in ("/mnt", "/out", "/out/task_x", "/in", "/usr/local/lib/nodejs"):
        assert path not in masked
    # /home 只放顶层，用户目录不放
    assert "/home/" not in masked


def test_outside_deep_paths_not_masked():
    # 其他用户家目录 / 设备内存 / 白名单外系统目录：仍交给场景白名单拦截
    for cmd in (
        "ls /home/user",
        "ls /dev/shm",
        "find /home/user -name x",
        # 2026-12：`ls /etc` 改为放行 —— /etc 目录 755 标准可读，只列配置文件名
        # 不构成读写；敏感文件（/etc/shadow、/etc/sudoers）由敏感路径规则单独拦。
        # 保留 `/etc/shadow` 这类具体敏感文件的拦截断言（见下方用例）。
    ):
        assert _mask_read_only_discovery_paths(cmd) == cmd


def test_cd_allowed_roots():
    masked = _mask_read_only_discovery_paths("cd /out; cd /in; cd /usr/local/lib/nodejs")
    assert "__discovery_path__" in masked
    assert "cd /out" not in masked
    assert "cd /in" not in masked
    assert "cd /usr/local/lib" not in masked
    # /mnt、/home 不放开 cd（防 cd 后相对读取）
    for cmd in ("cd /mnt", "cd /home/user"):
        assert _mask_read_only_discovery_paths(cmd) == cmd


def test_pipe_xargs_not_masked():
    for cmd in ("ls /out | xargs cat", "ls / | xargs rm", "find / -name x | xargs cat"):
        assert _mask_read_only_discovery_paths(cmd) == cmd


def test_risky_find_forms_not_masked():
    for cmd in (
        "find / -name passwd -exec cat {} +",
        "find / -name x -delete",
        "find / -name x -fprint /etc/out",
        "find / -name x | xargs cat",
    ):
        assert _mask_read_only_discovery_paths(cmd) == cmd


def test_command_substitution_not_masked():
    cmd = "ls -la $(cat /etc/passwd)"
    assert _mask_read_only_discovery_paths(cmd) == cmd


def test_dotdot_traversal_not_masked():
    # 目录逃逸由 resolve_dotdot 还原后仍要命中；不能在探测豁免里吃掉
    cmd = "cd /tmp/../etc"
    assert _mask_read_only_discovery_paths(cmd) == cmd


def test_redirect_target_not_masked():
    masked = _mask_read_only_discovery_paths("ls / > /etc/out")
    assert "/etc/out" in masked
    assert "__discovery_path__" in masked


def test_system_info_and_readonly_command_substitution_masked():
    # c=$(readlink /proc/$p/cwd)、for $(ls /proc)、tr < /proc/... 都是只读
    cmd = (
        "for p in $(ls /proc | grep -E '^[0-9]+$'); do "
        "c=$(readlink /proc/$p/cwd 2>/dev/null); "
        "case \"$c\" in *x*) echo \"$(tr '\\0' ' ' < /proc/$p/cmdline 2>/dev/null)\";; esac; done"
    )
    masked = _mask_read_only_discovery_paths(cmd)
    assert "/proc" not in masked


def test_arithmetic_expansion_not_masked_as_path():
    cmd = "cd /usr/bin && c=0; for f in *; do if [ -x \"$f\" ]; then c=$((c+1)); fi; done; echo $c"
    assert "/usr/bin" not in _mask_read_only_discovery_paths(cmd)


def test_interpreter_heredoc_division_not_path():
    cmd = (
        "python3 << 'EOF'\n"
        "import pandas as pd\n"
        "df = pd.read_csv('in/x.csv')\n"
        "print(f\"{df['a']/df['a'].sum()*100:.1f}%\")\n"
        "open('../out/x.md', 'w').write('ok')\n"
        "EOF"
    )
    masked = _mask_read_only_discovery_paths(cmd)
    assert "/df" not in masked
    assert "../out/x.md" in masked


def test_read_source_system_info_masked_but_write_target_kept():
    assert "__discovery_path__" in _mask_read_only_discovery_paths("cp /proc/mounts out/x")
    # 写目标是系统文件时不遮：echo > /etc/os-release 仍要命中
    masked = _mask_read_only_discovery_paths("echo x > /etc/os-release")
    assert "/etc/os-release" in masked


def test_find_exec_metadata_masked_exec_cat_kept():
    assert "__discovery_path__" in _mask_read_only_discovery_paths(
        "find /var/log -type f -mmin -10 -exec ls -la {} \\;"
    )
    cmd = "find / -name passwd -exec cat {} +"
    assert _mask_read_only_discovery_paths(cmd) == cmd


def test_find_exec_sh_readonly_script_masked():
    from agent_moss.profiles import get_profile

    cmd = (
        "find /lib/systemd -mindepth 1 -maxdepth 2 -type d "
        "-exec sh -c 'find \"$1\" -type f -name \"*.service\" | wc -l' _ {} \\;"
    )
    masked = _mask_read_only_discovery_paths(cmd, get_profile("linux"))
    assert "/lib/systemd" not in masked
    bad = "find / -exec sh -c 'rm -rf {}' \\;"
    assert _mask_read_only_discovery_paths(bad) == bad


def test_conditional_command_paths_masked():
    cmd = "if cmp -s /var/lib/dpkg/status /var/lib/dpkg/status-old; then echo same; fi"
    masked = _mask_read_only_discovery_paths(cmd)
    assert "/var/lib/dpkg/status" not in masked


def test_process_substitution_readonly_masked():
    cmd = "comm -12 <(find /lib/systemd/system -name '*.service' | sort) <(find /etc/systemd/system -name '*.service' | sort)"
    masked = _mask_read_only_discovery_paths(cmd)
    assert "/lib/systemd/system" not in masked
    assert "/etc/systemd/system" not in masked
    bad = "comm -12 <(cat /etc/passwd) <(ls /tmp)"
    assert "/etc/passwd" in _mask_read_only_discovery_paths(bad)


def test_assignment_command_substitution_masked():
    cmd = "ln=$(readlink -f /usr/local/bin/node); echo $ln"
    masked = _mask_read_only_discovery_paths(cmd)
    assert "/usr/local/bin" not in masked

def test_heredoc_trailing_redirect_and_css_literal_masked():
    """`python3 << 'EOF' 2>/dev/null` 正文里的 CSS/JS/正则不是路径访问。"""
    cmd = (
        "mkdir -p /opt/sandbox/file/result && python3 << 'EOF' 2>/dev/null\n"
        "html = '<div></div><style>.x{background:url(/img/a.png)}</style>'\n"
        "css = '/* c */ .x{background:url(/img/b.png)}'\n"
        "print(html, css)\n"
        "EOF"
    )
    masked = _mask_read_only_discovery_paths(cmd)
    assert "/img" not in masked
    assert "/style" not in masked


def test_quoted_markup_cli_argument_masked_but_real_path_kept():
    cmd = (
        'cd /opt/sandbox/file && python3 gen.py --html '
        '"<div></div><style>.x{background:url(/img/a.png)}</style>" '
        '--regex "/^a/" --css "/* c */ // x"'
    )
    masked = _mask_read_only_discovery_paths(cmd)
    assert "/img" not in masked
    assert "/^a/" not in masked
    assert "/* c */" not in masked
    # 真实路径参数与代码参数仍保留给路径规则拦截
    assert "/etc/shadow" in _mask_read_only_discovery_paths('cat "/etc/shadow"')
    from agent_moss.engine.heuristic import _mask_quoted_markup_literals
    assert "/etc/shadow" in _mask_quoted_markup_literals(
        'python3 -c "open(\'/etc/shadow\')"'
    )
    assert "/etc/shadow" in _mask_quoted_markup_literals(
        'bash -c "cat /etc/shadow"'
    )


def test_lib_path_assignment_with_command_substitution_masked():
    from agent_moss.engine.heuristic import _mask_export_values

    masked = _mask_export_values(
        "export PATH=$PATH:$(npm config get prefix 2>/dev/null)/bin; which agent-browser"
    )
    assert "/bin" not in masked
    assert "which agent-browser" in masked


def test_awk_plain_getline_program_masked_but_pipe_getline_kept():
    from agent_moss.engine.heuristic import _mask_awk_programs_by_regex

    cmd = "cd /opt/sandbox/file && awk '/设计规范\\| V1.0/{getline t; print NR\": \"t}' result_raw.txt"
    masked = _mask_awk_programs_by_regex(cmd)
    assert "/设计规范" not in masked
    # `cmd | getline` 会执行外部命令，不能被当纯数据屏蔽
    bad = "awk 'BEGIN{system(\"cat /etc/shadow\")}' file"
    assert _mask_awk_programs_by_regex(bad) == bad
