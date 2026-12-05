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
        "ls /etc",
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
