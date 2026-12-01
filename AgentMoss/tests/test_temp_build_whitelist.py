"""构建/临时产物目录清理豁免（2026-11 客户误报）单元测试。

覆盖：精确路径段匹配、系统目录首段保护、相对路径边界、变量/通配、
Linux 大小写敏感 / Windows 忽略大小写、AGENT_MOSS_TEMP_DIR_NAMES 追加，
以及「整条命令所有 rm 目标都必须命中」的豁免口径。

双端同一用例集见 ts/src/__tests__/temp-build-whitelist.test.ts。
"""

import pytest

from agent_moss.engine.heuristic import CommandPatternScanner
from agent_moss.engine.logic_rules import (
    is_build_artifact_cleanup,
    is_temp_build_target,
)


@pytest.mark.parametrize("target", [
    "build",
    "./build",
    "dist/",
    "out/pkg",
    "/opt/sandbox/file/compute2/build",
    "/opt/sandbox/file/out",
    "/opt/app/node_modules",
    "/opt/x/target/debug",
    "build/*",
    "/opt/x/build/*",
    "*.pyc",
])
def test_target_hits(target):
    assert is_temp_build_target(target, "linux")


@pytest.mark.parametrize("target", [
    "/etc/build",          # 系统目录首段保护
    "/usr/lib/build",
    "/home/u/build",       # 主目录（对齐 ~ 口径）
    "/root/build",
    "/var/lib/build",
    "~/build",             # 主目录
    "../build",            # .. 逃逸
    "a/../build",
    "$BUILD_DIR/*",        # 未解析变量
    "`pwd`/build",         # 命令替换
    "//server/share/build",  # UNC
    "*",                   # 裸通配
    "?",
    "bin",                 # 非默认集合
    "obj",
    "vendor",
    "pkg",
    "result",              # 客户自建目录默认不放
    "_t",
    "build*",              # 通配在目录名里，无法确认目标
    "/opt/*/build",        # 中间段通配
])
def test_target_misses(target):
    assert not is_temp_build_target(target, "linux")


def test_linux_case_sensitive_windows_insensitive():
    assert not is_temp_build_target("/opt/x/BUILD", "linux")
    assert not is_temp_build_target("/opt/x/Build", "linux")
    assert is_temp_build_target("/opt/x/BUILD", "windows")
    assert is_temp_build_target(r"C:\work\Build", "windows")
    # Windows 系统目录首段仍保护
    assert not is_temp_build_target(r"C:\Windows\Build", "windows")
    assert not is_temp_build_target(r"C:\Users\u\build", "windows")


@pytest.mark.parametrize("raw_detail,hit", [
    (None, False),
    ("rm -rf /opt/work/build", False),
    ("rm -rf /opt/work/BUILD", True),
    ("", True),
])
def test_command_scanner_keeps_independent_cleanup_text(linux_profile, raw_detail, hit):
    scanner = CommandPatternScanner(linux_profile)
    assert scanner.scan("rm -rf /opt/work/build", raw_detail=raw_detail).hit is hit


def test_env_extra_names(monkeypatch):
    assert not is_temp_build_target("/opt/x/result/tuoguan-suite", "linux")
    monkeypatch.setenv("AGENT_MOSS_TEMP_DIR_NAMES", "result,_t, testrun")
    assert is_temp_build_target("/opt/x/result/tuoguan-suite", "linux")
    assert is_temp_build_target("/opt/x/_t", "linux")
    assert is_temp_build_target("/opt/x/testrun", "linux")
    # 未追加的名字不受影响
    assert not is_temp_build_target("/opt/x/skills_extract", "linux")


def test_env_invalid_names_ignored(monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_TEMP_DIR_NAMES", "../x,a/b,*,result")
    assert is_temp_build_target("/opt/x/result", "linux")
    assert not is_temp_build_target("/opt/x/a", "linux")
    assert not is_temp_build_target("/opt/x/b", "linux")


@pytest.mark.parametrize("cmd", [
    "rm -rf /opt/sandbox/file/compute2/build",
    "rm -rf /opt/sandbox/file/compute2/build/*",
    "rm -rf ./build",
    "rm -rf ./build/*",
    "cd /opt/sandbox/file/compute2 && rm -rf build dist *.pyc __pycache__",
    "rm -rf /opt/sandbox/file/out/* 2>/dev/null",
    "sudo rm -rf /opt/sandbox/file/out",
])
def test_cleanup_commands(cmd):
    assert is_build_artifact_cleanup(cmd, "linux")


@pytest.mark.parametrize("cmd", [
    "rm -rf /opt/sandbox/file/prod-data",       # 无产物段
    "rm -rf /etc/build",                        # 系统目录首段
    "rm -rf /opt/x/build /etc/passwd",          # 混入非产物目标
    "rm -rf /opt/x/build; rm -rf /etc",         # 混入危险 rm 段
    "sudo -u root rm -rf /opt/x/build",         # rm 形态无法安全确认
    "find /opt/x -exec rm -rf {} \\;",          # find -exec rm
    "rm -rf *",                                 # 裸通配
    "rm -rf ../build",                          # ..
    "rm -rf ~/build",                           # 主目录
    "rm -rf $BUILD_DIR",                        # 未解析变量
    "rm -rf /opt/x/build/../src",               # 逃逸产物目录
    "echo $(rm -rf /etc); rm -rf /opt/x/build",  # 命令替换里夹带危险 rm
    "echo `rm -rf /etc`; rm -rf /opt/x/build",   # 反引号形态
    "xargs rm -rf /opt/x/build",                 # rm 不在命令位，无法确认
])
def test_non_cleanup_commands(cmd):
    assert not is_build_artifact_cleanup(cmd, "linux")
