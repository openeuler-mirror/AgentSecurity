"""平台自动识别：macOS 必须识别为 macos，鸿蒙靠部署级环境变量。

背景（2026-11）：服务端 /api/v1/analyze 在调用方不传 os_type 时，旧实现
"非 Windows 一律 linux"，导致 macOS / 鸿蒙专属规则静默不生效；鸿蒙内核下
platform.system() 返回 Linux，无法自动区分，必须用 AGENT_MOSS_OS_TYPE 指定。
"""
from __future__ import annotations

import pytest

from agent_moss.profiles import clear_profile_cache, get_profile


@pytest.fixture(autouse=True)
def _clear(monkeypatch):
    monkeypatch.delenv("AGENT_MOSS_OS_TYPE", raising=False)
    clear_profile_cache()
    yield
    clear_profile_cache()


def test_env_override_harmony(monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_OS_TYPE", "hmos")
    p = get_profile()
    assert p.os_type == "harmony"
    assert p.accepted_os == ("linux", "harmony")


def test_env_override_macos(monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_OS_TYPE", "darwin")
    p = get_profile()
    assert p.os_type == "macos"
    assert "macos" in p.accepted_os


def test_env_override_windows(monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_OS_TYPE", "windows")
    assert get_profile().os_type == "windows"


def test_auto_detect_darwin(monkeypatch):
    monkeypatch.delenv("AGENT_MOSS_OS_TYPE", raising=False)
    monkeypatch.setattr("platform.system", lambda: "Darwin")
    clear_profile_cache()
    assert get_profile().os_type == "macos"


def test_auto_detect_windows(monkeypatch):
    monkeypatch.delenv("AGENT_MOSS_OS_TYPE", raising=False)
    monkeypatch.setattr("platform.system", lambda: "Windows")
    clear_profile_cache()
    assert get_profile().os_type == "windows"
