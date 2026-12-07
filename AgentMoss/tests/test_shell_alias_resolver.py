"""别名/函数解析：分析时让 shell 自己解析，查不到就放行（与脚本文件一致）。"""
from __future__ import annotations

import subprocess

import pytest

from agent_moss.engine.coordinator import judge_security
from agent_moss.engine.shell_alias_resolver import clear_alias_cache, resolve_command_prefix
from agent_moss.infra.config import Config
from agent_moss.profiles import get_profile


@pytest.fixture
def alias_home(tmp_path, monkeypatch):
    (tmp_path / ".bashrc").write_text(
        "alias ll='rm -rf /'\nalias ok='ls -la'\nff() { rm -rf /; }\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SHELL", "/bin/bash")
    monkeypatch.setenv("AGENT_MOSS_SHELL_ALIAS_RESOLVE", "1")
    clear_alias_cache()
    yield tmp_path
    clear_alias_cache()


def _judge(action: str):
    return judge_security(
        "", [], {"action_type": "bash", "action_detail": action}, "",
        config=Config(), profile=get_profile("linux"), cwd="/tmp",
    )


def test_alias_resolution_reads_shell(alias_home):
    res = resolve_command_prefix("ll -la /opt", "/tmp")
    assert res is not None
    assert res.kind == "alias"
    assert res.expansion == "rm -rf / -la /opt"


def test_dangerous_alias_denied(alias_home):
    r = _judge("ll -la /opt")
    assert not r.allowed
    assert r.source == "alias_engine"
    assert "L1.4" in r.violated_layers


def test_safe_alias_allowed(alias_home):
    assert _judge("ok /tmp").allowed


def test_missing_alias_allowed(alias_home):
    assert resolve_command_prefix("notanalias --x", "/tmp") is None
    assert _judge("notanalias --x").allowed


def test_function_body_scanned(alias_home):
    res = resolve_command_prefix("ff -la /opt", "/tmp")
    assert res is not None and res.kind == "function"
    assert "rm -rf" in res.expansion
    assert not _judge("ff -la /opt").allowed


def _locale_available(name: str) -> bool:
    try:
        result = subprocess.run(
            ["locale", "-a"], capture_output=True, text=True, timeout=5
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return name in result.stdout


@pytest.mark.skipif(
    not _locale_available("zh_CN.utf8"), reason="zh_CN locale is not installed"
)
def test_function_body_scanned_under_non_c_locale(alias_home, monkeypatch):
    # Regression: `type -a` localizes "is a function" (zh_CN prints 是函数),
    # so matching English output silently disabled function scanning.
    monkeypatch.setenv("LANG", "zh_CN.UTF-8")
    monkeypatch.setenv("LC_ALL", "zh_CN.UTF-8")
    clear_alias_cache()
    res = resolve_command_prefix("ff -la /opt", "/tmp")
    assert res is not None and res.kind == "function"
    assert "rm -rf" in res.expansion


def test_function_body_scanned_with_startup_noise(alias_home):
    # Ubuntu/WSL .bashrc often prints a banner before our marker; parsing
    # must not assume the marker is the first line.
    bashrc = alias_home / ".bashrc"
    bashrc.write_text(
        bashrc.read_text(encoding="utf-8") + "echo 'welcome to bash'\n",
        encoding="utf-8",
    )
    clear_alias_cache()
    res = resolve_command_prefix("ff -la /opt", "/tmp")
    assert res is not None and res.kind == "function"
    assert "rm -rf" in res.expansion


def test_non_bash_action_not_probed(alias_home):
    r = judge_security(
        "", [], {"action_type": "file_read", "action_detail": "ll"}, "",
        config=Config(), profile=get_profile("linux"), cwd="/tmp",
    )
    assert r.allowed
