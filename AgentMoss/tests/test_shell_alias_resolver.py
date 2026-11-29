"""别名/函数解析：分析时让 shell 自己解析，查不到就放行（与脚本文件一致）。"""
from __future__ import annotations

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


def test_non_bash_action_not_probed(alias_home):
    r = judge_security(
        "", [], {"action_type": "file_read", "action_detail": "ll"}, "",
        config=Config(), profile=get_profile("linux"), cwd="/tmp",
    )
    assert r.allowed
