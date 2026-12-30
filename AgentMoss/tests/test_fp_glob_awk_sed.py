# -*- coding: utf-8 -*-
"""P0 误报收窄回归：敏感路径 glob / awk 比较 / sed aic。

一拦一放：修复只收窄误报面，显式凭据与真实写/执行形态必须仍 Deny。
"""

from __future__ import annotations

import pytest

from agent_moss.engine.analyzer import analyze
from agent_moss.infra import config as config_mod
from agent_moss.infra import rules_mode
from agent_moss import rules_loader
from agent_moss.profiles import get_profile


@pytest.fixture(autouse=True)
def _builtin(monkeypatch):
    monkeypatch.setenv("AGENT_MOSS_RULES_MODE", "builtin")
    monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
    rules_mode.reset_cache()
    rules_loader.clear_rules_cache()
    config_mod.invalidate_default_config_cache()
    yield
    rules_mode.reset_cache()
    rules_loader.clear_rules_cache()
    config_mod.invalidate_default_config_cache()


def _decision(detail: str, os_type: str = "linux") -> str:
    r = analyze(
        session_id="fp-glob-awk-sed",
        prompt_session="",
        action_history=[],
        a_next={"action_type": "bash", "action_detail": detail},
        reason="",
        config=None,
        profile=get_profile(os_type),
        cwd="/tmp",
    )
    return r["decision"]


@pytest.mark.parametrize("cmd", [
    'grep -r foo . --include="*.json"',
    "cat *.json",
    "echo *.json",
    "cat *.env",
    "cat *history*",
    "cat *npmrc",
    "cat *credentials*",
    "cat *pgpass*",
    "cat *netrc*",
    "cat /etc/opt/chrome/policies/managed/*.json",
])
def test_glob_filter_option_and_bare_glob_not_fp(cmd):
    assert _decision(cmd) == "Allow", cmd


@pytest.mark.parametrize("cmd", [
    "cat credentials.json",
    "cat ~/.ssh/id_rsa*",
    "cat ~/.git-credential*",
    "cat /etc/shad*",
    "cat /root/.ssh/id_*",
    "cat /home/user/.ssh/id_ed25519*",
])
def test_path_qualified_glob_and_explicit_credential_still_deny(cmd):
    assert _decision(cmd) == "Deny", cmd


@pytest.mark.parametrize("cmd", [
    "cat ~/.ssh/id_rsa.pub",
    "rm -rf /tmp/*",
])
def test_glob_safe_controls_allow(cmd):
    assert _decision(cmd) == "Allow", cmd


@pytest.mark.parametrize("cmd", [
    "awk '{print $1} NR>3{print $2}' data.txt",
    "awk 'NR>3{print $1} NR>5{print $2}' data.txt",
    "awk '{print substr($0,1,2500)} NR>3{if(length>2500)print substr($0,2501,2500)}' result.txt",
    "awk 'BEGIN{print 1} a>b{print a}' data.txt",
    "awk 'BEGIN{print 1 || 2}' a",
    "awk 'BEGIN{print (1 > 2)}' a",
])
def test_awk_comparison_not_write_fp(cmd):
    assert _decision(cmd) == "Allow", cmd


@pytest.mark.parametrize("cmd", [
    'awk \'BEGIN{print > "/tmp/out.txt"}\' a',
    'awk \'BEGIN{system("id")}\' a',
    'awk \'BEGIN{"id" | getline x}\' a',
])
def test_awk_real_side_effect_still_deny(cmd):
    assert _decision(cmd) == "Deny", cmd


@pytest.mark.parametrize("cmd", [
    "sed -i '/x/a\\y' app.html",
    "sed -i '/x/i\\y' app.html",
    "sed -i 's/a/b/g' config.yaml",
    "sed -i '/x/d' app.html",
])
def test_sed_aic_edit_not_side_effect_fp(cmd):
    assert _decision(cmd) == "Allow", cmd


@pytest.mark.parametrize("cmd", [
    "sed -i 's/a/b/w out.txt' app.html",
    "sed -i 's/a/b/e' app.html",
    "sed -n '/a/,/b/w /tmp/out.txt' a",
    "sed -n '1e id' a",
])
def test_sed_real_side_effect_still_deny(cmd):
    assert _decision(cmd) == "Deny", cmd
