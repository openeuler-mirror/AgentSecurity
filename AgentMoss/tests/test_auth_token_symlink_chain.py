"""auto token 路径必须拒绝任意祖先符号链接（目标 token 已存在时也不能跳过）。"""

import os

import pytest

from agent_moss.infra import security_policy as sp


def _auto_env(monkeypatch, data_dir):
    monkeypatch.setenv("AGENT_MOSS_AUTH_MODE", "auto")
    monkeypatch.setenv("AGENT_MOSS_DATA_DIR", str(data_dir))
    for key in (
        "AGENT_MOSS_AUTH_TOKEN",
        "AGENT_MOSS_AUTH_TOKEN_FILE",
        "AGENT_MOSS_AUTH_TOKEN_FD",
    ):
        monkeypatch.delenv(key, raising=False)
    sp.reset_auth_cache()


def test_auto_token_rejects_symlink_parent_when_token_exists(monkeypatch, tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "auth_token").write_text("ATTACKER-TOKEN\n", encoding="utf-8")
    link = tmp_path / "link"
    link.symlink_to(real)

    _auto_env(monkeypatch, link)

    with pytest.raises(RuntimeError, match="拒绝符号链接路径分量"):
        sp._ensure_auto_token()


def test_auto_token_rejects_symlink_ancestor_when_token_exists(monkeypatch, tmp_path):
    real = tmp_path / "real"
    (real / "sub").mkdir(parents=True)
    (real / "sub" / "auth_token").write_text("ATTACKER-TOKEN\n", encoding="utf-8")
    link = tmp_path / "link"
    link.symlink_to(real)

    _auto_env(monkeypatch, link / "sub")

    with pytest.raises(RuntimeError, match="拒绝符号链接路径分量"):
        sp._ensure_auto_token()


def test_auto_token_rejects_symlink_file(monkeypatch, tmp_path):
    target = tmp_path / "attacker-token"
    target.write_text("ATTACKER-TOKEN\n", encoding="utf-8")
    data = tmp_path / "data"
    data.mkdir()
    (data / "auth_token").symlink_to(target)

    _auto_env(monkeypatch, data)

    with pytest.raises(RuntimeError, match="拒绝符号链接路径分量"):
        sp._ensure_auto_token()


def test_auto_token_rejects_dangling_symlink_file(monkeypatch, tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (data / "auth_token").symlink_to(tmp_path / "missing-target")

    _auto_env(monkeypatch, data)

    with pytest.raises(RuntimeError, match="拒绝符号链接路径分量"):
        sp._ensure_auto_token()


def test_auto_token_rejects_dangling_symlink_parent(monkeypatch, tmp_path):
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "missing-dir")

    _auto_env(monkeypatch, link)

    with pytest.raises(RuntimeError, match="拒绝符号链接路径分量"):
        sp._ensure_auto_token()


def test_auto_token_rejects_symlink_ancestor_when_token_missing(monkeypatch, tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)

    _auto_env(monkeypatch, link / "sub")

    with pytest.raises(RuntimeError, match="拒绝符号链接路径分量"):
        sp._ensure_auto_token()


def test_auto_token_symlink_ancestor_public_auth_fails_closed(monkeypatch, tmp_path):
    real = tmp_path / "real"
    (real / "sub").mkdir(parents=True)
    (real / "sub" / "auth_token").write_text("ATTACKER-TOKEN\n", encoding="utf-8")
    link = tmp_path / "link"
    link.symlink_to(real)

    _auto_env(monkeypatch, link / "sub")

    assert "拒绝符号链接路径分量" in sp.auth_config_error()
    assert sp.auth_enabled() is True
    assert sp.check_request_auth({}, "/api/v1/analyze") == (False, "")
    assert sp.check_request_auth({}, "/api/v1/health") == (True, "")
    with pytest.raises(SystemExit):
        sp.fail_fast_on_auth_error()


def test_auto_token_normal_path_still_works(monkeypatch, tmp_path):
    data = tmp_path / "data"
    _auto_env(monkeypatch, data)

    token = sp._ensure_auto_token()

    assert token
    assert (data / "auth_token").is_file()
    assert not (data / "auth_token").is_symlink()
    assert os.stat(data / "auth_token").st_mode & 0o777 == 0o600
