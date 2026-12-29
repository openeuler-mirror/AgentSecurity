"""AgentGate auto token 路径必须拒绝任意祖先符号链接（含 token 已存在的场景）。"""

import stat

from agent_gate.shared.server import security as sp


def _auto_env(monkeypatch, config_home):
    monkeypatch.setenv("AGENT_GATE_AUTH_MODE", "auto")
    monkeypatch.delenv("AGENT_GATE_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("AGENT_GATE_AUTH_TOKEN_FILE", raising=False)
    monkeypatch.delenv("AGENT_GATE_AUTH_TOKEN_FD", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_home))
    sp.reset_counters()


def test_auto_token_rejects_symlink_ancestor_when_token_exists(monkeypatch, tmp_path):
    real_cfg = tmp_path / "realcfg"
    token_dir = real_cfg / "agentgate"
    token_dir.mkdir(parents=True)
    (token_dir / "auth_token").write_text("ATTACKER-TOKEN\n", encoding="utf-8")
    cfg_link = tmp_path / "cfg"
    cfg_link.symlink_to(real_cfg)

    _auto_env(monkeypatch, cfg_link)

    assert sp.auth_token() == ""
    assert "拒绝符号链接路径分量" in sp.auth_config_error()


def test_auto_token_rejects_symlink_parent_when_token_exists(monkeypatch, tmp_path):
    _auto_env(monkeypatch, tmp_path / "cfg")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    attacker = tmp_path / "attacker"
    token_dir = attacker / "agentgate"
    token_dir.mkdir(parents=True)
    (token_dir / "auth_token").write_text("ATTACKER-TOKEN\n", encoding="utf-8")
    (cfg / "agentgate").symlink_to(token_dir)

    assert sp.auth_token() == ""
    assert "拒绝符号链接路径分量" in sp.auth_config_error()


def test_auto_token_rejects_symlink_file(monkeypatch, tmp_path):
    _auto_env(monkeypatch, tmp_path / "cfg")
    token_dir = tmp_path / "cfg" / "agentgate"
    token_dir.mkdir(parents=True, mode=0o700)
    target = tmp_path / "attacker-token"
    target.write_text("ATTACKER-TOKEN\n", encoding="utf-8")
    (token_dir / "auth_token").symlink_to(target)

    assert sp.auth_token() == ""
    assert sp.auth_config_error()


def test_auto_token_rejects_dangling_symlink_file(monkeypatch, tmp_path):
    _auto_env(monkeypatch, tmp_path / "cfg")
    token_dir = tmp_path / "cfg" / "agentgate"
    token_dir.mkdir(parents=True, mode=0o700)
    (token_dir / "auth_token").symlink_to(tmp_path / "missing-target")

    assert sp.auth_token() == ""
    assert sp.auth_config_error()


def test_auto_token_rejects_dangling_symlink_parent(monkeypatch, tmp_path):
    _auto_env(monkeypatch, tmp_path / "cfg")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "agentgate").symlink_to(tmp_path / "missing-dir")

    assert sp.auth_token() == ""
    assert sp.auth_config_error()


def test_auto_token_rejects_dangling_symlink_ancestor(monkeypatch, tmp_path):
    cfg_link = tmp_path / "cfg"
    cfg_link.symlink_to(tmp_path / "missing-realcfg")

    _auto_env(monkeypatch, cfg_link)

    assert sp.auth_token() == ""
    assert sp.auth_config_error()


def test_auto_token_normal_path_still_works(monkeypatch, tmp_path):
    _auto_env(monkeypatch, tmp_path / "cfg")

    token = sp.auth_token()

    assert token
    assert not sp.auth_config_error()
    path = sp.auth_token_path()
    assert path.is_file() and not path.is_symlink()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_auto_token_rejects_symlink_ancestor_when_token_missing(monkeypatch, tmp_path):
    real_cfg = tmp_path / "realcfg"
    real_cfg.mkdir()
    cfg_link = tmp_path / "cfg"
    cfg_link.symlink_to(real_cfg)

    _auto_env(monkeypatch, cfg_link)

    assert sp.auth_token() == ""
    assert sp.auth_config_error()
    assert not (real_cfg / "agentgate" / "auth_token").exists()
