"""load_config must use the TOML loader for .toml config files."""

from agent_moss.infra import config as config_mod


def test_explicit_toml_config_is_loaded(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(
        "[llm]\nmodel = \"toml-model\"\n\n"
        "[timeout]\ntotal_timeout = 42.0\n\n"
        "[cache]\nmax_size = 123\n",
        encoding="utf-8",
    )

    cfg = config_mod.load_config(path)

    assert cfg.timeout.total_timeout == 42.0
    assert cfg.cache.max_size == 123


def test_toml_config_is_auto_discovered_in_data_root(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENT_MOSS_CONFIG_PATH", raising=False)
    monkeypatch.setenv("AGENT_MOSS_DATA_DIR", str(tmp_path))
    (tmp_path / "config.toml").write_text(
        "[cache]\nmax_size = 77\n", encoding="utf-8"
    )

    cfg = config_mod.load_config()

    assert cfg.cache.max_size == 77
