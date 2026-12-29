"""版本号一致性看护：pyproject.toml / ts/package.json / agent_gate.v3.__version__。

2026-11 AgentMoss 侧事故的同款防线：0.17.20 发版只改了两个版本文件，漏改
包内 `__version__`，安装脚本据此反复「升级」却永远升不上去。AgentGate 此前
`agent_gate/v3/__init__.py` 的 `__version__` 也长期停在 0.9.3（虽然当时没有
调用点，但一旦有人用它做版本判定就会复现同样的问题）。

本测试在 CI 阶段直接拦住三处版本漂移。
"""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _pyproject_version() -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
    assert m, "pyproject.toml 中找不到 version"
    return m.group(1)


def _ts_package_version() -> str:
    data = json.loads((ROOT / "ts" / "package.json").read_text(encoding="utf-8"))
    return str(data["version"])


def test_python_package_version_matches_pyproject():
    from agent_gate.version import __version__

    assert __version__ == _pyproject_version()


@pytest.mark.skipif(
    not (ROOT / "ts" / "package.json").is_file(),
    reason="Python-only 发行源码仓不含 ts/",
)
def test_ts_package_version_matches_pyproject():
    assert _ts_package_version() == _pyproject_version()
