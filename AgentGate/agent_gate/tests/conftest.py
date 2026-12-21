"""pytest 收集配置（agent_gate/tests 作用域）。

`agent_gate/tests/` 下混着两类文件，命名都叫 test_*.py：

1. **pytest 用例**：有 `def test_*` / `class Test*`，由 pytest 收集执行。
2. **独立脚本式测试**：没有 `def test_*`，模块级把全部断言跑完、结尾 `sys.exit()`，
   设计为 `python3 <file>` 直接运行（见各文件头部 docstring）。

第 2 类**必须排除在收集之外**，否则会踩两个坑（2026-09 实测）：

- **pytest 收它们得到 0 个用例，却会在收集期执行全部模块级代码** —— 纯有害无益；
- 其中多数会手工往 `sys.modules` 里塞**自造的命名空间包**（为了让脚本脱离安装
  也能跑），污染进程全局：`test_v2_unit` 一挂，`test_server` 就报
  `CollectorOrchestrator` 导入失败，`test_agent_identity` 4 条也连带失败。

这些脚本仍可直接运行，例如：
    python3 agent_gate/tests/v2/test_v2_unit.py
"""

import os

import pytest


@pytest.fixture(autouse=True)
def _auth_off_by_default(monkeypatch):
    """存量用例都是在"无鉴权"这一前提下写的。

    本次加固后鉴权默认开启（``AGENT_GATE_AUTH_MODE=auto``，首次启动自动生成
    token）。这里统一关掉，让老用例继续测它们本来要测的东西；鉴权/来源校验
    本身由 ``tests/v3/test_security.py`` 单独覆盖 —— 那里会显式设为 auto。
    """
    monkeypatch.setenv("AGENT_GATE_AUTH_MODE", "off")
    monkeypatch.delenv("AGENT_GATE_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("AGENT_GATE_AGENT_TOKENS", raising=False)
    # 后台回填默认关闭：避免测试进程去轮询真实 AgentMoss / 打开真实库。
    # 回填逻辑本身由 test_l3_async_sync.py 直接调用 sync_once 覆盖。
    monkeypatch.setenv("AGENT_GATE_L3_ASYNC_SYNC", "0")
    try:
        from agent_gate.shared.server import security as sp
        sp.reset_counters()
    except Exception:
        pass
    yield
    try:
        from agent_gate.shared.server import security as sp
        sp.reset_counters()
    except Exception:
        pass


# 相对于本文件所在目录（agent_gate/tests/）
collect_ignore = [
    "v2/test_v2_debug.py",
    "v2/test_v2_e2e.py",
    "v2/test_v2_multi_agent.py",
    "v2/test_v2_unit.py",
    "v2/test_v2_with_v1_agent.py",
    "v3/test_v3_e2e.py",
    "v3/test_v3_privacy.py",
    "v3/test_v3_proxy.py",
]
