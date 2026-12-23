"""Server 公共子包：保持向后兼容导出，同时按需惰性加载重型依赖。

CLI 在启动最早期只需要 ``security.fail_fast_on_auth_error``；如果这里在包初始化时
就导入 ``app``/FastAPI，鉴权配置错误也要等重型模块加载完才被发现（单测 4s 超时）。
通过 PEP 562 的 ``__getattr__`` 延迟导入，直接 ``from .server import create_app``
等既有写法保持完全兼容。
"""

from __future__ import annotations

__all__ = [
    "create_app",
    "run_server",
    "router",
    "AgentGateInput",
    "AgentGateResponse",
    "SystemContext",
    "OsInfo",
    "ResourceInfo",
    "ProcessInfo",
    "NetworkInfo",
    "UserInfo",
    "HealthResponse",
    "ErrorResponse",
]

_MODEL_NAMES = frozenset({
    "AgentGateInput",
    "AgentGateResponse",
    "SystemContext",
    "OsInfo",
    "ResourceInfo",
    "ProcessInfo",
    "NetworkInfo",
    "UserInfo",
    "HealthResponse",
    "ErrorResponse",
})


def __getattr__(name: str):
    if name in ("create_app", "run_server"):
        from . import app as _app
        return getattr(_app, name)
    if name == "router":
        from .routes import router as _router
        return _router
    if name in _MODEL_NAMES:
        from . import models as _models
        return getattr(_models, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
