"""通过 shell 解析命令首词是否为 alias / shell 函数（2026-11）。

与脚本分析引擎"尝试读脚本文件，读不到就放行"同构：这里**尝试让 shell
自己解析**；查不到、超时、shell 不可用 → 返回 None（放行，不猜）。

实现要点：
- 只对命令首词探测（`ll -la` → 查 `ll`），只调用内建 `alias`/`type`/`declare`，
  **不执行原命令**；
- `bash -ic` 会加载 `.bashrc`（alias 只在交互 shell 生效）；用超时、`/dev/null`、
  最小环境变量限制副作用；
- 进程内缓存 `(HOME, shell, word)`，rc 文件 mtime 变化后失效；
- Windows 不做 bash 探测（返回 None）。
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

_PROBE_TIMEOUT = 2.0
_RC_FILES = (
    "~/.bashrc",
    "~/.bash_profile",
    "~/.profile",
    "/etc/bash.bashrc",
    "/etc/profile",
)

#: 命令首词（跳过前置的 VAR=value 赋值段）。
_FIRST_WORD_RE = re.compile(r"^\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*([^\s;|&()]+)")


@dataclass(frozen=True)
class AliasResolution:
    word: str
    kind: str        # alias | function
    expansion: str   # 展开后的命令（函数为函数体 + 原命令）


_cache: dict[tuple[str, str, str], tuple[tuple[float, ...], AliasResolution | None]] = {}


def _rc_signature() -> tuple[float, ...]:
    out = []
    for raw in _RC_FILES:
        try:
            out.append(Path(raw).expanduser().stat().st_mtime)
        except OSError:
            out.append(0.0)
    return tuple(out)


def _minimal_env() -> dict[str, str]:
    keep = ("HOME", "USER", "LOGNAME", "SHELL", "PATH", "LANG", "LC_ALL", "TERM")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.setdefault("TERM", "dumb")
    return env


def _first_word(command: str) -> str:
    m = _FIRST_WORD_RE.match(command or "")
    return m.group(1) if m else ""


def _run(shell: str, script: str, word: str, cwd: str) -> str:
    try:
        proc = subprocess.run(
            [shell, "-ic", script, "_", word],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=_PROBE_TIMEOUT,
            cwd=cwd or None,
            env=_minimal_env(),
            text=True,
        )
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return ""
    return proc.stdout or ""


def resolve_command_prefix(command: str, cwd: str = "") -> AliasResolution | None:
    """命令首词是 alias/函数时返回展开结果；否则 None（放行，不猜）。"""
    # 默认关闭：只有部署在 tool call 执行层、能确认本地 shell 就是执行 shell 时，
    # 才用 AGENT_MOSS_SHELL_ALIAS_RESOLVE=1 开启；否则探测到的可能是错误环境。
    if os.environ.get("AGENT_MOSS_SHELL_ALIAS_RESOLVE") != "1":
        return None
    if os.name == "nt":
        return None
    word = _first_word(command)
    if not word or "/" in word:
        return None
    shell = os.environ.get("SHELL") or "/bin/bash"
    if not Path(shell).exists():
        shell = "/bin/bash"
    key = (os.environ.get("HOME", ""), shell, word)
    sig = _rc_signature()
    cached = _cache.get(key)
    if cached and cached[0] == sig:
        return cached[1]

    # `type -t` prints a machine-readable kind (alias/function/file/...)
    # instead of the localized `type -a` sentence, so detection does not depend
    # on the caller's locale (zh_CN prints "ff 是函数", not "ff is a function").
    probe = (
        'kind=$(type -t -- "$1" 2>/dev/null); '
        'case "$kind" in '
        'alias) printf "ALIAS\\n"; alias -- "$1" 2>/dev/null ;; '
        'function) printf "FUNCTION\\n"; declare -f -- "$1" 2>/dev/null ;; '
        'esac'
    )
    out = _run(shell, probe, word, cwd)
    resolution: AliasResolution | None = None
    if out:
        # Interactive shells may print rc-file banners to stdout before our
        # marker (Ubuntu/WSL motd, echo in .bashrc), so scan for the marker
        # instead of assuming it is the first line.
        lines = out.splitlines()
        kind = ""
        body_lines: list[str] = []
        for index, line in enumerate(lines):
            marker = line.strip()
            if marker in ("ALIAS", "FUNCTION"):
                kind = marker
                body_lines = lines[index + 1:]
                break
        body = "\n".join(body_lines).strip()
        if kind == "ALIAS":
            m = re.match(r"^alias\s+\S+=(.*)$", body, re.S)
            if m:
                value = m.group(1).strip().strip("'\"")
                resolution = AliasResolution(
                    word, "alias", f"{value} {command.strip()[len(word):].strip()}".strip()
                )
        elif kind == "FUNCTION" and body:
            resolution = AliasResolution(word, "function", f"{body}\n{command}")
    if resolution is None:
        # 查不到也缓存，避免每条请求重复起 shell；rc 变化会失效。
        _cache[key] = (sig, None)
        return None
    _cache[key] = (sig, resolution)
    return resolution


def clear_alias_cache() -> None:
    _cache.clear()
