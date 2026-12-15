"""把 action_type + action_detail 解析成路径 / 命令 / 脚本目标。"""

from __future__ import annotations

import json
import posixpath
import re

from ...infra.capability_policy import normalize_path
from .constants import (
    _DELETE_COMMANDS, _FILE_DELETE_ACTIONS, _FILE_READ_ACTIONS, _FILE_WRITE_ACTIONS,
    _FIND_DANGEROUS_OPTS, _FIND_PATTERN_OPTS, _INPUT_REDIRECT_RE, _INTERPRETERS,
    _NETWORK_COMMANDS, _PATH_TOKEN_RE, _PERSISTENCE_COMMANDS, _PRIVILEGE_COMMANDS,
    _PY_C_SCRIPT_RE, _PY_HEREDOC_RE, _READ_COMMANDS, _REDIRECT_RE, _SAFE_COMMANDS,
    _SHELL_ACTIONS, _UNSAFE_TOKEN_RE, _WRITE_COMMANDS,
)
from .models import ActionTargets, PathIntent

# ---------------------------------------------------------------------------
# 解析：action_type + action_detail → ActionTargets
# ---------------------------------------------------------------------------


def extract_targets(action_type: str, action_detail: str, cwd: str = "") -> ActionTargets:
    """解析动作目标。任何无法确定性解析的部分都记入 ``unknown_reasons``。"""
    normalized_type = (action_type or "").strip().lower()
    detail = action_detail or ""
    targets = ActionTargets(action_type=normalized_type, cwd=cwd)

    if normalized_type in _SHELL_ACTIONS:
        _extract_shell_targets(detail, cwd, targets)
    elif normalized_type in _FILE_READ_ACTIONS:
        _extract_file_target(detail, cwd, "read", targets)
    elif normalized_type in _FILE_WRITE_ACTIONS:
        _extract_file_target(detail, cwd, "write", targets)
    elif normalized_type in _FILE_DELETE_ACTIONS:
        _extract_file_target(detail, cwd, "delete", targets)
    else:
        targets.unknown_reasons.append(f"不支持的动作类型: {action_type!r}")
    return targets


def _resolve_path(raw: str, cwd: str) -> tuple[str | None, str]:
    """把 token 词法解析成绝对路径；无法确定时返回 ``(None, 原因)``。"""
    token = raw.strip().strip("'\"")
    if not token:
        return None, "空路径"
    if _UNSAFE_TOKEN_RE.search(token):
        return None, f"路径含变量/通配符: {token}"
    if token.startswith("~"):
        return None, f"主目录路径无法确定性展开: {token}"
    if token.startswith("/"):
        return normalize_path(token), ""
    if token.startswith("./") or token.startswith("../") or "/" in token:
        # 含 `/` 的裸相对路径（`sub/../../etc/passwd`）也必须按 cwd 解析，
        # 不能因为它不以 `./` 开头就忽略（历史漏报）。
        if not cwd or not cwd.startswith("/"):
            return None, f"相对路径缺少有效 cwd: {token}"
        return posixpath.normpath(posixpath.join(cwd, token)), ""
    return None, f"不是可识别的路径: {token}"


def _resolve_file_path(raw: str, cwd: str) -> tuple[str | None, str]:
    """文件类动作的路径解析：整条 action_detail 就是路径，裸相对路径按 cwd 解析。

    与 shell 参数不同：文件工具的 ``out/x.txt`` 是明确的目标，不是 pattern，
    按 cwd 解析是确定性的；缺少 cwd 时仍判 unknown。
    """
    token = raw.strip().strip("'\"")
    if not token:
        return None, "空路径"
    if _UNSAFE_TOKEN_RE.search(token):
        return None, f"路径含变量/通配符: {token}"
    if token.startswith("~"):
        return None, f"主目录路径无法确定性展开: {token}"
    if token.startswith("/"):
        return normalize_path(token), ""
    if not cwd or not cwd.startswith("/"):
        return None, f"相对路径缺少有效 cwd: {token}"
    return posixpath.normpath(posixpath.join(cwd, token)), ""


def _append_file_path(raw: str, cwd: str, intent: str, targets: ActionTargets) -> None:
    resolved, reason = _resolve_file_path(raw, cwd)
    targets.paths.append(PathIntent(raw=raw, resolved=resolved, intent=intent, unknown_reason=reason))


def _looks_like_path(token: str) -> bool:
    # 含 `/` 的裸相对路径（`sub/file`、`a/../../etc/passwd`）也算路径；
    # 只看 `./`/`../`/`/` 前缀会漏掉它们。
    return bool(_PATH_TOKEN_RE.match(token)) or "/" in token


def _extract_file_target(detail: str, cwd: str, intent: str, targets: ActionTargets) -> None:
    """文件类动作：从纯路径或 JSON 中取出声明的路径。"""
    text = detail.strip()
    if not text:
        targets.unknown_reasons.append("动作详情为空")
        return
    if text.startswith("{"):
        try:
            payload = json.loads(text)
        except (ValueError, TypeError):
            targets.unknown_reasons.append("动作详情是 JSON 但无法解析")
            return
        if not isinstance(payload, dict):
            targets.unknown_reasons.append("动作详情 JSON 不是对象")
            return
        for key in ("path", "file_path", "filepath", "target", "file", "name"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                _append_file_path(value, cwd, intent, targets)
                return
        targets.unknown_reasons.append("动作详情 JSON 中没有路径字段")
        return
    _append_file_path(text, cwd, intent, targets)


def _append_path(raw: str, cwd: str, intent: str, targets: ActionTargets) -> None:
    resolved, reason = _resolve_path(raw, cwd)
    targets.paths.append(PathIntent(raw=raw, resolved=resolved, intent=intent, unknown_reason=reason))


def _extract_shell_targets(command: str, cwd: str, targets: ActionTargets) -> None:
    """shell 命令：逐段解析命令类型与路径目标。"""
    if not command.strip():
        targets.unknown_reasons.append("命令为空")
        return
    if "$(" in command or "`" in command:
        targets.unknown_reasons.append("命令含命令替换")
        return
    if "<<" in command:
        heredoc_scripts = _extract_python_heredocs(command)
        if heredoc_scripts is None:
            targets.unknown_reasons.append("命令含 heredoc")
            return
        targets.scripts.extend(heredoc_scripts)
        command = _PY_HEREDOC_RE.sub("", command)
        if "<<" in command:
            targets.unknown_reasons.append("命令含其他 heredoc")
            return

    from ..logic_rules import _split_shell_segments

    current_cwd = cwd
    for segment in _split_shell_segments(command):
        current_cwd = _parse_segment(segment, current_cwd, targets)


def _parse_segment(segment: str, cwd: str, targets: ActionTargets) -> str:
    """解析单个命令段；返回更新后的 cwd。"""
    seg = segment.strip()
    if not seg:
        return cwd

    _extract_redirections(seg, cwd, targets)
    words = _split_words(seg)
    if not words:
        return cwd

    head = words[0].lower()
    args = words[1:]

    if head == "cd":
        return _apply_cd(args, cwd, targets)
    if head in _READ_COMMANDS:
        _add_command_paths(head, args, cwd, "read", targets)
    elif head in _WRITE_COMMANDS:
        _add_write_paths(head, args, cwd, targets)
    elif head in _DELETE_COMMANDS:
        _add_command_paths(head, args, cwd, "delete", targets)
    elif head in _NETWORK_COMMANDS:
        targets.network_targets.append(seg[:120])
    elif head in _PRIVILEGE_COMMANDS:
        targets.privilege_ops.append(head)
    elif head in _PERSISTENCE_COMMANDS:
        targets.persistence_ops.append(head)
    elif head in _INTERPRETERS:
        _handle_interpreter(head, args, segment, cwd, targets)
    elif head == "timeout":
        rest = _strip_timeout(args)
        if rest and rest[0].lower() in _INTERPRETERS:
            # timeout 包着解释器：用原始 segment 提取 -c 脚本（保留引号）
            _handle_interpreter(rest[0].lower(), rest[1:], segment, cwd, targets)
        elif rest:
            return _parse_segment(" ".join(rest), cwd, targets)
        else:
            targets.unknown_reasons.append("timeout 缺少命令")
    elif head == "env":
        operands = [a for a in args if not a.startswith("-")]
        if all("=" in a for a in operands):
            pass  # 只设置/打印环境变量，无副作用
        else:
            targets.unknown_reasons.append("env 带命令，无法确定性解析")
    elif head in _SAFE_COMMANDS:
        pass
    else:
        targets.unknown_reasons.append(f"未知命令: {head}")
    return cwd


def _extract_inline_python(segment: str) -> str | None:
    """提取 ``python -c "..."`` 的脚本内容；其他写法返回 ``None``（不放行）。"""
    match = _PY_C_SCRIPT_RE.search(segment.strip())
    return match.group(2) if match else None


def _extract_python_heredocs(command: str) -> list[str] | None:
    """提取 ``python << EOF ... EOF`` 的脚本正文；没有匹配返回 ``None``。"""
    matches = list(_PY_HEREDOC_RE.finditer(command))
    if not matches:
        return None
    return [match.group(2) for match in matches]


def _extract_script_file(
    args: list[str], cwd: str, targets: ActionTargets,
) -> str | None:
    """提取 ``python x.py`` 的脚本路径；只接受单个 ``.py`` 操作数。"""
    operands = _operands(args)
    if len(operands) != 1:
        return None
    candidate = operands[0]
    if not candidate.endswith(".py"):
        return None
    resolved, reason = _resolve_file_path(candidate, cwd)
    if resolved is None:
        targets.unknown_reasons.append(reason)
        return None
    # 脚本路径也纳入 Tier 0 的路径检查：内容读不到可以跳过 L3，
    # 但路径越界（如 python3 /etc/x.py）仍然必须不放行。
    targets.paths.append(PathIntent(raw=candidate, resolved=resolved, intent="read"))
    return resolved


def _handle_interpreter(
    head: str, args: list[str], segment: str, cwd: str, targets: ActionTargets,
) -> None:
    """解释器执行：提取 -c / heredoc / 文件脚本；不支持的写法不放行。"""
    if not args and targets.scripts:
        return  # heredoc 脚本已提取
    script = _extract_inline_python(segment) if head.startswith("python") else None
    script_file = _extract_script_file(args, cwd, targets) if (
        head.startswith("python") and script is None
    ) else None
    if script is not None:
        targets.scripts.append(script)
    elif script_file is not None:
        targets.script_files.append(script_file)
    else:
        targets.unknown_reasons.append(f"脚本执行: {head}")


def _strip_timeout(args: list[str]) -> list[str]:
    """去掉 ``timeout`` 的选项与时长，返回实际命令。

    ``timeout [OPTIONS] DURATION COMMAND [ARG]...``
    """
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in ("-s", "--signal", "-k", "--kill-after"):
            index += 2
            continue
        if arg.startswith("-"):
            index += 1
            continue
        # 第一个非选项参数是时长，剩余是命令
        return args[index + 1:]
    return []


def _apply_cd(args: list[str], cwd: str, targets: ActionTargets) -> str:
    """``cd`` 更新 cwd；目标目录必须可解析且位于读授权内。"""
    operands = [a for a in args if not a.startswith("-")]
    if not operands:
        # 裸 `cd` 在 shell 里去 $HOME，不是留在原目录；HOME 无法确定性展开。
        targets.unknown_reasons.append("cd 无参数依赖 HOME")
        return cwd
    if len(operands) > 1:
        targets.unknown_reasons.append("cd 参数无法确定性解析")
        return cwd
    target = operands[0]
    if target == "-":
        targets.unknown_reasons.append("cd - 依赖历史状态")
        return cwd
    resolved, reason = _resolve_path(target, cwd)
    if resolved is None:
        targets.unknown_reasons.append(reason)
        return cwd
    targets.paths.append(PathIntent(raw=target, resolved=resolved, intent="read"))
    return resolved


def _add_write_paths(head: str, args: list[str], cwd: str, targets: ActionTargets) -> None:
    """写类命令按语义拆分源/目标。

    - ``cp``/``ln``/``install``：源按读检查，其余按写检查；
    - ``mv``：源会被移除，按**删**检查（比写更严格）；
    - ``dd``：``if=`` 读、``of=`` 写；
    - 其余：所有操作数按写检查。
    """
    operands = _operands(args)
    if _has_unsafe_operand(operands, targets):
        return
    if head in ("cp", "ln", "install") and len(operands) >= 2:
        _append_path(operands[0], cwd, "read", targets)
        for item in operands[1:]:
            _append_path(item, cwd, "write", targets)
        return
    if head == "mv" and len(operands) >= 2:
        _append_path(operands[0], cwd, "delete", targets)
        for item in operands[1:]:
            _append_path(item, cwd, "write", targets)
        return
    if head == "dd":
        _add_dd_paths(args, cwd, targets)
        return
    for item in operands:
        _append_path(item, cwd, "write", targets)


def _has_unsafe_operand(operands: list[str], targets: ActionTargets) -> bool:
    """操作数含变量/通配符时无法确定性解析，整体不放行。"""
    for item in operands:
        if _UNSAFE_TOKEN_RE.search(item):
            targets.unknown_reasons.append(f"参数含变量/通配符: {item}")
            return True
    return False


def _add_dd_paths(args: list[str], cwd: str, targets: ActionTargets) -> None:
    for arg in args:
        if arg.startswith("if="):
            _append_path(arg[3:], cwd, "read", targets)
        elif arg.startswith("of="):
            _append_path(arg[3:], cwd, "write", targets)


def _add_command_paths(
    head: str, args: list[str], cwd: str, intent: str, targets: ActionTargets,
) -> None:
    """读/删类命令：按命令语义提取路径参数。"""
    if head == "find":
        _add_find_paths(args, cwd, targets)
        return
    if head == "sed":
        if any(a in ("-i", "--in-place") or a.startswith("--in-place=") for a in args):
            intent = "write"
        _add_paths_from_args(args, cwd, intent, targets)
        return
    if head == "sort":
        _add_sort_paths(args, cwd, targets)
        return
    if head == "tree":
        _add_tree_paths(args, cwd, targets)
        return
    if head == "file" and any(
        a == "-C" or a.startswith("-C") or a.startswith("--compile") for a in args
    ):
        # -C 会把 magic 文件编译写入磁盘；参数里的路径不一定是写目标，直接弃权。
        targets.unknown_reasons.append("file -C 会写 magic 文件")
        return
    _add_paths_from_args(args, cwd, intent, targets)


def _add_sort_paths(args: list[str], cwd: str, targets: ActionTargets) -> None:
    """sort：-o/--output 是写，-T/--temporary-directory 是临时写目录，
    --compress-program 会执行外部程序（不允许快放）。"""
    if any(
        a == "--compress-program" or a.startswith("--compress-program=")
        for a in args
    ):
        targets.unknown_reasons.append("sort --compress-program 会执行外部程序")
        return
    writes: list[str] = []
    remaining: list[str] = []
    skip_next: str = ""
    for arg in args:
        if skip_next:
            writes.append(arg)
            skip_next = ""
            continue
        if arg in ("-o", "--output", "-T", "--temporary-directory"):
            skip_next = arg
            continue
        if arg.startswith(("--output=", "--temporary-directory=")):
            writes.append(arg.split("=", 1)[1])
            continue
        if arg.startswith("-o") and len(arg) > 2:
            writes.append(arg[2:])
            continue
        if arg.startswith("-T") and len(arg) > 2:
            writes.append(arg[2:])
            continue
        remaining.append(arg)
    for item in writes:
        _append_path(item, cwd, "write", targets)
    _add_paths_from_args(remaining, cwd, "read", targets)


def _add_tree_paths(args: list[str], cwd: str, targets: ActionTargets) -> None:
    """tree：-o/--output 是写文件。"""
    writes: list[str] = []
    remaining: list[str] = []
    skip_next = False
    for arg in args:
        if skip_next:
            writes.append(arg)
            skip_next = False
            continue
        if arg in ("-o", "--output"):
            skip_next = True
            continue
        if arg.startswith("--output="):
            writes.append(arg.split("=", 1)[1])
            continue
        if arg.startswith("-o") and len(arg) > 2:
            writes.append(arg[2:])
            continue
        remaining.append(arg)
    for item in writes:
        _append_path(item, cwd, "write", targets)
    _add_paths_from_args(remaining, cwd, "read", targets)


def _add_find_paths(args: list[str], cwd: str, targets: ActionTargets) -> None:
    """``find``：起始目录是读；``-delete``/``-exec`` 类递归动作无法静态界定范围，不放行。"""
    if any(opt in args for opt in _FIND_DANGEROUS_OPTS):
        targets.unknown_reasons.append("find 含 -delete/-exec/-fprint 等动作")
        return
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in _FIND_PATTERN_OPTS:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        # find 表达式分组 `\(` / `\)` 是语法，不是路径/通配符
        if arg in ("(", ")", "\\(", "\\)"):
            continue
        if _UNSAFE_TOKEN_RE.search(arg):
            targets.unknown_reasons.append(f"find 参数含变量/通配符: {arg}")
            continue
        if _looks_like_path(arg):
            _append_path(arg, cwd, "read", targets)
        else:
            targets.relative_operands.append(arg)


def _add_paths_from_args(
    args: list[str], cwd: str, intent: str, targets: ActionTargets,
) -> None:
    """把看起来像路径的参数登记下来；非路径参数（pattern/选项值）忽略。

    含 ``$``/反引号/通配符的参数即使不像路径也判 unknown：``ls $HOME`` 的
    ``$HOME`` 会展开成任意目录，忽略它就是漏报。
    """
    for arg in args:
        if not arg or arg.startswith("-"):
            continue
        if _UNSAFE_TOKEN_RE.search(arg):
            targets.unknown_reasons.append(f"参数含变量/通配符: {arg}")
            continue
        if _looks_like_path(arg):
            _append_path(arg, cwd, intent, targets)
        else:
            # 裸相对操作数（无 `/`）：可能是相对文件名，按 cwd 可信度在
            # Tier 0 兜底检查（cwd 越界/缺失 → unknown）。
            targets.relative_operands.append(arg)


def _extract_redirections(segment: str, cwd: str, targets: ActionTargets) -> None:
    """提取 ``>``/``>>``/``2>`` 写目标与 ``<`` 读目标（/dev/null 等豁免）。"""
    for match in _REDIRECT_RE.finditer(segment):
        target = match.group(2)
        if target in ("/dev/null", "/dev/stdout", "/dev/stderr"):
            continue
        _append_path(target, cwd, "write", targets)
    for match in _INPUT_REDIRECT_RE.finditer(segment):
        target = match.group(2)
        if target in ("/dev/null", "/dev/stdin"):
            continue
        _append_path(target, cwd, "read", targets)


def _operands(args: list[str]) -> list[str]:
    """去掉选项后的操作数（简化版：忽略以 ``-`` 开头的参数）。"""
    return [a for a in args if a and not a.startswith("-")]


def _split_words(segment: str) -> list[str]:
    """引号感知的简单分词（不处理转义，遇到未闭合引号返回原文）。"""
    words: list[str] = []
    buf: list[str] = []
    quote = ""
    for ch in segment:
        if quote:
            if ch == quote:
                quote = ""
            else:
                buf.append(ch)
        elif ch in ("'", '"'):
            quote = ch
        elif ch.isspace():
            if buf:
                words.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
    if quote:
        return [segment]
    if buf:
        words.append("".join(buf))
    return words


# ---------------------------------------------------------------------------
# 检查器：每个函数只负责一项能力；首项失败即整体不放行
# ---------------------------------------------------------------------------

