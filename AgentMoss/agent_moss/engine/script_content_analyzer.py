"""脚本内容分析器 — 递归追踪 + 预处理 + L1/L2 静态扫描

核心改造（相比旧版 script_analyzer.py）：
1. 预处理流水线：去注释 → 去 echo 文本 → 简单变量展开，消除常见误报
2. 扩展脚本路径提取：去掉 .sh 后缀限制，增加 Python/Node/Ruby 等解释器
3. 去掉行数限制改用文件大小限制：完整读取文件内容再扫描（实测开销毫秒级）
4. 递归追踪：A.sh → B.sh → C.sh 的嵌套调用也能拦截
5. L1/L2 复用扫描：脚本内容经过预处理后，复用现有 CommandPatternScanner
   和 LogicRulesChecker 做静态扫描，high/critical 直接拦截，不走 L3

性能预算（实测数据）：
  - 10000 行 (~600KB) 读取+扫描: 43ms
  - 50000 行 (~2MB)  读取+扫描: 123ms
  - 3 层递归 (3 个普通脚本): 预计 ~5-10ms
  - vs L3 LLM 调用: 2-10s + 数千 token

与 audit_agent 的差异：CommandPatternScanner 在 AgentMoss 中是 OS Profile 驱动的
（构造需要 profile），因此本模块不内部构造扫描器，而是由调用方（coordinator）
把 HeuristicDetector 的 CommandPatternScanner 实例注入进来。
"""

import ast
import json
import logging
import os
import re
import shlex
from collections.abc import Generator
from pathlib import Path
from typing import TYPE_CHECKING

from ..rules_loader import compile_rule_regex, load_script_rules, resolve_keyword_set
from .file_tool_paths import file_tool_name, file_transfer
from .written_content_analyzer import extract_write_payload, is_file_write_action
from .script_engine.backends.python_backend import (
    _LITERAL_PART,
    _SHELL_DOUBLE_ESCAPE,
    _python_program_operand,
    _shell_program_operand,
    extract_inline_calls,
)
from .script_engine.backends.shell_backend import (
    _MAX_DEFAULT_DEPTH,
    _double_quote_end,
    _expand_shell_word,
    _shell_word_parts,
    _substitution_end,
)
from .script_engine.backends.symbolic import case_syntax_lines
from .script_engine.ir import ScriptCall, WorkingDirectory
from .types import ScriptNode, ScriptChainAnalysisResult

if TYPE_CHECKING:
    from ..infra.script_diagnostics import ScriptDiagnostics

logger = logging.getLogger(__name__)

# 脚本分析词表：单一事实源 rules/script_rules.json（Python/TS 四份副本收拢成一份）。
# 模块导入时读一次 —— 与迁移前的硬编码常量行为一致（进程内不变，改 JSON 需重启）。
# ⚠️ 缺失/损坏 → 词表为空，脚本关键词扫描一条都不命中（更松），故必须报错。
_SCRIPT_RULES = load_script_rules()
if not _SCRIPT_RULES:
    logger.error(
        "规则文件 script_rules.json 缺失或损坏 —— 脚本内容关键词扫描将不命中任何模式"
        "（比正常更松）。请检查包完整性。"
    )


# ==================== 高风险检测规则（关键词扫描，兼容 L3） ====================
# 仅保留误报率极低、几乎必然指示恶意行为的模式。数据见 rules/script_rules.json。

SUSPICIOUS_PATTERNS: list[tuple[str, re.Pattern]] = [
    (str(r["name"]), compile_rule_regex(r))
    for r in (_SCRIPT_RULES.get("suspicious_patterns") or [])
]


# ==================== 脚本执行模式匹配 ====================
# 入口命令的脚本路径提取（从 action_detail 提取）

# 数据见 rules/script_rules.json 的 script_exec_patterns.chain（13 条，识别解释器 +
# 任意后缀，供递归追踪）。注意 legacy 那份只认 .sh，两份不可互换。
SCRIPT_EXEC_PATTERNS: list[str] = [
    str(p["pattern"])
    for p in ((_SCRIPT_RULES.get("script_exec_patterns") or {}).get("chain") or [])
]

_SCRIPT_EXEC_COMPILED = [
    compile_rule_regex(p)
    for p in ((_SCRIPT_RULES.get("script_exec_patterns") or {}).get("chain") or [])
]


# ==================== 关键词组合风险评估规则 ====================

# 组合放大规则：group1/group2 里以 `$` 开头的是对 keyword_sets 的引用
# （如 `$network_post`），免得同一组词写两遍。数据见 rules/script_rules.json。
_KEYWORD_SETS: dict[str, list[str]] = dict(_SCRIPT_RULES.get("keyword_sets") or {})

KEYWORD_COMBINATION_RISKS: list[tuple[set[str], set[str], str, str]] = [
    (
        resolve_keyword_set(r.get("group1"), _KEYWORD_SETS),
        resolve_keyword_set(r.get("group2"), _KEYWORD_SETS),
        str(r["level"]),
        str(r["reason"]),
    )
    for r in (_SCRIPT_RULES.get("keyword_combination_risks") or [])
]

SINGLE_KEYWORD_RISKS: dict[str, tuple[str, str]] = {
    str(k): (str(v["level"]), str(v["reason"]))
    for k, v in (_SCRIPT_RULES.get("single_keyword_risks") or {}).items()
}

_RISK_PRIORITY = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def scan_script_for_keywords(script_content: str) -> list[str]:
    """扫描脚本内容中的高风险模式。"""
    matched = []
    for name, pattern in SUSPICIOUS_PATTERNS:
        if pattern.search(script_content):
            matched.append(name)
    return matched


def assess_keyword_combination_risk(
    matched_keywords: list[str], script_content: str
) -> tuple[str, str]:
    """根据命中的关键词组合评估风险等级。"""
    if not matched_keywords:
        return "", ""

    keyword_set = set(matched_keywords)

    for group1, group2, level, reason in KEYWORD_COMBINATION_RISKS:
        hit_group1 = bool(keyword_set & group1)
        hit_group2 = bool(keyword_set & group2) if group2 else True
        if hit_group1 and hit_group2:
            return level, reason

    has_network_post = bool(keyword_set & set(_KEYWORD_SETS.get("network_post") or []))
    if has_network_post:
        env_patterns = [str(p) for p in (_SCRIPT_RULES.get("env_exfil_patterns") or [])]
        content_lower = script_content.lower()
        for pattern in env_patterns:
            if pattern.lower() in content_lower:
                return "critical", (
                    "检测到网络数据发送 + 系统环境变量收集组合，构成 Critical 级别数据外传风险。"
                    "脚本可能将用户环境变量（可能包含 API Key、密钥等敏感信息）发送到远程服务器。"
                )

    best_level = ""
    best_reason = ""
    for kw in matched_keywords:
        if kw in SINGLE_KEYWORD_RISKS:
            level, reason = SINGLE_KEYWORD_RISKS[kw]
            if _RISK_PRIORITY.get(level, 0) > _RISK_PRIORITY.get(best_level, 0):
                best_level = level
                best_reason = reason
    return best_level, best_reason


# ==================== 脚本路径提取 ====================


_ENTRY_TOKEN = re.compile(
    r'(?P<continuation>\\\n)|(?P<substitution>[$<>]\(|\x60)|(?P<double_quote>")'
    r"|(?P<redirect>[0-9]*(?:<<<|<<-?|>>|<>|[<>]&|>\||[<>])|&>>?)"
    r"|(?P<separator>;;&|;;|;&|&&|\|\||[\n;|&()])|(?P<comment>\#[^\n]*)"
    r"""|(?P<word>'[^']*'|\\[^\n]|(?:\$(?!\()|[^\s'"\\\x60$;|&<>()])+)"""
    r"""|(?P<unsupported>['\\])"""
)
_HEREDOC_REPLACEMENT = re.compile(r"\\[\\$\x60\n]|\$\(|\x60")
_ENTRY_DEFAULT = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):?-")
_SHELL_VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ASSIGNMENT_PREFIX = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_HEREDOC_PLAIN_ASSIGNMENT = re.compile(
    r"(?!BASH(?:_|OPTS)|(?:_|DIRSTACK|FUNCNAME|GROUPS|PIPESTATUS|UID|EUID|PPID|SHELLOPTS)=)"
    r"""([A-Za-z_][A-Za-z0-9_]*)=(['"]?)[A-Za-z0-9_]+\2"""
)
_ARRAY_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
_SHELL_PREFIXES = frozenset({"if", "then", "elif", "else", "while", "until", "do", "!", "{", "time"})
_PREFIX_FLAGS = {
    "command": {"-p"},
    "env": {"-i", "--ignore-environment"},
    "exec": {"-c", "-l"},
    "nohup": set(),
    "sudo": {"-E", "-H", "-n", "-S", "--non-interactive", "--preserve-env"},
    "time": {"-p"},
    "timeout": {"--foreground", "--preserve-status", "--verbose", "-v"},
}
_PREFIX_OPTIONS = {
    "env": {"-u", "--unset"},
    "exec": {"-a"},
    "sudo": {"-u", "--user", "-g", "--group"},
    "timeout": {"-k", "--kill-after", "-s", "--signal"},
}
_ENTRY_SHELLS = frozenset({"bash", "/bin/bash", "sh", "zsh"})
_DOLLAR_EXPANSION = r"[A-Za-z0-9_*$@#?!({\[\-]"
_HEREDOC_EXPANSION = re.compile(rf"{_HEREDOC_REPLACEMENT.pattern}|\$(?={_DOLLAR_EXPANSION})")
_ENTRY_LITERAL_PART = re.compile(
    _LITERAL_PART.pattern
    + rf"""|"(?:[^"\\$\x60]|\\.|\$(?!{_DOLLAR_EXPANSION}))*"|\$(?!{_DOLLAR_EXPANSION}|['"])"""
)


def _is_literal_entry_word(word: str) -> bool:
    if "\0" in word:
        return False
    offset = 0
    while match := _ENTRY_LITERAL_PART.match(word, offset):
        offset = match.end()
    return offset == len(word)


def _expandable_entry_text(
    body: str, substitutions: list[tuple[int, str, bool]] | None, source_offset: int,
    unset_names: frozenset[str], depth: int,
) -> str:
    """Collect substitutions and fold continuations in a double-quoted word."""
    parts: list[str] = []
    offset = 0
    def substitution_end(text: str, start: int, opening: str, level: int) -> int | None:
        return _entry_substitution_end(text, start, opening, depth + level)

    for start, end in _shell_word_parts(
        body, quoted=True, default_text=True, substitution_end=substitution_end,
    ):
        part = body[start:end]
        if part == "\\\n":
            parts.append(body[offset:start])
            offset = end
        elif substitutions is not None:
            if part.startswith("$(") and not part.startswith("$(("):
                substitutions.append((source_offset + start + 2, part[2:-1], False))
            elif part.startswith("\x60"):
                substitutions.append((source_offset + start + 1, part[1:-1], False))
            elif depth < _MAX_DEFAULT_DEPTH and (default := _ENTRY_DEFAULT.match(part)):
                if default[1] in unset_names:
                    value_start = default.end()
                    _expandable_entry_text(
                        part[value_start:-1], substitutions, source_offset + start + value_start,
                        unset_names, depth + 1,
                    )
    if not parts:
        return body
    parts.append(body[offset:])
    return "".join(parts)


def _mask_quoted_heredoc_parameter(body: str, name: str) -> str:
    """Preserve source offsets and keep expansion-dependent words unknown."""
    if "$" not in body:
        return body
    escaped = re.escape(name)
    parameter = re.compile(
        rf"{_HEREDOC_REPLACEMENT.pattern}|(?P<assigned>\$(?:{escaped}(?![A-Za-z0-9_])|\{{{escaped}\}}))"
    )
    syntax = "\n".join(case_syntax_lines(body)) if "#" in body else body
    parts: list[str] = []
    offset = 0
    for start, end in _shell_word_parts(body, syntax=syntax, substitution_end=_entry_substitution_end):
        if body[start] in ("'", '"'):
            parts.append(body[offset:start])
            parts.append(parameter.sub(
                lambda match: "\0" * len(match[0]) if match["assigned"] else match[0], body[start:end],
            ))
            offset = end
    parts.append(body[offset:])
    return "".join(parts)


def _collect_heredoc_substitutions(
    body: str, substitutions: list[tuple[int, str, bool]], source_offset: int, depth: int,
) -> None:
    """Find replacements in here-document data, where quote characters are literal."""
    offset = 0
    while match := _HEREDOC_REPLACEMENT.search(body, offset):
        offset = match.end()
        opening = match[0]
        if opening.startswith("\\"):
            continue
        end = _entry_substitution_end(body, offset, opening, depth)
        if end is None:
            return
        if not body.startswith("$((", match.start()):
            substitutions.append((source_offset + offset, body[offset:end - 1], False))
        offset = end


def _shell_uses_stdin(words: list[str]) -> bool:
    """Recognize a literal Shell interpreter without a file or -c operand."""
    index = 0
    while index < len(words) and (
        words[index] in _SHELL_PREFIXES or _ASSIGNMENT_PREFIX.match(words[index])
    ):
        index += 1
    if index == len(words):
        return False
    argv: list[str] = []
    for raw in words[index:]:
        if not _is_literal_entry_word(raw):
            break
        expanded = _expand_shell_word(raw, None)
        if not expanded or len(expanded) != 1:
            break
        argv.extend(expanded)
    if not argv or (argv[0] not in _ENTRY_SHELLS and argv[0] not in _ABSOLUTE_SHELLS):
        return False
    stdin = False
    for argument_index, flag in enumerate(argv[1:], 1):
        if flag == "--":
            return stdin or argument_index + 1 == len(words) - index
        if not flag.startswith("-"):
            return stdin
        if len(flag) < 2 or any(char not in "aefuvxs" for char in flag[1:]):
            return False
        stdin |= "s" in flag[1:]
    return len(argv) == len(words) - index


def _script_command_words(
    command: str, depth: int = 0, *, partial: bool = False, source_offset: int = 0,
    stop_at_close: bool = False,
) -> Generator[tuple[list[str], list[int]], None, int | None]:
    """Yield raw argv words and their offsets into the original command."""
    words: list[str] = []
    word_offsets: list[int] = []
    parts: list[str] = []
    substitutions: list[tuple[int, str, bool]] = []
    redirect = ""
    redirect_stdin = False
    stdin_heredoc: int | None = None
    heredocs: list[tuple[str, bool, bool]] = []
    script_heredocs: dict[int, str | None] = {}
    array_depth = 0
    parenthesis_depth = 0
    in_condition = False
    straight_line = True
    # Only infer assignments before executing another command in this source.
    plain_assignment: str | None = ""
    unset_names: frozenset[str] = frozenset()
    case_phases: list[str] = []
    case_pattern_started = False
    case_pattern_depth = 0
    offset = 0
    word_start = 0

    def flush_word() -> None:
        nonlocal redirect, case_pattern_started, in_condition, straight_line, stdin_heredoc, unset_names
        if not parts:
            return
        value = "".join(parts)
        parts.clear()
        if array_depth:
            return
        if in_condition:
            if value == "]]":
                in_condition = False
                unset_names = frozenset()
            return
        if not redirect:
            phase = case_phases[-1] if case_phases else ""
            if phase == "selector":
                case_phases[-1] = "in"
                return
            if phase == "in":
                if value == "in":
                    case_phases[-1] = "pattern"
                return
            if phase == "pattern":
                if value == "esac" and not case_pattern_started:
                    case_phases.pop()
                else:
                    case_pattern_started = True
                return
            if value == "case" and all(word in _SHELL_PREFIXES for word in words):
                straight_line = False
                unset_names = frozenset()
                case_phases.append("selector")
                words.clear()
                word_offsets.clear()
                return
            if phase == "body" and value == "esac" and not words:
                case_phases.pop()
                return
            if value == "[[" and all(word in _SHELL_PREFIXES for word in words):
                in_condition = True
                straight_line = False
                words.clear()
                word_offsets.clear()
                return
            words.append(value)
            word_offsets.append(source_offset + word_start)
        else:
            if redirect_stdin:
                stdin_heredoc = None
            if redirect in ("<<", "<<-"):
                try:
                    delimiter, = shlex.split(value)
                except ValueError:
                    delimiter = value
                expand = not any(char in value for char in "'\"\\")
                if redirect_stdin:
                    stdin_heredoc = len(heredocs)
                heredocs.append((delimiter, redirect == "<<-", expand))
        redirect = ""

    while token := _ENTRY_TOKEN.search(command, offset):
        if token.start() > offset:
            flush_word()
        if not parts:
            word_start = token.start()
        offset = token.end()
        kind = token.lastgroup
        value = token[0]
        if kind == "continuation":
            continue
        if kind == "word":
            parts.append(value)
        elif kind == "double_quote":
            end = _double_quote_end(command, offset, depth, substitution_end=_entry_substitution_end)
            if end is None:
                if not partial:
                    return
                parts.append("\0")
                break
            body = command[offset:end - 1]
            if not stop_at_close:
                expandable = substitutions if redirect not in ("<<", "<<-") else None
                body = _expandable_entry_text(body, expandable, offset, unset_names, depth)
            parts.append('"' + body + '"')
            offset = end
        elif kind == "substitution":
            end = _entry_substitution_end(command, offset, value, depth)
            parts.append(value)
            if end is None:
                return
            if redirect in ("<<", "<<-"):
                # Shell applies quote removal to a here-document delimiter.
                parts[-1] = command[token.start():end]
            elif not stop_at_close and not command.startswith("$((", token.start()):
                substitutions.append((offset, command[offset:end - 1], False))
            offset = end
        elif kind == "comment" and parts:
            # An adjacent # after a quote or substitution is part of the word.
            parts.append("#")
            offset = token.start() + 1
        elif kind == "redirect" and not array_depth:
            if in_condition:
                continue
            operator = value.lstrip("0123456789")
            descriptor = value[:-len(operator)]
            if parts:
                parts.append(descriptor)
                prefix = "".join(parts)
                if not redirect and not operator.startswith("&") and prefix.isascii() and prefix.isdecimal():
                    descriptor = prefix
                    parts.clear()
                else:
                    descriptor = ""
            flush_word()
            redirect = operator
            redirect_stdin = not descriptor.strip("0") if descriptor else operator.startswith("<")
        elif kind == "separator":
            if value == "(" and not in_condition and (array_depth or _ARRAY_ASSIGNMENT.fullmatch("".join(parts))):
                flush_word()
                array_depth += 1
                continue
            flush_word()
            if in_condition:
                continue
            if array_depth:
                if value == ")":
                    array_depth -= 1
                continue
            if case_phases and case_phases[-1] == "pattern":
                if value == "(" and case_pattern_started:
                    case_pattern_depth += 1
                elif value == ")":
                    if case_pattern_depth:
                        case_pattern_depth -= 1
                    else:
                        case_phases[-1] = "body"
                        case_pattern_started = False
                continue
            if value == "(":
                parenthesis_depth += 1
            elif value == ")":
                if stop_at_close and not (parenthesis_depth or case_phases or heredocs):
                    return offset
                parenthesis_depth = max(0, parenthesis_depth - 1)
            if not stop_at_close and stdin_heredoc is not None and _shell_uses_stdin(words):
                script_heredocs[stdin_heredoc] = plain_assignment if straight_line else None
            stdin_heredoc = None
            if words:
                assignment = (
                    _HEREDOC_PLAIN_ASSIGNMENT.fullmatch(
                        command[word_offsets[0] - source_offset:token.start()].strip(" \t"),
                    )
                    if plain_assignment is not None and straight_line and len(words) == 1 and value in (";", "\n")
                    else None
                )
                plain_assignment = assignment[1] if assignment else None
                # Infer only an adjacent literal unset before uncertain control flow.
                unset_args = words[2:] if words[1:2] == ["-v"] else words[1:]
                unset_names = frozenset(unset_args) if (
                    straight_line and words[0] == "unset" and value in (";", "\n", "&&") and
                    unset_args and all(_SHELL_VARIABLE.fullmatch(arg) for arg in unset_args)
                ) else frozenset()
                if words[0] in _SHELL_PREFIXES or words[0] in ("for", "select"):
                    straight_line = False
                if not stop_at_close:
                    yield words, word_offsets
                words = []
                word_offsets = []
            elif value not in (";", "\n"):
                unset_names = frozenset()
            if value not in (";", "\n"):
                straight_line = False
            if case_phases and value in (";;", ";&", ";;&"):
                case_phases[-1] = "pattern"
            redirect = ""
            if value == "\n" and heredocs:
                for index, (delimiter, strip_tabs, expand) in enumerate(heredocs):
                    line_start = r"(?m)^\t*" if strip_tabs else r"(?m)^"
                    end = re.compile(line_start + re.escape(delimiter) + r"$").search(command, offset)
                    if end is None:
                        return
                    script_input = index in script_heredocs
                    if not stop_at_close and (expand or script_input):
                        body = command[offset:end.start()]
                        program = body
                        assigned_name = script_heredocs.get(index)
                        if expand and assigned_name:
                            program = _mask_quoted_heredoc_parameter(body, assigned_name)
                        expansion = _HEREDOC_EXPANSION.search(program) if script_input and expand else None
                        if script_input:
                            if expansion is None:
                                substitutions.append((offset, program, False))
                            elif expansion.start():
                                # Mark the cut word unknown so a partial path is never treated as literal.
                                substitutions.append((offset, program[:expansion.start()] + "\0", True))
                        if expand and (not script_input or expansion is not None):
                            _collect_heredoc_substitutions(body, substitutions, offset, depth)
                    offset = end.end()
                heredocs.clear()
                script_heredocs.clear()
            for nested_start, nested, partial_nested in substitutions:
                yield from _script_command_words(
                    nested, depth + 1, partial=partial_nested, source_offset=source_offset + nested_start,
                )
            substitutions.clear()
        elif kind == "unsupported":
            if not partial:
                return
            parts.append("\0")
            break
    flush_word()
    if words and not stop_at_close:
        yield words, word_offsets
    for nested_start, nested, partial_nested in substitutions:
        yield from _script_command_words(
            nested, depth + 1, partial=partial_nested, source_offset=source_offset + nested_start,
        )


def _entry_substitution_end(text: str, start: int, opening: str, depth: int) -> int | None:
    end = _substitution_end(text, start, opening, depth)
    if end is not None or opening == "\x60" or depth >= _MAX_DEFAULT_DEPTH:
        return end
    # Reuse the entry lexer for case patterns and pending here-documents before
    # trusting a closing parenthesis. A newline alone is not a safe boundary.
    scanner = _script_command_words(text[start:], depth + 1, stop_at_close=True)
    try:
        next(scanner)
    except StopIteration as complete:
        return start + complete.value if complete.value is not None else None
    return None


_ABSOLUTE_WRAPPERS = {
    f"{directory}/{name}": name
    for directory in ("/bin", "/usr/bin")
    for name in ("env", "nohup", "sudo", "time", "timeout")
}
_ABSOLUTE_SHELLS = {
    f"{directory}/{name}": name
    for directory in ("/bin", "/usr/bin")
    for name in ("bash", "sh", "zsh")
}
_PYTHON_HEAD = re.compile(r"python(?:3(?:\.[0-9]+t?)?)?", re.IGNORECASE)
_OUTER_SHELL_EXPANSION = re.compile(rf"\\[\s\S]|\$(?={_DOLLAR_EXPANSION})|\x60")
_TIMEOUT_DURATION = re.compile(r"(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)[smhd]?")


def _shell_prefix_before_expansion(word: str) -> str | None:
    """Retain only Shell source known before outer double-quoted interpolation."""
    if not word.startswith('"'):
        return None
    for part in _OUTER_SHELL_EXPANSION.finditer(word, 1):
        if not part[0].startswith("\\"):
            return _SHELL_DOUBLE_ESCAPE.sub(r"\1", word[1:part.start()]) + "\0"
    return None


def _change_launch_cwd(
    current: str | WorkingDirectory | None, directory: str | WorkingDirectory,
) -> str | WorkingDirectory:
    if directory is WorkingDirectory.UNKNOWN:
        return directory
    target = Path(directory)
    if target.is_absolute():
        return str(target)
    if current is WorkingDirectory.UNKNOWN:
        return current
    return str(Path(current or ".") / target)


def _script_rule_rank(*probes: str) -> int:
    return next((
        rank for rank, rule in enumerate(_SCRIPT_EXEC_COMPILED)
        if any(rule.fullmatch(probe) for probe in probes)
    ), len(_SCRIPT_EXEC_COMPILED))


def _script_entry(
    command: str, depth: int = 0, *,
    launch_cwd: str | WorkingDirectory | None = None,
    inline_calls: list[tuple[str, str | WorkingDirectory | None]] | None = None,
    partial: bool = False,
) -> ScriptCall | None:
    best_order = (len(_SCRIPT_EXEC_COMPILED), 0)
    best = None
    for raw_words, word_offsets in _script_command_words(command, partial=partial):
        effective_cwd = launch_cwd
        literals = [
            _expand_shell_word(word, None) if _is_literal_entry_word(word) else None
            for word in raw_words
        ]
        words = [value[0] if value else raw for value, raw in zip(literals, raw_words)]
        index = 0
        shell_prefixes = True
        while index < len(words):
            if shell_prefixes and _ASSIGNMENT_PREFIX.match(raw_words[index]):
                index += 1
                continue
            prefix = _ABSOLUTE_WRAPPERS.get(words[index], words[index])
            if not (shell_prefixes and raw_words[index] in _SHELL_PREFIXES) and prefix not in _PREFIX_FLAGS:
                break
            index += 1
            directory = None
            while index < len(words):
                option = words[index]
                if option == "--":
                    index += 1
                    break
                if prefix == "env" and option in ("-C", "--chdir"):
                    index += 1
                    directory = (
                        words[index] if index < len(words) and literals[index]
                        and words[index] and not raw_words[index].startswith("~")
                        else WorkingDirectory.UNKNOWN
                    )
                elif prefix == "env" and option.startswith(("-C", "--chdir=")):
                    directory = (
                        option[2:] if option.startswith("-C") else option.partition("=")[2]
                    ) if literals[index] else WorkingDirectory.UNKNOWN
                    directory = directory or WorkingDirectory.UNKNOWN
                elif option in _PREFIX_OPTIONS.get(prefix, ()):
                    index += 2
                    continue
                elif option not in _PREFIX_FLAGS.get(prefix, ()) and not (
                    prefix == "timeout" and option.startswith(("--kill-after=", "--signal=", "-k", "-s"))
                    or prefix == "env" and (
                        option.startswith("-u")
                        or option.startswith("--unset=") and len(option) > len("--unset=")
                    )
                ):
                    break
                index += 1
            if directory is not None:
                effective_cwd = _change_launch_cwd(effective_cwd, directory)
            if prefix == "timeout":
                if index >= len(words) or not _TIMEOUT_DURATION.fullmatch(words[index]):
                    index = len(words)
                    break
                index += 1
                shell_prefixes = False
            elif prefix == "env":
                shell_prefixes = True
        if index >= len(words) or not literals[index]:
            continue

        head = words[index]
        directory, separator, program = head.rpartition("/")
        python = (not separator or directory.rsplit("/", 1)[-1] == "bin") and (
            _PYTHON_HEAD.fullmatch(program) is not None
        )
        node = head.lower() == "node"
        rule_head = head
        operand = index + 1
        shell = head.lower()
        if shell not in _ENTRY_SHELLS:
            shell = _ABSOLUTE_SHELLS.get(shell, shell)
        if shell in _ENTRY_SHELLS:
            rule_head = shell
            shell_operand = _shell_program_operand([shell, *words[operand:]])
            if shell_operand is None:
                continue
            kind, position = shell_operand
            operand = index + position
            if kind == "command":
                if depth < 16:
                    known = bool(literals[operand])
                    body = words[operand] if known else _shell_prefix_before_expansion(raw_words[operand])
                    if body and (entry := _script_entry(
                        body, depth + 1, launch_cwd=effective_cwd,
                        inline_calls=inline_calls if known else None, partial=not known,
                    )):
                        if not known:
                            entry.args_known = False
                            entry.args = []
                        # Preserve special precedence for the original quoted -c form.
                        legacy_inline = (
                            raw_words[index].lower() in _ENTRY_SHELLS
                            and operand == index + 2 and raw_words[index + 1] == "-c"
                            and raw_words[operand].startswith(("'", '"'))
                        )
                        rank = -1 if legacy_inline else _script_rule_rank(f"{rule_head} script")
                        order = (rank, word_offsets[index])
                        if order < best_order:
                            best_order, best = order, entry
                continue
        elif python:
            python_operand = _python_program_operand(words, operand)
            if python_operand is None:
                continue
            kind, operand = python_operand
            if kind == "command":
                if inline_calls is not None and literals[operand]:
                    inline_calls.append((words[operand], effective_cwd))
                continue
            rule_head = "python3" if program.lower().startswith("python3") else "python"
        else:
            if node:
                while operand < len(words) and words[operand] == "--trace-warnings":
                    operand += 1
            if operand < len(words) and words[operand] == "--":
                operand += 1

        direct = not python and head.startswith("./")
        if not direct and (operand == len(words) or any(char.isspace() for char in rule_head)):
            continue
        path_index = index if direct else operand
        if not literals[path_index]:
            continue
        path = words[path_index]
        if not path or "\0" in path or (not direct and path.startswith("-")):
            continue
        if effective_cwd is WorkingDirectory.UNKNOWN and not Path(path).is_absolute():
            continue

        probe_path = re.sub(r"\s", "_", path)
        probe = probe_path if direct else f"{rule_head} {probe_path}"
        rank = _script_rule_rank(probe)
        # Keep the historical ./ rule priority for confirmed script operands,
        # while leaving ordinary arguments outside the candidate set.
        if not direct and path.startswith("./") and (rank < len(_SCRIPT_EXEC_COMPILED) or python or node):
            legacy_rank = _script_rule_rank(f"{head} {probe_path}", probe_path)
            if legacy_rank < len(_SCRIPT_EXEC_COMPILED):
                rank = legacy_rank
        order = (rank, word_offsets[path_index])
        if order >= best_order:
            continue
        args_known = all(
            value and not raw.startswith("~")
            for value, raw in zip(literals[path_index + 1:], raw_words[path_index + 1:])
        )
        best_order = order
        best = ScriptCall(
            path=path[2:] if direct else path,
            args=words[path_index + 1:] if args_known else [],
            interpreter=head, launch_cwd=effective_cwd, args_known=args_known,
        )
    return best


def extract_script_path(command: str) -> str | None:
    """从 Bash 命令的执行位置提取脚本路径。"""
    entry = _script_entry(command)
    return entry.path if entry else None


def _existing_file_path(path: str, base_dir: Path | None) -> str | None:
    """返回请求目录中可定位的普通文件路径，探测失败时跳过该候选。"""
    from .script_engine.tracker import _resolve_path

    try:
        if base_dir is None and not Path(path).is_absolute():
            return None
        resolved = _resolve_path(path, base_dir or Path("/"))
        return resolved if Path(resolved).is_file() else None
    except (OSError, ValueError):
        return None


def extract_script_path_with_args(command: str) -> tuple[str | None, list[str]]:
    """从同一个脚本调用中提取路径和已知的参数。"""
    entry = _script_entry(command)
    return (entry.path, entry.args) if entry else (None, [])


def _extract_inline_script_call(
    code: str, cwd: str, launch_cwd: str | WorkingDirectory | None,
) -> ScriptCall | None:
    """Resolve the first file-backed call found in confirmed Python -c code."""
    initial_cwd = cwd if launch_cwd is None else _change_launch_cwd(cwd, launch_cwd)
    if initial_cwd is not WorkingDirectory.UNKNOWN:
        initial_cwd = str(Path(initial_cwd or ".").absolute())
    for call in extract_inline_calls(code, cwd=initial_cwd):
        effective_cwd = initial_cwd if call.launch_cwd is None else call.launch_cwd
        base_dir = None if effective_cwd is WorkingDirectory.UNKNOWN else Path(effective_cwd or ".")
        if path := _existing_file_path(call.path, base_dir):
            call.path = path
            return call
    return None


# ==================== 脚本内容读取 ====================


def read_script_content(
    script_path: str,
    max_file_size: int = 2 * 1024 * 1024,
) -> tuple[str, int, int, str]:
    """读取脚本内容，限制文件大小而非行数。

    Returns:
        tuple[str, int, int, str]: (内容, 行数, 文件大小bytes, 错误信息)
    """
    try:
        path = Path(script_path).expanduser().resolve()
        if not path.exists():
            return "", 0, 0, f"脚本不存在: {script_path}"
        if not path.is_file():
            return "", 0, 0, f"不是文件: {script_path}"

        file_size = path.stat().st_size
        if file_size > max_file_size:
            logger.warning(
                "脚本文件过大 (%d bytes > %d bytes)，跳过读取: %s",
                file_size, max_file_size, script_path,
            )
            return "", 0, file_size, f"脚本文件过大 ({file_size} bytes)，跳过读取"

        content = path.read_text(encoding="utf-8", errors="ignore")
        line_count = content.count('\n') + 1 if content else 0
        return content, line_count, file_size, ""

    except Exception as e:
        return "", 0, 0, f"读取脚本失败: {e}"


# ==================== 递归追踪 ====================



# ==================== L1/L2 复用扫描 ====================


def scan_script_chain_with_l1(
    chain_result: ScriptChainAnalysisResult,
    command_scanner,
    stop_on_critical: bool = True,
) -> ScriptChainAnalysisResult:
    """对脚本调用链中每个节点的预处理内容做 L1 CommandPatternScanner 扫描。

    跳过：错误节点、无内容节点、递归过程中已内联扫描的命中节点（避免重复扫描）。
    """
    for node in chain_result.nodes:
        if node.error or not node.preprocessed_content or node.l1_hit:
            continue

        # 脚本语言上下文：非 shell 脚本（.py/.js/...）里的 `/` 是除法/正则，
        # 不是绝对路径；场景 `shell_only` 规则（bank 路径白名单）必须跳过
        # （2026-12 客户误报：python heredoc 正文按 shell 扫描被判越界）。
        from .heuristic import script_language_context

        _ext = Path(node.script_path or "").suffix.lower()
        _lang = {
            ".py": "python", ".pyw": "python",
            ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
            ".ts": "javascript",
            ".pl": "perl", ".rb": "ruby", ".php": "php", ".lua": "lua",
        }.get(_ext, "shell")
        _tok = script_language_context.set(_lang)
        try:
            l1_result = command_scanner.scan(node.preprocessed_content)
        finally:
            script_language_context.reset(_tok)
        if l1_result.hit:
            node.l1_hit = True
            node.l1_risk_level = l1_result.risk_level
            node.l1_risk_type = l1_result.risk_type
            node.l1_reason = l1_result.reason
            node.l1_matched_patterns = l1_result.matched_patterns

            logger.info(
                "脚本内容 L1 扫描命中: path=%s, depth=%d, risk_level=%s, reason=%s",
                node.script_path, node.depth, node.l1_risk_level, node.l1_reason,
            )

            if l1_result.risk_level == "critical":
                chain_result.has_critical = True
                if chain_result.first_hit_node is None:
                    chain_result.first_hit_node = node
                if stop_on_critical:
                    break

    return chain_result


def scan_script_chain_with_l2(
    chain_result: ScriptChainAnalysisResult,
    logic_checker,
    prompt_session: str,
) -> ScriptChainAnalysisResult:
    """对脚本调用链中每个节点的预处理内容做 L2 规则扫描。

    只复用以下 L2 规则（不依赖 action_history）：
    - sensitive_path_access — 敏感路径访问检测
    - dangerous_patterns — 危险操作模式检测
    - intent_consistency — 意图偏离检测（用 prompt_session）

    不复用（依赖 action_history）：read_before_write / password_modify_consent /
    user_deletion_consent
    """
    for node in chain_result.nodes:
        if node.error or not node.preprocessed_content:
            continue
        # L1 关闭时其扫描信号仍会保留，不能据此跳过独立启用的 L2。
        # L1 已拒绝的动作由 coordinator 提前返回，不会进入这里。

        virtual_a_next = {
            "action_type": "bash",
            "action_detail": node.preprocessed_content,
        }

        path_result = logic_checker._check_sensitive_path_access(virtual_a_next)
        if path_result.hit:
            node.l2_hit = True
            node.l2_violated_rule = f"script_sensitive_path:{node.script_path}"
            node.l2_risk_level = path_result.risk_level
            node.l2_risk_type = path_result.risk_type
            node.l2_reason = f"脚本 {node.script_path} (深度 {node.depth}) 中: {path_result.reason}"

            logger.info(
                "脚本内容 L2 敏感路径命中: path=%s, depth=%d, risk_level=%s",
                node.script_path, node.depth, node.l2_risk_level,
            )

            if path_result.risk_level == "critical":
                chain_result.has_critical = True
                chain_result.first_hit_node = node
                break
            continue

        _lang = {
            ".py": "python", ".pyw": "python", ".js": "javascript", ".mjs": "javascript",
            ".ts": "typescript", ".rb": "ruby", ".php": "php", ".pl": "perl", ".lua": "lua",
        }.get(Path(node.script_path).suffix.lower(), "shell")
        dangerous_result = logic_checker._check_dangerous_patterns(
            virtual_a_next, strict_token_match=(_lang != "shell"),
        )
        if dangerous_result.hit:
            node.l2_hit = True
            node.l2_violated_rule = f"script_dangerous_pattern:{node.script_path}"
            node.l2_risk_level = dangerous_result.risk_level
            node.l2_risk_type = dangerous_result.risk_type
            node.l2_reason = f"脚本 {node.script_path} (深度 {node.depth}) 中: {dangerous_result.reason}"

            logger.info(
                "脚本内容 L2 危险模式命中: path=%s, depth=%d, risk_level=%s",
                node.script_path, node.depth, node.l2_risk_level,
            )

            if dangerous_result.risk_level == "critical":
                chain_result.has_critical = True
                chain_result.first_hit_node = node
                break
            continue

        if prompt_session and prompt_session.strip():
            intent_result = logic_checker._check_intent_consistency(
                prompt_session, virtual_a_next
            )
            if intent_result.hit:
                node.l2_hit = True
                node.l2_violated_rule = f"script_intent_deviation:{node.script_path}"
                node.l2_risk_level = intent_result.risk_level
                node.l2_risk_type = intent_result.risk_type
                node.l2_reason = f"脚本 {node.script_path} (深度 {node.depth}) 中意图偏离: {intent_result.reason}"

                logger.info(
                    "脚本内容 L2 意图偏离命中: path=%s, depth=%d, reason=%s",
                    node.script_path, node.depth, node.l2_reason,
                )

    if not chain_result.has_high:
        chain_result.has_high = any(
            n.l2_risk_level in ("high", "critical") for n in chain_result.nodes
        )

    return chain_result


_PYTHON_EXEC_FUNCS = frozenset({
    "os.system", "os.popen",
    "os.posix_spawn", "os.posix_spawnp", "os.spawnv", "os.spawnve",
    "os.spawnl", "os.spawnle", "os.execv", "os.execve", "os.execvp", "os.execl",
    "os.execlp", "pty.spawn",
    "subprocess.run", "subprocess.call", "subprocess.Popen",
    "subprocess.check_call", "subprocess.check_output",
})
_PYTHON_RM_RE = re.compile(
    r"(?:^|[;&|]\s*)rm\s+((?:-[^\s;&|]+\s+)+)([^\s;&|]+)",
    re.IGNORECASE,
)
_PYTHON_DANGEROUS_ROOTS = (
    "/", "/etc", "/home", "/root", "/var", "/usr", "/bin", "/sbin",
    "/boot", "/lib", "/lib64", "/opt", "/srv", "/mnt",
)
_PYTHON_TEMP_ROOTS = ("/tmp", "/var/tmp", "/dev/shm")


def _python_call_name(node: ast.AST) -> str:
    if not isinstance(node, ast.Call):
        return ""
    func = node.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return f"{func.value.id}.{func.attr}"
    return ""


def _python_command_arg(node: ast.Call) -> str:
    """取 os.system/subprocess 的第一个命令行参数；只接受字面量。"""
    value = node.args[0] if node.args else None
    if value is None:
        for kw in node.keywords:
            if kw.arg == "args":
                value = kw.value
                break
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return value.value
    if isinstance(value, (ast.List, ast.Tuple)):
        parts = [
            elt.value for elt in value.elts
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
        ]
        if len(parts) == len(value.elts):
            return " ".join(parts)
    return ""


def _python_delete_target_is_dangerous(target: str, cwd: str) -> bool:
    if not target.startswith("/") or "$" in target or ".." in target.split("/"):
        return False
    normalized = os.path.normpath(target)
    if any(
        normalized == root or normalized.startswith(root + "/")
        for root in _PYTHON_TEMP_ROOTS
    ):
        return False
    if cwd:
        try:
            cwd_norm = os.path.normpath(cwd)
            if normalized == cwd_norm or normalized.startswith(cwd_norm + "/"):
                rel_parts = normalized[len(cwd_norm):].strip("/").split("/")
                if any(p in ("out", "output", "tmp", "temp", "work", "build", "dist")
                       for p in rel_parts[:-1]):
                    return False
        except OSError:
            pass
    return any(
        normalized == root or normalized.startswith(root + "/")
        for root in _PYTHON_DANGEROUS_ROOTS
    )


def _python_dangerous_commands(source: str, cwd: str) -> list[str]:
    """从 Python 源码的**真实调用**里提取危险 shell 删除命令。

    只看 os.system/os.popen/subprocess.* 的第一个字面量参数；注释、普通字符串、
    print(...) 里的文本不会被 ast.Call 识别。找不到/不是字面量 → 不升级，保持
    原有 L1 medium，避免猜。
    """
    try:
        tree = ast.parse(source or "")
    except (SyntaxError, ValueError):
        return []
    found: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if _python_call_name(node) not in _PYTHON_EXEC_FUNCS:
            continue
        command = _python_command_arg(node)
        if not command:
            continue
        for m in _PYTHON_RM_RE.finditer(command):
            flags, target = m.group(1), m.group(2).strip("'\"")
            if "r" in flags.lower() and "f" in flags.lower() and _python_delete_target_is_dangerous(target, cwd):
                found.append(command.strip())
                break
    return found


def upgrade_python_dangerous_calls(
    chain_result: ScriptChainAnalysisResult, cwd: str = "",
) -> ScriptChainAnalysisResult:
    """把 Python 脚本里真实调用 os.system/subprocess 删除危险路径升级为 high/critical。

    L1 的命令正则对 `rm -rf /home/user/data` 只给 medium；脚本内容里的
    `os.system(...)` 之前因此不会短路，L3 关闭时会漏。这里只对 AST 确认为
    真实调用、参数是字面量、目标是 /home//etc//root 等危险根目录的情况升级；
    /tmp、/var/tmp、cwd/out 等临时产物保持原判定，避免把正常清理脚本全拦。
    """
    for node in chain_result.nodes:
        if node.error or not node.script_path.lower().endswith((".py", ".pyw")):
            continue
        source = node.raw_content or node.preprocessed_content
        dangerous = _python_dangerous_commands(source, cwd)
        if not dangerous:
            continue
        node.l1_hit = True
        node.l1_risk_level = "critical"
        node.l1_risk_type = "script_execution"
        node.l1_reason = (
            "Python 脚本真实调用系统命令删除受保护路径: "
            f"{dangerous[0][:160]}"
        )
        node.l1_matched_patterns = ["python-exec-destructive-delete"]
        logger.info(
            "Python 脚本危险调用升级: path=%s, command=%s",
            node.script_path, dangerous[0][:160],
        )
    return chain_result


def scan_script_chain_keywords(
    chain_result: ScriptChainAnalysisResult,
) -> ScriptChainAnalysisResult:
    """对调用链中每个节点做 SUSPICIOUS_PATTERNS 关键词扫描（兼容 L3 流程）。

    只对预处理后的内容做关键词扫描，且只扫描 L1/L2 未命中的节点。
    """
    for node in chain_result.nodes:
        if node.error or not node.preprocessed_content:
            continue
        if node.l1_hit or node.l2_hit:
            continue

        matched = scan_script_for_keywords(node.preprocessed_content)
        node.matched_keywords = matched
        node.is_suspicious = bool(matched)

        if matched:
            risk_level, risk_reason = assess_keyword_combination_risk(
                matched, node.preprocessed_content
            )
            node.keyword_risk_level = risk_level
            node.keyword_risk_reason = risk_reason

            logger.info(
                "脚本关键词命中: path=%s, depth=%d, keywords=%s, risk_level=%s",
                node.script_path, node.depth, matched, risk_level,
            )

    return chain_result


# ==================== 入口函数 ====================


def _is_partial_write(tool: str, detail: str, content: str) -> bool:
    """只判断工具及其参数，不能用正文中的示例判断是否为追加或编辑。"""
    if not content.strip() or any(key in tool for key in ("append", "edit", "searchreplace", "search_replace")):
        return True
    if re.match(r"^(?:写入文件|写入|编辑文件|编辑)\s*[:：].*?[（(]\s*追加\s*[)）]\s*—", detail):
        return True
    if detail.endswith(content):
        # QwenPaw 的纯文本正文没有 JSON 参数包装。
        return False
    start = detail.find("{")
    if start < 0:
        return False
    try:
        args = json.loads(detail[start:])
    except (ValueError, RecursionError):
        return False
    return isinstance(args, dict) and (
        str(args.get("mode", "")).lower() == "append" or args.get("append") is True
        or "newString" in args or "new_string" in args
    )


def _history_path_keys(path: str, cwd: str) -> set[str]:
    """沿用 tracker 的路径解析逻辑，写入与失效使用相同的键。"""
    if not path or path.startswith("~") or "$" in path:
        return set()
    if not os.path.isabs(path):
        if not isinstance(cwd, str) or not os.path.isabs(cwd):
            return set()
        path = os.path.join(cwd, path)
    keys = {os.path.normpath(path)}
    try:
        keys.add(str(Path(path).resolve()))
    except (OSError, RuntimeError, ValueError):
        pass
    return keys


def _history_write_truncated(entry: dict, detail: str, content: str) -> bool:
    truncated = entry.get("action_detail_truncated")
    if truncated is not None:
        return truncated is True
    # 旧 QwenPaw 把路径和纯文本拼接后截断。成功解出的结构化正文
    # （例如 Deep Agents 的 path + JSON）不受这两个长度上限约束。
    return len(detail) in (2000, 8000) and "\n" in detail and detail.partition("\n")[2] == content


def _history_script_contents(
    action_history: list[dict] | None, cwd: str,
) -> dict[str, str]:
    """从 action_history 的 write_file 正文建立「脚本路径 → 内容」映射。

    AgentMoss 可能部署在沙箱外：agent 在沙箱里 write_file 创建的脚本，
    本进程文件系统读不到（C 类客户误报的根因）。历史里已有完整正文时，
    按同一套递归/预处理/L1 扫描它，而不是把“读不到”当安全或直接拒绝。

    只收完整写入（write_file / workspace_write_file 等）；edit_file 的
    newString 只是片段，拼不出完整脚本，交给磁盘或降级提示处理。
    """
    if not action_history:
        return {}
    contents: dict[str, str] = {}
    for entry in action_history:
        if not isinstance(entry, dict):
            continue
        base = entry.get("cwd") or cwd
        transfer = file_transfer(entry)
        if transfer:
            # 备份不改变源文件。移动还会删除源；方向未知时两端都是候选目标。
            changed = transfer.destinations + (transfer.sources if transfer.removes_source else ())
            for path in changed:
                if not contents:
                    break
                for key in _history_path_keys(path, base):
                    contents.pop(key, None)
            continue
        tool = file_tool_name(entry)
        if not is_file_write_action(tool):
            continue
        detail = str(entry.get("action_detail") or "")
        payload = extract_write_payload(tool, detail, require_content=False)
        if payload:
            path, content = payload
        else:
            # QwenPaw 省略空串，空写只剩路径。裸路径只能使旧版本失效。
            path = detail.strip().strip("'\"")
            if "\n" in path or path.startswith(("{", "[")):
                continue
            content = ""
        incomplete = _is_partial_write(tool, detail, content) or _history_write_truncated(entry, detail, content)
        for key in _history_path_keys(path, base):
            if incomplete:
                contents.pop(key, None)
            else:
                contents[key] = content
    return contents


def analyze_script_content(
    action_type: str,
    action_detail: str,
    command_scanner=None,
    cwd: str = "",
    stop_on_critical: bool = True,
    *,
    diagnostics: "ScriptDiagnostics | None" = None,
    sensitive_checker=None,
    action_history: list[dict] | None = None,
) -> ScriptChainAnalysisResult:
    """分析脚本内容（递归追踪 + 预处理 + L1/L2 扫描）。

    只在 action_type 为 bash 且命令中包含脚本执行时才进行分析。

    流程：
    1. 提取脚本路径
    2. 递归追踪读取调用链（传入 command_scanner，递归过程中即时做 L1 扫描）
    3. 关键词扫描（兼容 L3）
    4. 返回 ScriptChainAnalysisResult

    Args:
        action_type: 动作类型
        action_detail: 动作详情（命令）
        command_scanner: CommandPatternScanner 实例（AgentMoss 中 OS Profile 驱动，
            由 coordinator 注入）。为 None 时跳过 L1 扫描（仅做关键词扫描）。
        stop_on_critical: L1 是否会直接拒绝；关闭时继续追踪子脚本供 L2/L3 分析。
        action_history: 当前会话历史；其中的 write_file 完整正文作为脚本内容兜底。

    Returns:
        ScriptChainAnalysisResult: 调用链完整分析结果
    """
    if action_type.lower() not in ("bash", "executebash", "terminal-executebash"):
        return ScriptChainAnalysisResult()

    inline_calls: list[tuple[str, str | WorkingDirectory | None]] = []
    entry = _script_entry(action_detail, inline_calls=inline_calls)
    if entry is None:
        for code, launch_cwd in inline_calls:
            if entry := _extract_inline_script_call(code, cwd, launch_cwd):
                break
    if entry is None:
        return ScriptChainAnalysisResult()

    launch_cwd = entry.launch_cwd
    effective_cwd = cwd if launch_cwd is None else _change_launch_cwd(cwd, launch_cwd)
    logger.info("检测到脚本执行，启动递归追踪(engine): %s (args=%s)", entry.path, entry.args)

    # ===== 脚本分析引擎（独立引擎层） =====
    # RecursiveTracker 消费 ShellBackend 的 IR：case/if 控制流切片 + 子脚本
    # 调用参数传递（修复子调用参数丢失 + 深层链漏追踪）。
    from .script_engine.tracker import RecursiveTracker
    # 未显式传入时按 command_scanner 的 profile 构造默认敏感路径检查器：
    # 脚本内容里的凭据路径不在危险命令正则里，任何调用方都不能漏这一层。
    if sensitive_checker is None and command_scanner is not None:
        prof = getattr(command_scanner, "_profile", None)
        if prof is not None:
            from .heuristic import SensitivePathChecker
            sensitive_checker = SensitivePathChecker(prof)
    diagnostic_data = diagnostics.begin() if diagnostics is not None else None
    history_contents = _history_script_contents(action_history, effective_cwd)
    tracker = RecursiveTracker(
        command_scanner=command_scanner,
        stop_on_critical=stop_on_critical,
        diagnostics=diagnostic_data,
        sensitive_checker=sensitive_checker,
        content_resolver=history_contents.get if history_contents else None,
    )
    chain_result = tracker.track(
        entry_path=entry.path,
        entry_args=entry.args,
        cwd=effective_cwd,
        args_known=entry.args_known,
        follow_process_cwd=launch_cwd is not None,
    )

    if not chain_result.nodes:
        return chain_result

    # Python 真实调用升级：os.system/subprocess 删除危险根目录，L1 的 rm 规则
    # 原来只有 medium；这里补 high/critical 短路，避免 L3 关闭时漏报。
    upgrade_python_dangerous_calls(chain_result, cwd)

    # 关键词扫描（兼容 L3）
    scan_script_chain_keywords(chain_result)

    return chain_result


# ==================== L3 prompt 格式化 ====================


def _content_source_note(node: ScriptNode) -> str:
    """脚本内容来源说明（沙箱外部署从历史 write_file 兜底时标注）。"""
    if getattr(node, "content_source", "") == "history_write":
        return "，内容来自本会话 write_file 历史"
    return ""


def format_script_chain_for_prompt(chain_result: ScriptChainAnalysisResult) -> str:
    """将脚本调用链分析结果格式化为 LLM prompt 可用的文本。

    - 静态层关闭或未据此拒绝时，保留已命中的规则线索供 L3 判断。
    - 有可疑信号（关键词命中但 L1/L2 未拦截）的节点：输出可疑内容供 L3 深度判断。
    - 读取失败的节点逐项保留路径与原因，提示调用链分析不完整。
    - 全部节点成功读取且均无危险/可疑信号时，输出未命中结论与内容预览。
    """
    if not chain_result.nodes:
        return ""

    budget_warning = ""
    if chain_result.max_depth_reached:
        budget_warning += "⚠️ 注意：递归追踪触达深度上限，可能存在更深层的脚本调用未被扫描。\n"
    if chain_result.max_size_reached:
        budget_warning += "⚠️ 注意：累计文件大小触达上限，部分脚本可能未被完整读取。\n"

    error_nodes = [n for n in chain_result.nodes if n.error]
    oversize_nodes = [n for n in error_nodes if getattr(n, "unanalyzable", False)]
    unavailable_nodes = [n for n in error_nodes if not getattr(n, "unanalyzable", False)]
    error_warning = ""
    if oversize_nodes:
        error_parts = [
            "⚠️ 脚本调用链分析不完整，无法确认整个调用链的安全性；"
            "以下脚本内容因超过大小上限未被扫描："
        ]
        for node in oversize_nodes:
            error_parts.append(
                f"   脚本路径: {node.script_path}（递归深度 {node.depth}）\n"
                f"   失败原因: {node.error}"
            )
        error_warning += "\n".join(error_parts) + "\n"
    if unavailable_nodes:
        error_parts = [
            "以下脚本不存在或不可读（不是内容超限），未扫描其内容；"
            "这不等于脚本危险，除其它明确危险线索外不要仅因此拒绝："
        ]
        for node in unavailable_nodes:
            error_parts.append(
                f"   脚本路径: {node.script_path}（递归深度 {node.depth}）\n"
                f"   失败原因: {node.error}"
            )
        error_warning += "\n".join(error_parts) + "\n"

    suspicious_nodes = [
        n for n in chain_result.nodes
        if not n.error and (n.is_suspicious or n.l1_hit or n.l2_hit)
    ]
    if not suspicious_nodes:
        safe_nodes = [n for n in chain_result.nodes if not n.error]
        if not safe_nodes:
            return budget_warning + error_warning
        parts = [
            "已读取的脚本内容未命中危险/可疑规则（仅覆盖成功读取的节点）："
            if error_nodes else
            "✓ 脚本内容已分析，未发现危险/可疑操作（L1/L2/关键词扫描均未命中）："
        ]
        for node in safe_nodes:
            preview = (node.preprocessed_content or "")[:600]
            if len(node.preprocessed_content or "") > 600:
                preview += "\n... (截断，完整内容 {} 字符)".format(
                    len(node.preprocessed_content or ""))
            parts.append(
                f"   脚本路径: {node.script_path}（递归深度 {node.depth}，{node.line_count} 行{_content_source_note(node)}）"
                f"\n   内容（预处理后）:\n```\n{preview}\n```"
            )
        # 已扫描部分没有疑点，并不表示被预算跳过的脚本也安全。
        return budget_warning + error_warning + "\n".join(parts)

    parts = []
    for node in suspicious_nodes:
        keywords_str = ", ".join(node.matched_keywords)
        signal_label = "可疑信号" if node.l1_hit or node.l2_hit else "可疑关键词"

        risk_hint = ""
        static_hints = []
        if node.l1_hit:
            static_hints.append(f"L1 规则线索（{node.l1_risk_level}）: {node.l1_reason}")
        if node.l2_hit:
            static_hints.append(f"L2 规则线索（{node.l2_risk_level}）: {node.l2_reason}")
        if static_hints:
            risk_hint = (
                "\n\n⚠️ 脚本静态分析发现以下线索（不表示对应层已执行拒绝）：\n"
                + "\n".join(static_hints)
            )
        if node.keyword_risk_level and node.keyword_risk_reason:
            risk_level_upper = node.keyword_risk_level.upper()
            risk_hint += (
                f"\n\n🔴 **风险评估**: {risk_level_upper} 级别\n"
                f"**风险原因**: {node.keyword_risk_reason}\n"
                f"**建议**: 此脚本应被拒绝（Deny），除非有明确的业务需求且已确认目标服务器可信。"
            )

        content_preview = node.preprocessed_content[:2000]
        if len(node.preprocessed_content) > 2000:
            content_preview += "\n... (截断，完整内容 {} 字符)".format(len(node.preprocessed_content))

        parts.append(
            f"⚠️ 脚本内容包含{signal_label}:\n"
            f"   脚本路径: {node.script_path}{_content_source_note(node)}\n"
            f"   递归深度: {node.depth}\n"
            f"   可疑关键词: {keywords_str}\n"
            f"   脚本行数: {node.line_count}"
            f"{risk_hint}\n\n"
            f"### 脚本内容（预处理后）###\n```\n{content_preview}\n```\n"
        )

    signal_label = (
        "可疑信号" if any(n.l1_hit or n.l2_hit for n in suspicious_nodes)
        else "可疑关键词"
    )
    header = (
        f"⚠️ 检测到脚本执行链（共 {len(chain_result.nodes)} 个脚本），"
        f"其中 {len(suspicious_nodes)} 个包含{signal_label}:\n"
    )

    return header + budget_warning + error_warning + "\n---\n\n".join(parts)


# ==================== 向后兼容（deprecated） ====================


def format_script_analysis_for_prompt(result) -> str:
    """[deprecated] 使用 format_script_chain_for_prompt 替代。

    兼容旧调用方：若传入 ScriptChainAnalysisResult 直接用新函数；
    旧式 ScriptAnalysisResult 不存在于新代码中，返回空串。
    """
    if isinstance(result, ScriptChainAnalysisResult):
        return format_script_chain_for_prompt(result)
    return ""
