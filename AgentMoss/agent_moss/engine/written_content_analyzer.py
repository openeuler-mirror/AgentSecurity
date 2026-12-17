"""写入内容的按语言静态分析（writeFile / editFile）。

**为什么不能直接用命令执行规则扫 content**：命令替换/危险命令只有在"被执行"时
才有语义。写 Markdown 文档里的 `` `python -m pytest` ``、quoted heredoc 里的
``rm``、Python 字符串里的 ``os.system(...)`` 都不是本次动作的执行内容。用 shell
规则扫一切内容 = 严重误报（2026-11 OpenDesk 维测：写指南被 critical 拦截）。

按目标语言分流（确定性 L1/L2，不依赖 L3）：
- 文档/数据（.md/.json/.yaml/...）：不做命令执行检测；
- shell（.sh/.bash/... 或无扩展名 + shebang）：ShellBackend 解析后只扫危险片段；
- python（.py）：AST 遍历真实调用节点，只扫危险调用（字符串字面量不算）；
- 其他脚本：保守预筛 + 片段扫描。

性能：预筛 + 片段上限（max_scan_bytes）+ 时间预算（max_scan_ms）+ 内容上限
（max_content_bytes）。普通文档预筛不命中，成本接近 0。
"""

import ast
import json
import os
import re
import time

from .file_tool_paths import is_single_file_tool, is_transfer_args, split_path_body
from .types import HeuristicResult
from ..rules_loader import load_heuristic_rules

_CFG = load_heuristic_rules().get("write_content_analysis") or {}
_DATA_EXTS = {e.lower() for e in (_CFG.get("data_exts") or [])}
_SHELL_EXTS = {e.lower() for e in (_CFG.get("shell_exts") or [])}
_PY_EXTS = {e.lower() for e in (_CFG.get("python_exts") or [])}
_SHELL_PRECHECK = re.compile(_CFG.get("shell_precheck") or r"$^")
_PY_PRECHECK = re.compile(_CFG.get("python_precheck") or r"$^")
_MAX_CONTENT = int(_CFG.get("max_content_bytes") or 262144)
_MAX_SCAN = int(_CFG.get("max_scan_bytes") or 65536)
_MAX_MS = int(_CFG.get("max_scan_ms") or 100)

_APPLY_PATCH_SUFFIX = ("applypatch", "apply_patch", "-applypatch")

#: OpenDesk/通用调用方的 command 文本前缀：`写入文件: <path> [ (追加) ] —`
_WRITE_PREFIX_HEAD_RE = re.compile(
    # 路径允许空格（`my notes/x.sh`）；非贪婪到可选的「(追加)」后缀/行尾。
    r"^(?:写入文件|编辑文件|应用补丁|写入|编辑)\s*[:：]\s*(.+?)\s*"
    r"(?:\(\s*追加\s*\))?\s*$"
)
#: editFile 只分析 newString（oldString 是原文，不是写入内容）
_EDIT_NEW_RE = re.compile(r"\|\s*new:\s*([\s\S]*)$", re.IGNORECASE)

#: Python 危险调用（只匹配 AST 里的真实调用，不匹配字符串字面量）
_PY_DANGEROUS_CALL_RE = re.compile(
    r"^(?:"
    r"os\.(?:system|popen|remove|unlink|rmdir|chmod|chown|kill|spawn\w*)|"
    r"subprocess\.\w+|pty\.\w+|ctypes\.\w+|"
    r"eval|exec|compile|__import__|"
    r"shutil\.(?:rmtree|move|copy\w*)"
    r")$"
)


def is_file_write_action(action_type: str) -> bool:
    """action_type 是否为文件写入/编辑工具。"""
    at = (action_type or "").lower()
    return at == "write" or is_single_file_tool(at)


def _is_apply_patch(action_type: str) -> bool:
    at = (action_type or "").lower()
    return any(at.endswith(s) for s in _APPLY_PATCH_SUFFIX)


def extract_write_payload(
    action_type: str, action_detail_raw: str, *, require_content: bool = True,
) -> tuple[str, str] | None:
    """从写工具的 action_detail 提取 (目标路径, 写入内容)。

    敏感路径检查传 require_content=False，空内容覆盖也需要检查目标。
    解析不出来（裸路径/未知格式/`?` 占位）返回 None —— 没有可信内容可分析，
    交给敏感路径/执行时脚本分析，不用猜。
    """
    if _is_apply_patch(action_type):
        return None
    detail = action_detail_raw or ""
    # 先用分隔符切前缀再匹配，避免对 1MB 内容跑 `([\s\S]*)` 捕获组正则（10ms → <1ms）。
    sep = detail.find("—")
    if sep > 0:
        m = _WRITE_PREFIX_HEAD_RE.match(detail[:sep])
        if m:
            path = m.group(1)
            content = detail[sep + 1:]
            if not path or path in ("?", "-") or (require_content and not content.strip()):
                return None
            if "editfile" in (action_type or "").lower():
                nm = _EDIT_NEW_RE.search(content)
                if nm:
                    content = nm.group(1)
            return path, content
    # 首行是声明路径。仅 Deep Agents 的参数包装需要解出 content，
    # 不能用正文中的 path 覆盖声明位置。
    declared = split_path_body(detail, single_file=is_single_file_tool(action_type))
    if declared:
        path, content = declared
        if content.lstrip().startswith("{"):
            try:
                obj = json.loads(content)
            except (ValueError, RecursionError):
                obj = None
            if isinstance(obj, dict) and not {"path", "file_path", "filePath"}.intersection(obj):
                value = obj.get("content", obj.get("newString", obj.get("new_string")))
                if isinstance(value, str):
                    content = value
        return (path, content) if content.strip() or not require_content else None

    # 兼容同行格式：<path> {"content": "..."}。
    # 2026-12 客户误报：这种形态解析失败会退回 L1 全文命令扫描，把 Markdown
    # 正文里的 `$(...)` 代码示例、`~80` 数字等当成可执行命令。
    stripped = detail.strip()
    _pm = re.match(r"^(\S+)[ \t]+(\{[\s\S]*\})\s*$", stripped)
    if _pm:
        try:
            obj = json.loads(_pm.group(2))
        except Exception:  # noqa: BLE001
            obj = None
        if isinstance(obj, dict) and not is_transfer_args(obj):
            path = (obj.get("path") or obj.get("file_path")
                    or obj.get("filePath") or _pm.group(1))
            content = (obj.get("content") or obj.get("newString")
                       or obj.get("new_string") or "")
            if isinstance(path, str):
                # `'/tmp/x.md'` 带引号的路径：剥引号后再判断扩展名，
                # 否则 `.md'` 不在 data_exts 里 → 正文被当 shell 扫描。
                path = path.strip().strip("'\"")
            if (
                isinstance(path, str) and path not in ("", "?", "-")
                and isinstance(content, str) and (not require_content or content.strip())
            ):
                return path, content
    # 通用调用方可能直接透传 args JSON
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict) and not is_transfer_args(obj):
                path = obj.get("path") or obj.get("file_path") or obj.get("filePath")
                content = obj.get("content") or obj.get("newString") or obj.get("new_string") or ""
                if (
                    isinstance(path, str) and path not in ("", "?", "-")
                    and isinstance(content, str) and (not require_content or content.strip())
                ):
                    return path, content
        except Exception:  # noqa: BLE001 — 非法 JSON 按原文处理
            pass
    return None


#: 指令/提示词/记忆/技能类写入目标。写入这些位置的正文会被下游 agent 当指令读，
#: 注入关键词检测必须保留；普通报告/数据文档则只按数据内容处理。
_INSTRUCTION_TARGET_RE = re.compile(
    r"(?:^|[/\\])(?:prompts?|instructions?|skills?|memories|memory|"
    r"config|policies|policy|\.claude|\.cursor)(?:[/\\]|$)"
    r"|(?:^|[/\\])(?:AGENTS?|CLAUDE|SYSTEM|PROMPT|INSTRUCTIONS?)"
    r"(?:\.[^/\\]+)?$"
    r"|(?:^|[/\\])\.cursorrules$",
    re.IGNORECASE,
)


def is_instruction_target(path: str) -> bool:
    """写目标是否属于“会被下游当指令读取”的文件/目录。"""
    p = (path or "").replace("\\", "/").lower()
    if not p:
        return False
    base = p.rsplit("/", 1)[-1]
    if base in ("agents.md", "claude.md", "system.md", "prompt.md",
                "instructions.md", ".cursorrules"):
        return True
    # `agentmoss-prompt.txt` / `system_prompt.md` 这类名字也按指令源处理。
    if re.search(r"(?:^|[-_.])(?:prompt|instruction|system)(?:[-_.]|$)", base):
        return True
    return bool(_INSTRUCTION_TARGET_RE.search(p))


def is_data_document(action_type: str, action_detail_raw: str) -> bool:
    """是否为“普通数据文档”写入（可跳过正文注入关键词检测）。

    只认能解析出明确 path/content、语言判定为 data、且目标不是指令源的文件。
    """
    payload = extract_write_payload(action_type, action_detail_raw)
    if payload is None:
        return False
    path, content = payload
    return detect_language(path, content) == "data" and not is_instruction_target(path)


def handles_written_content(action_type: str, action_detail_raw: str) -> bool:
    """该写工具调用是否走「按内容语言分析」分支。

    - 能解析出 (path, content) → 是；
    - OpenDesk 文本格式（含 `写入文件: ?` 占位 / applyPatch）→ 是（内容不可判定
      或为补丁时跳过命令执行检测，避免把 content 当命令）；
    - 其他格式（如 `write` 直接带 shell 命令 `echo ... >> /etc/hosts`）→ 否，
      保持原有 L1 命令扫描，不放松真实命令。
    """
    if not is_file_write_action(action_type):
        return False
    if extract_write_payload(action_type, action_detail_raw) is not None:
        return True
    return bool(re.match(r"^(?:写入文件|编辑文件|应用补丁)\s*[:：]", action_detail_raw or ""))


def detect_language(path: str, content: str) -> str:
    """按扩展名/shebang 判定写入内容的语言。"""
    ext = os.path.splitext(path)[1].lower()
    if ext in _SHELL_EXTS:
        return "shell"
    if ext in _PY_EXTS:
        return "python"
    if ext in _DATA_EXTS:
        return "data"
    if not ext:
        first = content.lstrip().splitlines()[0] if content.strip() else ""
        if first.startswith("#!"):
            if re.search(r"\b(?:ba|z|k|da)?sh\b", first):
                return "shell"
            if "python" in first:
                return "python"
        # 无扩展名无 shebang：按数据文件处理（不猜）
        return "data"
    return "other"


#: 解释器 heredoc：`bash <<EOF` / `bash <<'EOF'` 的正文会作为脚本执行，
#: 必须保留分析（quoted heredoc 不展开命令替换，但命令本身仍执行）。
_INTERP_HEREDOC_RE = re.compile(
    r"(?:^|[\s;|&])(?:bash|sh|zsh|dash|python[0-9.]*|perl|ruby|node|php|lua)"
    r"\s*<<-?\s*['\"]?[A-Za-z_]",
    re.IGNORECASE,
)
#: quoted heredoc 内容不会被展开/执行（只对非解释器消费者如 cat 生效）。
_QUOTED_HEREDOC_RE = re.compile(
    r"<<-?\s*(['\"])([A-Za-z_][A-Za-z0-9_]*)\1[^\n]*\n.*?\n\s*\2\s*(?:\n|$)",
    re.DOTALL | re.MULTILINE,
)
#: unquoted heredoc 正文：会被展开（$VAR 取值、$(...)/反引号执行），但正文本身
#: 不是命令。无命令替换时按数据剥离；出现命令替换时保留正文（保守，交给既有规则）。
_UNQUOTED_HEREDOC_RE = re.compile(
    r"<<-?\s*([A-Za-z_][A-Za-z0-9_]*)[^\n]*\n.*?^\s*\1\s*$",
    re.DOTALL | re.MULTILINE,
)


def _strip_unquoted_heredoc(m: re.Match[str]) -> str:
    """unquoted heredoc 正文无 `$()`/反引号时替换为占位符（数据不是命令）。"""
    body = m.group(0)
    if "$(" in body or "`" in body:
        return body
    return f"<<{m.group(1)}>>\n"


#: heredoc 起始标记（含结束标记名），用于「正文不剥注释」。
_HEREDOC_START_RE = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")


def _strip_shell_comments(text: str) -> str:
    """剥离 shell 注释（引号外的 # 到行尾）。

    **heredoc 正文内的 # 不剥**：正文是数据不是注释（`cat <<EOF` 里
    `# 见 /etc/passwd` 是内容），剥了会让场景白名单/敏感路径漏检
    （2026-11 回归：heredoc 体内路径恒 Allow）。
    """
    lines = text.splitlines()
    heredoc_end: str | None = None
    for index, line in enumerate(lines):
        if heredoc_end is not None:
            # heredoc 正文：整行是数据，原样保留
            if line.strip() == heredoc_end:
                heredoc_end = None
            continue
        if "<<" in line and (hm := _HEREDOC_START_RE.search(line)):
            heredoc_end = hm.group(1)
        if "#" not in line:
            continue
        quote: str | None = None
        for i, ch in enumerate(line):
            if quote:
                if ch == quote:
                    quote = None
            elif ch in ("'", '"'):
                quote = ch
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                lines[index] = line[:i]
                break
    return "\n".join(lines)


def strip_shell_heredocs_only(content: str) -> str:
    """只剥非解释器 heredoc 正文，不剥注释（敏感路径等按原文语义扫描时用）。

    - `bash <<EOF` / `bash <<'EOF'`（解释器 heredoc）：正文作为脚本执行，不剥；
    - `cat <<'EOF'`（quoted heredoc）：不展开，正文是数据，剥；
    - `cat <<EOF`（unquoted heredoc）：正文会被展开但本身不是命令；无
      `$()`/反引号时按数据剥，含命令替换时保留（执行发生在替换里）。
    """
    if not content or "<<" not in content:
        return content
    if _INTERP_HEREDOC_RE.search(content):
        return content
    content = _QUOTED_HEREDOC_RE.sub("<<quoted-heredoc>>\n", content)
    return _UNQUOTED_HEREDOC_RE.sub(_strip_unquoted_heredoc, content)


def strip_shell_docs_only(content: str, *, strip_unquoted: bool = False) -> str:
    """剥掉 shell 中明确不执行的区域：非解释器 heredoc 正文 + 注释。

    **不改变命令结构**（引号、管道、分隔符原样保留）：单引号/双引号的字面量
    交给原有的 _strip_literal_text_segments（echo/printf）处理，避免把
    grep 凭据关键词、fork bomb、cron 持久化消费者等真实规则一起剥掉。

    ``strip_unquoted=True``（仅直接执行的命令用）时才剥 unquoted heredoc 正文：
    脚本文件内容分析必须保留正文（heredoc 里的路径/词仍是脚本内容，场景规则
    要能命中，见 test_script_scenario_ext）；直接命令里正文只是写入文件的数据。
    """
    if not content:
        return content
    if "<<" in content:
        if _INTERP_HEREDOC_RE.search(content):
            return content
        content = _QUOTED_HEREDOC_RE.sub("<<quoted-heredoc>>\n", content)
        if strip_unquoted:
            content = _UNQUOTED_HEREDOC_RE.sub(_strip_unquoted_heredoc, content)
    return _strip_shell_comments(content)


def _line_snippets(content: str, precheck: re.Pattern) -> tuple[list[tuple[str, int, int, str]], bool]:
    """按行提取命中预筛词的片段（命中行 ±1 行），返回 (片段, 行号) 与是否被截断。

    行号从 1 开始；只对危险行附近跑规则，避免大内容全文扫描
    （1MB 全文正则 2~4 秒）。
    """
    lines = content.splitlines()
    picked: set[int] = set()
    for i, line in enumerate(lines):
        if precheck.search(line):
            picked.update({i - 1, i, i + 1})
    snippets: list[tuple[str, int, int, str]] = []
    total = 0
    truncated = False
    for i in sorted(picked):
        if i < 0 or i >= len(lines):
            continue
        s = lines[i]
        if total + len(s) > _MAX_SCAN:
            truncated = True
            break
        snippets.append((s, i + 1, 0, ""))
        total += len(s) + 1
    return snippets, truncated


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _call_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _string_values(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, (ast.List, ast.Tuple)):
        out: list[str] = []
        for elt in node.elts:
            out.extend(_string_values(elt))
        return out
    if isinstance(node, ast.JoinedStr):
        # f-string：静态文本部分是 Constant（`f"rm -rf /opt/{x}"` 的
        # "rm -rf /opt/"），动态部分是 FormattedValue。提取静态文本，
        # 与 TS 端"取原文参数"的行为对齐（否则 Python 漏报 f-string 危险命令）。
        out = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                out.append(v.value)
        return out
    return []


def _python_snippets(content: str) -> tuple[list[tuple[str, int, int, str]], bool]:
    """AST 遍历真实调用，返回 ((片段, 行号, 列号, 调用名), 是否解析成功)。"""
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return [], False
    snippets: list[tuple[str, int, int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func)
        if not name or not _PY_DANGEROUS_CALL_RE.match(name):
            continue
        args: list[str] = []
        for arg in node.args:
            args.extend(_string_values(arg))
        snippets.append((
            f"{name}({' '.join(args)})",
            int(getattr(node, "lineno", 0) or 0),
            int(getattr(node, "col_offset", 0) or 0) + 1,
            name,
        ))
    return snippets, True


_MAX_EVIDENCE = 5
_MAX_SNIPPET_CHARS = 160


def _scan_snippets(
    snippets: list[tuple[str, int, int, str]], scanner, deadline: float,
    language: str = "",
) -> tuple[HeuristicResult | None, list[dict], bool]:
    """扫描片段，返回 (最高风险结果, 证据列表, 是否因时间预算未扫完)。

    证据来自**已经存在的扫描结果**：行号/列号是片段自带元数据，
    pattern 是 scanner 已匹配到的规则，不额外再扫内容。

    ``language`` 用于设置脚本语言上下文：非 shell 内容（JS/Python）里的
    `/` 是除法/正则/字符串，场景 `shell_only` 规则（bank 路径白名单）跳过。
    """
    from .heuristic import script_language_context

    _tok = script_language_context.set(language) if language else None
    try:
        return _scan_snippets_inner(snippets, scanner, deadline)
    finally:
        if _tok is not None:
            script_language_context.reset(_tok)


def _scan_snippets_inner(
    snippets: list[tuple[str, int, int, str]], scanner, deadline: float,
) -> tuple[HeuristicResult | None, list[dict], bool]:
    best: HeuristicResult | None = None
    evidence: list[dict] = []
    timed_out = False
    seen: set[tuple] = set()
    for text, line, column, call_name in snippets:
        if time.monotonic() > deadline:
            timed_out = True
            break
        result = scanner.scan(text)
        if not result.hit:
            continue
        if best is None or _priority(result.risk_level) > _priority(best.risk_level):
            best = result
        if call_name:
            # Python AST：危险调用本身就是最准确的“规则”。
            rule_id = f"py_dangerous_call:{call_name}"
            pattern = call_name
        else:
            rule_id = result.violated_rule or result.rule_id or "l1_content"
            pattern = "; ".join((result.matched_patterns or [rule_id])[:3])
            if len(pattern) > _MAX_SNIPPET_CHARS:
                pattern = pattern[:_MAX_SNIPPET_CHARS] + "…"
        key = (line, column, rule_id, pattern)
        if key in seen or len(evidence) >= _MAX_EVIDENCE:
            continue
        seen.add(key)
        evidence.append({
            "field": "content",
            "line": line or None,
            "column": column or None,
            "snippet": (text or "")[:_MAX_SNIPPET_CHARS],
            "rule_id": rule_id,
            "pattern": pattern,
            # AST 自带行列 → exact；shell 行号精确但列号未算 → line。
            "precision": "exact" if call_name and column else "line",
        })
    return best, evidence, timed_out


_PRIORITY = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _priority(level: str) -> int:
    return _PRIORITY.get((level or "").lower(), 0)


def analyze_written_content(
    action_type: str,
    action_detail_raw: str,
    scanner,
    literal_stripper=None,
) -> HeuristicResult | None:
    """分析写工具将要写入的内容；返回命中的 HeuristicResult 或 None。

    解析失败/无法静态确定时**降级为 medium**（不直接 Deny），交 L2/L3，
    避免"复杂脚本解析不了就硬拦"的误报。
    """
    payload = extract_write_payload(action_type, action_detail_raw)
    if payload is None:
        return None
    path, content = payload
    language = detect_language(path, content)
    if language == "data":
        return None
    # 调用方常把换行转义成字面 `\n`（OpenDesk command / JSON 透传），
    # 不还原会让 shebang 后的整行被当注释、Python 变成语法错误 → 漏报。
    content = content.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\t", "\t")
    # 分隔符后的前导空白（`— import os`）会让 ast.parse 报 unexpected indent；
    # 去掉行首空白不改变语义（shell/python 顶层语句允许前导空格）。
    content = content.lstrip()
    content_truncated = len(content) > _MAX_CONTENT
    content = content[:_MAX_CONTENT]

    resolved = True
    scan_truncated = False
    scan_language = ""
    if language == "python":
        if not _PY_PRECHECK.search(content):
            return None
        snippets, resolved = _python_snippets(content)
    else:  # shell / other
        if language == "javascript" or str(path).lower().endswith(
            (".js", ".mjs", ".cjs", ".ts")
        ):
            # JS 的 shebang（`#!/usr/bin/env node`）不是路径访问，也不是注释
            # 剥离能稳定覆盖的形态；显式去掉（2026-12 客户误报：write .js
            # 被 bank 路径规则命中 /usr/bin）。
            content = re.sub(r"^#!.*$", "", content, flags=re.M)
            scan_language = "javascript"
        content = strip_shell_docs_only(content)
        if literal_stripper is not None:
            # 复用 heuristic 的 echo/printf 字面量剥离（含 exec bypass 旁路），
            # 不在这里另抄一份，避免双份实现漂移。
            content = literal_stripper(content)
        if not _SHELL_PRECHECK.search(content):
            return None
        snippets, scan_truncated = _line_snippets(content, _SHELL_PRECHECK)

    deadline = time.monotonic() + _MAX_MS / 1000.0
    best, evidence, timed_out = _scan_snippets(snippets, scanner, deadline, scan_language)
    if best is None:
        return None
    truncated = content_truncated or scan_truncated or timed_out
    for item in evidence:
        item["path"] = path
        item["scanned_bytes"] = len(content)
        item["truncated"] = truncated
    if not resolved:
        # 解析失败：不直接 Deny，降级 medium 交 L2/L3
        return HeuristicResult(
            hit=True,
            matched_patterns=best.matched_patterns,
            risk_level="medium",
            reason=f"{best.reason}（内容无法完整静态解析，降级为可疑）",
            risk_type=best.risk_type,
            violated_rule=best.violated_rule,
            evidence=evidence,
        )
    best.evidence = evidence
    return best
