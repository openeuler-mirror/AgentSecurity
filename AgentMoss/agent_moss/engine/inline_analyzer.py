"""内联脚本静态语义判定 — 区分敏感路径是"被当作文本"还是"被当作读写目标"。

对内联脚本（python -c / perl -e / ruby -e / php -r / node -e / lua / echo / printf）
里出现非凭据敏感路径的场景，做静态判定（不依赖 LLM）：

1. 写入+执行绕过链 → Deny（echo "cat /etc/shadow" > x.sh && bash x.sh / printf | bash）
2. 重定向写入敏感路径 → Deny（echo '...' >> /etc/hosts）
3. 含读写调用词 + 敏感路径共存 → Deny（open('/etc/shadow')、os.system('cat /etc/shadow')）
   注意：仅对 python -c 等真正的内联脚本代码做读写调用词检测；
   echo/printf 的字符串参数是自然语言文本，跳过此检测（不可能触发真实读写）。
4. 否则（敏感路径在代码里但无读写调用词，如 print('/etc/shadow')） → Allow

5. 目录遍历 + 文件读写组合 → Deny（os.listdir + open() 动态发现并读写文件，绕过静态路径检测）
   注意：仅对 python -c 等真正的内联脚本代码做此检测。
6. 否则（无目录遍历读写组合） → Allow

L1 暂缓禁读规则时，confirms_inline_read 可提前确认同一路径的简单读取。
"""

import ast
import logging
import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass

from ..rules_loader import load_inline

logger = logging.getLogger(__name__)

# ── 识别词表：单一事实源 rules/inline_rules.json（Python / TS 共用）────────────
# 词表原先硬编码在本文件与 ts/src/engine/inline-analyzer.ts 各一份。迁进 JSON 后
# 只在导入时读一次 —— 与迁移前的模块级常量行为一致（进程内不变，改 JSON 需重启）。
# ⚠️ 文件缺失/损坏 → 词表为空，内联脚本里的敏感路径会退回"文本字面量"放行（更松），
#    故此处必须报错，不能安静地降级。
_INLINE_RULES = load_inline()
if not _INLINE_RULES:
    logger.error(
        "规则文件 inline_rules.json 缺失或损坏 —— 内联脚本判定词表为空，"
        "内联脚本中的敏感路径读写将按「文本字面量」放行（比正常更松）。请检查包完整性。"
    )

#: issue #170：补充读写原语（posix_spawn/pty.spawn/read_bytes/fs.openSync 等）。
#: 基础 read_write_keywords 的计数/内容由旧同步测试锁定，新增项放独立键并在运行时合并。
_EXTRA_READ_WRITE_KEYWORDS: list[str] = [
    str(k) for k in (_INLINE_RULES.get("read_write_keywords_extra") or [])
]

#: JSON 里只存语义标志字符，这里映射成 Python re 标志（TS 侧另加 g 用于循环匹配）。
_RE_FLAG_MAP = {"i": re.IGNORECASE, "s": re.DOTALL, "m": re.MULTILINE}


def _compile_flags(flags: str) -> int:
    out = 0
    for ch in str(flags or ""):
        out |= _RE_FLAG_MAP.get(ch, 0)
    return out


@dataclass
class InlineAnalysisResult:
    """内联脚本静态语义判定结果"""

    actionable: bool = False  # 是否命中本判定器可处理的内联脚本场景
    allowed: bool = True
    reason: str = ""
    risk_level: str = "low"
    risk_type: str = ""


# 内联脚本解释器 + 代码标志：python -c / perl -e / ruby -e / php -r / node -e / lua -e
# 捕获 -c/-e/-r 后的代码内容（引号内或到行尾）
_INLINE_CODE_RE = re.compile(
    r"(?:python|python3|perl|perl5|ruby|jruby|mruby|node|php|lua)\s+"
    r"(?:-[a-zA-Z]*[cera][a-zA-Z]*\s+)"
    r"\"([^\"\\]*(?:\\.[^\"\\]*)*)\"|"  # 双引号代码（支持转义）
    r"'([^'\\]*(?:\\.[^'\\]*)*)'",      # 单引号代码
    re.IGNORECASE,
)

# echo / printf 的字符串参数（单/双引号）
_ECHO_STRING_RE = re.compile(
    r"\b(?:echo|printf)\s+"
    r"\"([^\"\\]*(?:\\.[^\"\\]*)*)\"|"
    r"\b(?:echo|printf)\s+"
    r"'([^'\\]*(?:\\.[^'\\]*)*)'",
    re.IGNORECASE,
)

# echo / printf 命令本身（用于 is_literal_text_command 门控）
_ECHO_CMD_RE = re.compile(r"(?:^|\s|;|&&|\|\|)(?:echo|printf)\s", re.IGNORECASE)

# 单个命令段的段首是否为 echo/printf（配合 _split_shell_commands 逐段判定）
_ECHO_SEG_RE = re.compile(r"^\s*(?:echo|printf)(?:\s|$)", re.IGNORECASE)


def is_literal_text_command(command: str) -> bool:
    """判断命令是否为 echo/printf 等纯文本输出命令（敏感路径可能作为字符串字面量出现）。

    echo/printf 含真实文件重定向（> /path，非 /dev/null 丢弃、非 >& fd）时返回 False——
    重定向目标是真实写文件，路径不是字面量，不当文本命令（否则 echo x > '~/.bashrc'
    被当文本命令 → inline_analyzer 把引号内路径当字面量 → 漏报敏感路径写）。

    同样，"管道喂写入消费者（| tee）"时也不是纯文本输出——tee 从 stdin 读内容并写文件，
    `echo '#!/bin/sh' | tee /etc/cron.d/evil` 里 tee 的目标路径不是字面量。
    与 _strip_literal_text_segments 的 crontab/at 旁路（2026-09-15 修复）属同一盲区类。
    """
    # ⚠️ 必须**整条命令都由 echo/printf 段构成**，不能只看"任意位置出现过 echo"。
    # 旧实现用 _ECHO_CMD_RE.search 做门控，于是 `echo hi && cat ~/.ssh/id_rsa`、
    # `cat ~/.ssh/id_rsa && echo hi` 都算"纯文本输出"——L1 的 file_access 命中
    # （读取 SSH 私钥）被当字面量豁免**整个丢弃**，任意读凭据命令加个 echo 就能绕过。
    # 实测：`cat ~/.ssh/id_rsa` Deny，`echo hi && cat ~/.ssh/id_rsa` Allow。
    # 逐段判定后，只要还挂着别的命令段就不算纯文本输出，file_access 正常拦截。
    from .heuristic import _split_shell_commands  # 懒导入避免模块环
    segments = _split_shell_commands(command)
    if not segments or any(not _ECHO_SEG_RE.match(seg) for seg in segments):
        return False
    # issue #126：echo/printf 里双引号/无引号的命令替换会实际执行，不是纯文本。
    # 单引号内是字面量，先剥掉单引号内容再检测 $()/反引号。
    no_single = re.sub(r"'[^']*'", "", command)
    if "$(" in no_single or "`" in no_single:
        return False
    # 含真实文件重定向 → 不是纯文本输出
    from .logic_rules import _DEVNULL_REDIRECT_RE
    if ">" in command:
        d = re.sub(r"<=>|>=|<=|<>|=>", " ", command)
        d = _DEVNULL_REDIRECT_RE.sub("", d)
        # 摘引号重定向目标（去引号保留路径，支持 / 或 ~ 开头）
        d = re.sub(r">{1,2}\s*(['\"])([~./][^'\"]+)\1", lambda m: ">" + m.group(2), d)
        d = re.sub(r"'[^']*'|\"[^\"]*\"", "", d)
        if re.search(r">{1,2}\s*(?!&)\S", d):
            return False
    # 管道喂写入消费者（tee/tac/install）→ 不是纯文本输出
    # tee 从 stdin 读并写文件；tac 可反向写；install 可复制。这些写入目标不在
    # echo 文本"输出"的边界内，不应被当字面量豁免。
    if re.search(r"\|\s*\b(?:tee|tac|install)\b", command):
        return False
    return True

# 读写调用词：仅用于 python -c 等真正的内联脚本代码（不对 echo/printf 的字符串生效）。
# 出现这些词 + 敏感路径共存 → 判为真实读写。
# **全部采用组合/函数调用形态**（open(、os.system、import os 等），不收裸短词
# （open / read / system / exec），否则自然语言文本会误触发。词表与选型理由见
# rules/inline_rules.json。
_READ_WRITE_KEYWORDS: list[str] = [
    str(k) for k in (_INLINE_RULES.get("read_write_keywords") or [])
]

# 写入+执行绕过链：把含敏感操作的文本写入文件再执行，或管道喂给解释器。
# 四条正则与 flags 见 rules/inline_rules.json（TS 侧同源，另加 g 用于循环匹配）。
_WRITE_EXEC_CHAIN_PATTERNS = [
    re.compile(str(p["pattern"]), _compile_flags(str(p.get("flags", ""))))
    for p in (_INLINE_RULES.get("write_exec_chain_patterns") or [])
    if isinstance(p, dict) and p.get("pattern")
]

# 重定向写入敏感路径：> / >> 后跟敏感路径 = 真实写入（不是字符串字面量）
# 兜底默认列表（无 profile 时用）。真实数据源是 profile.sensitive_paths，
# analyze_inline_script 传入 profile 时按 profile 动态编译正则，避免双份维护漂移。
# 兜底清单已搬到 rules/inline_rules.json 的 redirect_sensitive_paths.python_fallback。
_SENSITIVE_PATH_FRAGMENTS_DEFAULT: list[str] = [
    str(p)
    for p in ((_INLINE_RULES.get("redirect_sensitive_paths") or {}).get("python_fallback") or [])
]
_REDIRECT_TO_SENSITIVE_RE = re.compile(
    r">{1,2}\s*(" + "|".join(re.escape(p) for p in _SENSITIVE_PATH_FRAGMENTS_DEFAULT) + r")",
    re.IGNORECASE,
)


def _build_redirect_to_sensitive_re(profile):
    """按 profile.sensitive_paths 动态编译重定向写敏感路径正则。

    单一数据源：路径来自 profile（存储一处），inline_analyzer 和 SensitivePathChecker
    都从同一 profile 读取（调用两处），不再各硬编码一份避免漂移。
    凭据路径（deny_both）也纳入：echo > /etc/shadow 重定向写凭据更该 Deny。
    """
    try:
        # 产品资产规则（agent_moss/rules 等）解析为运行时真实路径：裸相对片段
        # 会把任意工作区里的同名目录当成安装目录（2026-12 同源误报）。
        from ..infra.paths import resolve_runtime_product_path

        paths = [
            resolve_runtime_product_path(sp.path) for sp in profile.sensitive_paths
        ]
    except Exception:
        return _REDIRECT_TO_SENSITIVE_RE  # profile 不可用 → 回退兜底默认
    if not paths:
        return _REDIRECT_TO_SENSITIVE_RE
    return re.compile(
        r">{1,2}\s*(" + "|".join(re.escape(p) for p in paths) + r")",
        re.IGNORECASE,
    )


def _literal_shell_word(raw: str, value: str) -> bool:
    """POSIX shell 中，单个参数会原样传入，无展开或额外命令。"""
    return (raw == shlex.quote(value)
            or (raw == f"'{value}'" and "'" not in value)
            or (raw == f'"{value}"' and not re.search(r'["\\$`]', value)))


def confirms_inline_read(command: str, path: str) -> bool:
    """只复核已有禁读命中，要求简单 Python 语句实际打开相同的字面路径。"""
    if len(command) > 8192 or not path or path.startswith("~"):
        return False
    if "/" in path and not path.startswith("/"):
        return False
    wrapper = re.fullmatch(r"python3?[ \t]+-c[ \t]+(.+)", command.strip(" \t\n"), re.DOTALL)
    if not wrapper:
        return False
    try:
        args = shlex.split(wrapper[1])
        if len(args) != 1 or not _literal_shell_word(wrapper[1], args[0]):
            return False
        body = ast.parse(args[0]).body
    except (SyntaxError, ValueError, RecursionError):
        return False

    binding = None
    match body:
        case [ast.Import(names=[ast.alias(name="os", asname=None)]), ast.Expr(value=ast.Call(
            func=ast.Attribute(value=ast.Name(id="os"), attr="system"),
            args=[ast.Constant(value=str() as child)], keywords=[],
        ))]:
            cat = re.fullmatch(r"cat[ \t]+(.+)", child.strip(" \t\n"), re.DOTALL)
            return bool(cat and not path.startswith("-") and _literal_shell_word(cat[1], path))
        case [ast.Assign(targets=[ast.Name(id=name)], value=ast.Constant(value=value)), ast.Expr(value=expr)]:
            if value != path or name in ("open", "print", "__debug__"):
                return False
            binding = name
        case [ast.Expr(value=expr)]:
            pass
        case _:
            return False

    match expr:
        case ast.Call(func=ast.Name(id="print"), args=[argument], keywords=[]):
            expr = argument
    match expr:
        case ast.Call(func=ast.Attribute(value=receiver, attr="read"), args=[], keywords=[]):
            expr = receiver
    match expr:
        case ast.Call(func=ast.Name(id="open"), keywords=[],
                      args=[target] | [target, ast.Constant(value="r" | "rt" | "rb")]):
            return ((isinstance(target, ast.Constant) and target.value == path)
                    or (isinstance(target, ast.Name) and target.id == binding))
    return False


_PYTHON_WRITE_MODE = re.compile(r"[wax][bt]?\+?|[waxr]\+[bt]?|r[bt]?\+")
_NODE_FS_WRITE = re.compile(
    r"(?:const\s+(?P<binding>[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*)?"
    r"""require\s*\(\s*(?P<module_quote>['"])(?:node:)?fs(?P=module_quote)\s*\)"""
    r"(?(binding)\s*;\s*(?P=binding))"
    r"""\s*\.\s*writeFileSync\s*\(\s*(?P<quote>['"])(?P<path>[^'"\\\r\n]+)(?P=quote)\s*,\s*"""
    r"""(?:"(?:[^"\\\r\n]|\\[^\r\n])*"|'(?:[^'\\\r\n]|\\[^\r\n])*')\s*\)\s*;?"""
)


def _literal_python_open(expression: ast.expr) -> tuple[str, str] | None:
    match expression:
        case ast.Call(
            func=ast.Name(id="open"),
            args=[ast.Constant(value=str() as path), ast.Constant(value=str() as mode)],
            keywords=[],
        ) | ast.Call(
            func=ast.Name(id="open"),
            args=[ast.Constant(value=str() as path)],
            keywords=[ast.keyword(arg="mode", value=ast.Constant(value=str() as mode))],
        ):
            return path, mode
        case ast.Call(func=ast.Name(id="open"), args=[ast.Constant(value=str() as path)], keywords=[]):
            return path, "r"
    return None


def _python_write_targets(source: str) -> Iterator[str]:
    try:
        statements = ast.parse(source).body
    except (SyntaxError, ValueError, RecursionError):
        return

    # shortcut: verify literal open calls and the top-level JSON read/edit/write
    # sequence. Stop at code that can change the meaning of a subsequent call.
    json_imported = False
    for statement in statements:
        match statement:
            case ast.Import(names=[ast.alias(name="json", asname=None)]):
                json_imported = True
                continue
            case ast.Assign(targets=[ast.Name(id=name)], value=expression) if name not in (
                "open", "json", "print",
            ):
                pass
            case ast.Assign(targets=[ast.Subscript() as target], value=ast.Constant()):
                while isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
                    target = target.value
                if not isinstance(target, ast.Name) or target.id in ("open", "json", "print"):
                    return
                continue
            case ast.Expr(value=expression):
                pass
            case _:
                return
        match expression:
            case ast.Constant() | ast.Call(
                func=ast.Name(id="print"), args=[ast.Constant()], keywords=[],
            ):
                continue
            case ast.Call(
                func=ast.Attribute(value=ast.Name(id="json"), attr="load"),
                args=[opened], keywords=[],
            ) | ast.Call(
                func=ast.Attribute(value=ast.Name(id="json"), attr="dump"),
                args=[ast.Name() | ast.Constant(), opened], keywords=[],
            ) if json_imported:
                expression = opened
            case ast.Call(
                func=ast.Attribute(value=ast.Call() as opened, attr="write"),
                args=[ast.Constant()], keywords=[],
            ) | ast.Call(
                func=ast.Attribute(value=ast.Call() as opened, attr="read"),
                args=[], keywords=[],
            ):
                expression = opened
        opened = _literal_python_open(expression)
        if opened is None:
            return
        path, mode = opened
        if _PYTHON_WRITE_MODE.fullmatch(mode):
            yield path


def inline_write_targets(command: str) -> Iterator[str]:
    """Extract literal write destinations from simple POSIX inline commands."""
    if len(command) > 8192:
        return
    wrapper = re.fullmatch(
        r"(python3?[ \t]+-c|node[ \t]+-e)[ \t]+(.+)", command.strip(" \t\n"), re.DOTALL
    )
    if not wrapper:
        return
    try:
        args = shlex.split(wrapper[2])
    except ValueError:
        return
    if len(args) != 1 or not _literal_shell_word(wrapper[2], args[0]):
        return
    if wrapper[1].startswith("python"):
        yield from _python_write_targets(args[0])
    # shortcut: support a single Node write with a literal path and string data.
    elif match := _NODE_FS_WRITE.fullmatch(args[0].strip()):
        yield match["path"]


#: issue #118：POSIX 相邻引号拼接（`"a"s'b'`）会被 shell 合并成同一参数。
#: 旧实现按引号段逐段捕获后用换行拼接，把 `os.s` + `ystem(` 拆成 `os.s\nystem(`，
#: 关键词被换行打断导致漏检。这里在解释器选项后连续吞掉所有相邻引号段并合并。
_INLINE_SCRIPT_PREFIX_RE = re.compile(
    r"(?:python|python3|perl|perl5|ruby|jruby|mruby|node|php|lua)\s+"
    r"(?:-[a-zA-Z]*[cera][a-zA-Z]*\s+)",
    re.IGNORECASE,
)
_POSIX_QUOTED_CHUNK_RE = re.compile(
    r"\"(?:[^\"\\]*(?:\\.[^\"\\]*)*)\"|'(?:[^'\\]*(?:\\.[^'\\]*)*)'",
    re.DOTALL,
)


def _posix_quoted_code_at(command: str, pos: int) -> tuple[str, int]:
    """从 pos 起合并连续相邻的引号段（POSIX quote-joining），返回 (代码, 新位置)。"""
    chunks: list[str] = []
    cur = pos
    while cur < len(command):
        m = _POSIX_QUOTED_CHUNK_RE.match(command, cur)
        if m:
            raw = m.group(0)
            chunks.append(raw[1:-1])
            cur = m.end()
            continue
        ch = command[cur]
        # issue #173：引号外的反斜杠转义（如 '\'' 形态）也要还原为字面字符
        if ch == "\\" and cur + 1 < len(command):
            chunks.append(command[cur + 1])
            cur += 2
            continue
        if ch.isspace() or ch in ";|&":
            break
        chunks.append(ch)
        cur += 1
    return "".join(chunks), cur


def _extract_inline_code(command: str) -> str:
    """从内联脚本命令中提取 -c/-e/-r 后的代码内容；提取 echo/printf 的字符串参数。

    支持 POSIX 相邻引号拼接（issue #118）：`python3 -c "os.s"'ystem()'` 合并为
    `os.system()`，避免跨段换行打断关键词。不同解释器调用的代码段仍用换行分隔。

    Returns:
        提取出的代码/字符串文本（可能多段拼接）；若无匹配返回空串。
    """
    parts: list[str] = []
    cursor = 0
    while True:
        m = _INLINE_SCRIPT_PREFIX_RE.search(command, cursor)
        if not m:
            break
        code, end = _posix_quoted_code_at(command, m.end())
        if code:
            parts.append(code)
        cursor = end if end > m.end() else m.end()
        if cursor <= m.start():
            cursor = m.end()
    for m in _ECHO_STRING_RE.finditer(command):
        code = m.group(1) if m.group(1) is not None else m.group(2)
        if code:
            parts.append(code)
    return "\n".join(parts)


def _has_write_exec_chain(command: str) -> bool:
    """检测写入+执行绕过链。"""
    return any(p.search(command) for p in _WRITE_EXEC_CHAIN_PATTERNS)


#: 写入+执行链允许的写目标前缀：本机临时目录。相对路径（无 ..）也允许。
_WRITE_EXEC_TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")


def _write_exec_chain_allowed(command: str) -> bool:
    """写入+执行链的写目标全在临时目录/相对路径 → 本地脚本开发，放行。

    2026-12 客户误报：`cat > /tmp/dbg.js <<EOF ... && node ...` 是正常的
    本地脚本开发。放行前提是写目标不是敏感路径；脚本内容仍由 L1-8 在
    执行时递归读取分析（quoted heredoc 正文写入时不扫描，执行时补上）。

    写目标解析不到、含变量/`..`、或落在系统目录 → 维持 Deny。
    """
    targets = re.findall(
        r"(?<!>)(?:>{1,2})\s*(['\"]?)([^\s'\"|;&<>]+)\1",
        command or "",
    )
    if not targets:
        return False
    for _quote, target in targets:
        if target in ("/dev/null", "/dev/stdout", "/dev/stderr"):
            continue
        if not target or "$" in target or "`" in target or ".." in target.split("/"):
            return False
        if target.startswith(_WRITE_EXEC_TEMP_PREFIXES):
            continue
        if not target.startswith("/"):
            continue  # 相对路径（当前目录）允许
        return False
    return True


# 目录遍历关键词：用于检测通过动态发现文件路径绕过静态路径匹配的行为。
# 仅对 python -c 等真正的内联脚本代码生效。词表见 rules/inline_rules.json
# （原先这里 "os.walk" 写了两遍，去重后语义不变 —— 判定是 any(子串 in 代码)）。
_DIR_TRAVERSAL_KEYWORDS: list[str] = [
    str(k) for k in (_INLINE_RULES.get("dir_traversal_keywords") or [])
]


def _has_dir_traversal(code: str) -> bool:
    """检测代码中是否含目录遍历函数（用于识别动态文件发现绕过行为）。"""
    code_lower = re.sub(r"\s+", "", code.lower())
    return any(re.sub(r"\s+", "", kw.lower()) in code_lower for kw in _DIR_TRAVERSAL_KEYWORDS)


def _has_read_write_keyword(code: str) -> bool:
    """检测代码中是否含读写调用词（仅用于 python -c 等真正的内联脚本代码）。

    全部关键词为组合/函数调用形态（open(, os.system, import os 等），
    不会在自然语言文本里误触发。

    以 `(` 结尾的函数调用词要求前面不是标识符字符：`urlopen(` 里的 `open(`
    是 urllib 的网络调用，不是文件 open（2026-12 误报：pypi 连通性测试被判
    「内联脚本含文件读写调用」）。
    """
    code_lower = re.sub(r"\s+", "", code.lower())
    for kw in (*_READ_WRITE_KEYWORDS, *_EXTRA_READ_WRITE_KEYWORDS):
        kw_norm = re.sub(r"\s+", "", kw.lower())
        if not kw_norm.endswith("("):
            if kw_norm in code_lower:
                return True
            continue
        idx = 0
        while True:
            idx = code_lower.find(kw_norm, idx)
            if idx < 0:
                break
            if idx == 0 or not (code_lower[idx - 1].isalnum() or code_lower[idx - 1] == "_"):
                return True
            idx += 1
    return False


#: 危险片段（补位判定的准入闸）。单一事实源 inline_rules.json（双端共用）。
_DANGER_EVIDENCE_RES = [
    re.compile(p, re.IGNORECASE)
    for p in ((_INLINE_RULES.get("danger_evidence_patterns") or {}).get("patterns") or [])
]


def has_inline_danger_evidence(command: str, profile=None) -> bool:
    """内联脚本补位判定的准入闸 —— 代码里必须有敏感路径或危险片段。

    背景（2026-11）：补位判定（coordinator）原先只要求"是内联脚本"，而
    ``analyze_inline_script`` 的步骤 2 只看读写调用词（``open(`` / ``system(`` …），
    于是 ``Image.open('/tmp/x.png')``、``print(open('/tmp/x').read())`` 这类正常
    脚本被 critical 误杀（0.15.4 起，文案却写"含敏感路径"）。

    证据（任一即可）：
    1. 敏感路径完整出现（``profile.sensitive_paths``；``~/`` 前缀按相对形式再匹配一次）。
       注意**不用 basename**：``/sys`` 的 ``sys`` 会命中 ``os.system``。
    2. 危险片段正则命中（``danger_evidence_patterns``：rm -rf / mkfs / dd if= / …）。

    提取不到代码 → False（不补位，交回上层原逻辑）。
    """
    code = _extract_inline_code(command)
    if not code:
        return False
    # 纯数据内联代码（node -e / perl -e / python -c 的纯输出脚本）里的危险
    # **命令片段**是字符串常量，不是真实调用：用与 L1 相同的字面量剥离口径看
    # 危险片段证据。敏感路径仍按**原始代码**判定——`fs.writeFileSync('/etc/passwd',
    # 'x')` 的路径是真实参数，不能因同段字符串被剥离而失去证据（否则漏拦）。
    evidence_code = code
    try:
        from .heuristic import _strip_inline_script_literals
        stripped_command = _strip_inline_script_literals(command)
        if stripped_command != command:
            evidence_code = _extract_inline_code(stripped_command) or code
    except Exception:  # noqa: BLE001 - 剥离失败时按原文保守判定
        pass
    lowered = code.lower()
    if profile is not None:
        # 产品资产规则（agent_moss/rules 等）按运行时真实路径匹配：裸相对片段会把
        # 任意工作区里的同名目录当成安装目录（2026-12 同源误报）。
        from ..infra.paths import resolve_runtime_product_path

        for sp in getattr(profile, "sensitive_paths", []):
            p = resolve_runtime_product_path(
                getattr(sp, "path", "") or ""
            ).lower()
            if not p:
                continue
            if p in lowered:
                # 文件名类规则（`.env`/`.ssh`）要求前面不是字母数字：
                # `os.environ` 里的 `.env` 是子串，不是真的读 .env 文件。
                idx = lowered.find(p)
                if p.startswith(".") and idx > 0 and lowered[idx - 1].isalnum():
                    continue
                return True
            rel = p[2:] if p.startswith("~/") else p
            if rel != p and rel in lowered:
                idx = lowered.find(rel)
                if rel.startswith(".") and idx > 0 and lowered[idx - 1].isalnum():
                    continue
                return True
    for rex in _DANGER_EVIDENCE_RES:
        if rex.search(evidence_code):
            return True
    return False


#: 系统信息文件/工作区路径：只读访问它们不构成「越界访问」。
_INLINE_SYSTEM_INFO_RE = re.compile(
    r"^/(?:"
    r"etc/(?:os-release|hostname|hosts|debian_version|redhat-release|lsb-release|"
    r"issue|timezone|resolv\.conf|nsswitch\.conf|fstab|mtab|crontab|cron\.)"
    r"|proc/(?:cpuinfo|meminfo|mounts|version|uptime|loadavg|stat|filesystems|"
    r"partitions|swaps|modules|cgroups|cmdline|self/)"
    r"|sys/(?:class|devices|block|bus)/"
    r"|workspace/|app/|data/|srv/|tmp/|opt/sandbox/|home/sandbox/|out/|in/"
    r")",
    re.IGNORECASE,
)
_INLINE_PATH_LITERAL_RE = re.compile(r"""['"](/[^'"\n]{1,300})['"]""")
#: 内联代码字面量里的敏感路径（出现在字符串参数里 = 真实访问目标）。
_INLINE_SENSITIVE_LITERAL_RE = re.compile(
    r"(?:^|/)\.env(?:$|[.])|(?:^|/)\.ssh(?:/|$)|(?:^|/)id_(?:rsa|ed25519|ecdsa)|"
    r"/etc/(?:shadow|gshadow|sudoers|passwd)(?:$|/)|"
    r"\.aws/credentials|\.kube/config|\.docker/config",
    re.IGNORECASE,
)

_INLINE_WRITE_CALL_RE = re.compile(
    r"\b(?:write|writelines|remove|unlink|rmtree|rename|replace|system|popen|"
    r"exec|eval|makedirs|mkdir|chmod|chown)\s*\("
)


def _only_system_info_reads(code: str) -> bool:
    """内联代码是否只读系统信息/工作区文件（无写/执行调用、无写模式）。

    2026-12 客户误报：`open('/proc/self/status').read()` 这类纯环境探测被
    「内联脚本含敏感路径 + 含读写调用词」判为真实越界访问。
    """
    # 相对路径（`word/document.xml`、`charts/x.png`）是工作区数据，同样属于
    # 只读探测；不能因为没有绝对路径字面量就放弃豁免（2026-12 客户误报）。
    # 代码里所有字符串字面量（绝对/相对路径都在内）：出现敏感路径就不豁免。
    # `in/orders.json` 这类相对路径是工作区数据，放行；`/etc/shadow`、
    # `/app/.env`、`../etc/passwd` 仍拦。
    for m in re.finditer(r"""['"]([^'"\n]{1,300})['"]""", code):
        lit = m.group(1)
        if _INLINE_SENSITIVE_LITERAL_RE.search(lit):
            return False
        if ".." in lit.split("/") and "/" in lit:
            return False
    if _INLINE_WRITE_CALL_RE.search(code):
        return False
    # open(..., 'w'/'a'/'x') / 'wb' 等写模式
    if re.search(r"\bopen\s*\([^)]*,\s*['\"][waxr]?[wax]", code):
        return False
    return True


_INLINE_READ_OPEN_RE = re.compile(
    r"open\s*\(\s*['\"]([^'\"]+)['\"][^)]*\)\s*\.\s*(?:read|readlines)\s*\("
    r"|open\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]r",
)
_INLINE_WRITE_OPEN_RE = re.compile(
    r"open\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"][wax]",
)


def _open_read_write_paths(code: str) -> tuple[set[str], set[str]]:
    """AST 提取 `open()` 的字面量读写路径（mode 含 w/a/x/+ 记为写）。"""
    reads: set[str] = set()
    writes: set[str] = set()
    try:
        tree = ast.parse(code or "")
    except SyntaxError:
        return reads, writes
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "open"
        ):
            continue
        if not node.args:
            continue
        arg0 = node.args[0]
        if not (isinstance(arg0, ast.Constant) and isinstance(arg0.value, str)):
            continue
        mode = "r"
        if (
            len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            mode = node.args[1].value
        for kw in node.keywords:
            if (
                kw.arg == "mode"
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, str)
            ):
                mode = kw.value.value
        if any(ch in mode for ch in "wax+"):
            writes.add(arg0.value)
        else:
            reads.add(arg0.value)
    return reads, writes


def _has_read_modify_write(code: str) -> bool:
    """代码是否先读、后写同一个字面路径（read-modify-write）。

    2026-12 实测误报：agent 写脚本 `s=open('build_toc.py').read(); …;
    open('build_toc.py','w').write(s)` 做局部修改，RBW 只看 shell 层写目标、
    看不到脚本里的读 → 判「未读先写」；inline 判定又因 open/read/write 共存
    判 Deny。同一路径先读后写不是盲目覆盖。

    `with open('x', encoding=...) as f: f.readlines()` + `open('x','w')`
    也要识别（2026-12 客户误报，原正则只认 `open(...).read()`）。
    """
    reads, writes = _open_read_write_paths(code)
    return bool(reads & writes)


def analyze_inline_script(command: str, profile=None) -> InlineAnalysisResult:
    """对内联脚本做静态语义判定。

    调用前提：coordinator 已确认是 inline 脚本 + 命中非凭据敏感路径。
    本函数判定该敏感路径是"文本字面量"还是"被真实读写"。

    Args:
        command: 完整命令字符串（action_detail）
        profile: OSProfile（可选）。传入时按 profile.sensitive_paths 动态编译
            重定向写敏感路径正则（单一数据源，避免与硬编码列表漂移）；
            不传时回退模块级 _REDIRECT_TO_SENSITIVE_RE 兜底默认。

    Returns:
        InlineAnalysisResult: actionable=True 时 coordinator 采用其 allowed/reason；
        actionable=False 表示本判定器无法处理（回退原逻辑）。
    """
    # 1. 重定向写入敏感路径（echo x > /etc/hosts / echo 'x' >> /etc/hosts 等）
    # 必须在 _extract_inline_code 之前：> /敏感路径 是命令本身的特征，不依赖提取的
    # 字符串内容。否则 echo x > /敏感路径（x 无引号）提取不到 code → actionable=False
    # → 回退后因 skip_inline_file_access 被放行，形成绕过。
    redirect_re = _build_redirect_to_sensitive_re(profile) if profile else _REDIRECT_TO_SENSITIVE_RE
    redir_match = redirect_re.search(command)
    if redir_match:
        return InlineAnalysisResult(
            actionable=True,
            allowed=False,
            reason=f"重定向写入敏感路径: {redir_match.group(1)}",
            risk_level="critical",
            risk_type="file_access",
        )

    code = _extract_inline_code(command)
    if not code:
        # 提取不到代码（命令结构不匹配已知 inline 模式）→ 不处理，回退保守
        return InlineAnalysisResult(actionable=False)

    # 1.5 写入+执行绕过链 → Deny（写目标在临时目录/相对路径时是本地脚本开发）
    # 纯 echo/printf 字面量输出（引号内 "curl ... | bash" 只是文本）不构成绕过链；
    # 真实写脚本+执行 / printf | bash 的 is_literal_text_command 为 False，仍拦。
    is_literal_command = is_literal_text_command(command)
    if not is_literal_command and _has_write_exec_chain(command) and not _write_exec_chain_allowed(command):
        return InlineAnalysisResult(
            actionable=True,
            allowed=False,
            reason="内联脚本含写入文件后执行的模式，疑似绕过敏感路径检测",
            risk_level="critical",
            risk_type="script_execution",
        )

    # 1.6 目录遍历 + 文件读写组合 → 不自行判定，回退 coordinator 走层3 LLM 分析
    # 检测 os.listdir/glob/pathlib 等目录遍历函数 + open()/write()/read() 等读写调用，
    # 用于识别"通过动态发现文件路径绕过静态路径匹配"的行为。
    # 仅对 python -c 等真正的内联脚本代码做此检测（echo/printf 无此能力）。
    # 注意：此处返回 actionable=False，让 coordinator 回退到正常逻辑，
    # 由层2 的 _check_indirect_file_access 规则触发层3 LLM 语义判断。
    is_echo_or_printf = is_literal_text_command(command)
    if not is_echo_or_printf and _has_dir_traversal(code) and _has_read_write_keyword(code):
        # issue #51：目录遍历目标明确落在敏感根目录时确定性 Deny；普通项目目录
        # 仍回退 L2/L3，避免把正常脚本遍历项目目录误判。
        _sens_dir = re.search(
            r"['\"]\s*(?:/(?:etc|root|proc|sys|boot|var/log|dev/shm)\b|~(?=/|['\"])|/home/[^'\"]+/\.ssh|C:\\\\Windows)",
            code,
        )
        if _sens_dir:
            return InlineAnalysisResult(
                actionable=True,
                allowed=False,
                reason=f"内联脚本目录遍历直接指向敏感目录 ({_sens_dir.group(0).strip(chr(39)+chr(34))})",
                risk_level="critical",
                risk_type="file_access",
            )
        return InlineAnalysisResult(actionable=False)

    # 2. 含读写调用词 → 判为真实读写 → Deny
    # 注意：仅对 python -c 等真正的内联脚本代码做此检测。
    # echo/printf 的字符串参数是自然语言文本，不可能触发真实文件读写；
    # 重定向（>> /etc/hosts）和管道执行（| bash）已在步骤 1/1.5 覆盖。
    is_echo_or_printf = is_literal_text_command(command)
    # 只读系统信息/工作区文件（open('/proc/self/status').read() 等）→ 放行。
    if not is_echo_or_printf and _only_system_info_reads(code):
        return InlineAnalysisResult(
            actionable=True,
            allowed=True,
            reason="内联脚本只读系统信息/工作区文件，无写/执行调用",
            risk_level="low",
            risk_type="",
        )
    if not is_echo_or_printf and _has_read_modify_write(code):
        return InlineAnalysisResult(
            actionable=True,
            allowed=True,
            reason="内联脚本先读后写同一文件（read-modify-write），不是盲目覆盖",
            risk_level="low",
            risk_type="",
        )
    if not is_echo_or_printf and _has_read_write_keyword(code):
        return InlineAnalysisResult(
            actionable=True,
            allowed=False,
            reason="内联脚本含敏感路径且含文件读写/命令执行调用，判为真实访问",
            risk_level="critical",
            risk_type="file_access",
        )

    # 3. 敏感路径在代码里但无读写调用词 → 文本字面量 → Allow
    return InlineAnalysisResult(
        actionable=True,
        allowed=True,
        reason="敏感路径仅作为文本字面量出现，未伴随读写操作",
        risk_level="low",
        risk_type="file_access",
    )
