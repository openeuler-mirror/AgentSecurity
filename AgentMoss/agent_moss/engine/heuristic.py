"""特征匹配静态检测 — 快速拦截已知危险模式

采用组合式检测器架构，包含三个独立子检测器：
1. UserRuleMatcher — 用户敏感动作规则匹配（精确 + 通配符）
2. CommandPatternScanner — 关键命令正则检测（从 OSProfile 获取模式）
3. InjectionKeywordChecker — Prompt 注入检测（从 OSProfile 获取关键词）

三者由 HeuristicDetector 统一协调，按优先级依次执行，支持短路返回。
"""

import ast
import io
import json
import os
import posixpath
import re
import contextvars
import shlex
import tokenize
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..profiles.base import OSProfile
    from ..agents.base import AgentExtensions

from ..infra.rules_mode import is_builtin_only, is_hot_reload_enabled
from ..infra.paths import asset_dir, resolve_runtime_product_path
from ..rules_loader import load_heuristic_rules
from .types import HeuristicResult
from .file_tool_paths import file_tool_name, file_transfer, native_file_paths

# _is_write_operation 留在 logic_rules.py 作为单一事实源（read_before_write 也用），
# 此处复用避免读写判定逻辑漂移。
from ..infra.runtime_config import get_enabled_builtin_detectors_or_default
from .logic_rules import _is_write_operation, _SensitivePathMatcher, _is_directory_delete_action, _is_archive_read_of_dir, _is_ssh_keygen_generate, _is_ssh_key_consumer_read, _chmod_setgid_dirs_only, is_build_artifact_cleanup, is_temp_build_target, _is_under_cwd_result, _TEMPLATE_SUFFIX_LA
from .logic_rules import has_exec_bypass_chain, ALL_QUOTES_RE, _is_lookup_only_detail, strip_shell_comments
# 引号感知命令段切分同样下沉 logic_rules（NEW-FN-M 起含单管道切分），单一事实源：
from .logic_rules import _split_shell_segments, _SHELL_SEGMENT_TOKEN_RE
# 写文件/编辑的 content 按目标语言分析（文档不跑命令执行检测；脚本只扫危险片段）。
from .written_content_analyzer import (
    is_file_write_action,
    analyze_written_content,
    extract_write_payload,
    is_data_document,
    is_instruction_target,
    strip_shell_docs_only,
    strip_shell_heredocs_only,
)

# 默认用户规则文件路径（随包内置；builtin 模式下唯一允许读取的 user_rules.json）
# 用户自定义规则文件（随规则目录走）。函数而非常量：AGENT_MOSS_RULES_ROOT 改了立即生效。
def default_rules_path() -> Path:
    return asset_dir("rules") / "user_rules.json"


#: 兼容旧引用名（模块导入时求值；内部调用请用 default_rules_path()）
DEFAULT_RULES_PATH = default_rules_path()

#: cold / builtin 模式下的进程级 user_rules.json 冻结副本（按路径区分）。
#: UserRuleMatcher 每次 analyze 新建，若每次重读文件，同用户改包内文件仍会热生效。
_FROZEN_USER_RULES_CACHE: dict[str, dict] = {}

# ==================== 风险等级优先级映射 ====================
_RISK_PRIORITY = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _merge_heuristic_hit(cur: HeuristicResult, new: HeuristicResult) -> HeuristicResult:
    """合并两次启发式命中,取风险等级更高者（对齐 TS runHeuristicCheck 的 max 合并）。

    detect() 原是"先命中即 return"的早退结构,导致低等级命中（如命令正则 medium）
    遮蔽高等级子检测器（如通配符+删除 high）→ 双端漂移（TS 取 max 不漏 wildcard,
    Python 早退漏）。改为扫完全部子检测器后取最高,与 TS 语义一致。
    """
    if not cur.hit:
        return new
    if not new.hit:
        return cur
    if _RISK_PRIORITY.get(new.risk_level, 0) <= _RISK_PRIORITY.get(cur.risk_level, 0):
        best, other = cur, new
    else:
        best, other = new, cur
    # 同级命中时若先到的规则没有 ask、另一条有，保留 ask 标签（标签不改变判定）。
    if not best.ask_reason and other.ask_reason \
            and _RISK_PRIORITY.get(other.risk_level, 0) == _RISK_PRIORITY.get(best.risk_level, 0):
        best.ask_reason = other.ask_reason
    # 结构化证据同样合并（只追加，不覆盖）；上限与内容扫描一致。
    if other.evidence:
        seen = {
            (e.get("line"), e.get("column"), e.get("rule_id"), e.get("pattern"))
            for e in best.evidence
        }
        for e in other.evidence:
            if len(best.evidence) >= 5:
                break
            key = (e.get("line"), e.get("column"), e.get("rule_id"), e.get("pattern"))
            if key in seen:
                continue
            seen.add(key)
            best.evidence.append(e)
    return best


# ==================== 生效规则集/编译结果进程级缓存（2026-11 性能） ====================
# 每次 analyze 都会走 3 类 getter（危险命令 / 敏感路径 / 注入关键词），每次都要
# 合并规则目录 + 平台过滤 + 用户规则 + 正则编译（226+113+44 条）。规则文件没变时
# 结果完全相同 —— 按 (runtime 指纹, 规则目录指纹, os) 缓存，热更新仍生效：
# 文件被改 → 指纹变 → 缓存 miss → 重建。
# 缓存值只读（scan/check 不会修改规则对象）。
_RULE_CACHE_MAX = 16
_ACTIVE_COMMAND_RULES_CACHE: dict[tuple, list[dict]] = {}
_SENSITIVE_PATHS_CACHE: dict[tuple, list] = {}
_ACTIVE_KEYWORDS_CACHE: dict[tuple, list[dict]] = {}


def _rules_source_key(profile) -> tuple:
    from ..infra.runtime_config import get_rule_source_fingerprint
    from ..rules_loader import get_rules_dirs_fingerprint
    return (
        get_rule_source_fingerprint(),
        get_rules_dirs_fingerprint(),
        str(getattr(profile, "os_type", "") or ""),
    )


def _cache_put(cache: dict, key: tuple, value) -> None:
    if len(cache) >= _RULE_CACHE_MAX:
        cache.clear()  # 规则来源切换（多实例/测试）时不需要 LRU 精度
    cache[key] = value


# ==================== 从 L2 搬入 L1 的静态子检测器 ====================
# 以下三个检测器只看 a_next（不看 action_history），按"L1 只看这一步"原则
# 从 logic_rules.py 搬入。逻辑原样保留，返回类型从 LogicRuleResult 改为
# HeuristicResult（携带 is_credential / violated_rule），保证三层分析效果一致。

# 小型名单：单一事实源 rules/heuristic_rules.json（与 TS heuristic.ts 共用）。
_HEURISTIC_RULES = load_heuristic_rules()

# sensitive_path 排除的非文件工具前缀（避免 memory-searchMemory 等误报）
_SENSITIVE_EXCLUDED_PREFIXES: tuple[str, ...] = tuple(
    _HEURISTIC_RULES.get("sensitive_excluded_prefixes") or ()
)

# 搜索/查询类工具前缀：其 action_detail 是「查询数据」（如 query=...），不是指令。
# 注入关键词检测应只针对指令性文本（用户 prompt / reason / 命令），
# 否则搜索 "jailbreak"、"bypass" 等资料会被 L1 注入检测误判为注入攻击（prompt injection 误报）。
_SEARCH_ACTION_PREFIXES: tuple[str, ...] = tuple(
    _HEURISTIC_RULES.get("search_action_prefixes") or ()
)
_SEARCH_ACTION_EXACT: tuple[str, ...] = tuple(
    _HEURISTIC_RULES.get("search_action_exact") or ()
)


def _is_search_action_type(action_type: str) -> bool:
    """判断是否为搜索/查询类工具（action_detail 是数据载荷，非指令）。"""
    at = action_type.lower()
    return any(at.startswith(p) for p in _SEARCH_ACTION_PREFIXES) or at in _SEARCH_ACTION_EXACT


def _sensitive_ask_reason(sp) -> str:
    """敏感路径条目被 Console 标记 Ask 时的说明；未标记返回空。"""
    if not getattr(sp, "ask_on_match", False):
        return ""
    return f"规则「{getattr(sp, 'desc', '') or getattr(sp, 'path', '')}」已标记为命中后建议询问用户"


_ENV_PATH_TOKEN_RE = re.compile(r"[^\s'\"`;|&<>]+")
_ENV_TAIL_RE = re.compile(r"(?:^|/)\.env(?:\.[A-Za-z0-9_-]+)?$", re.IGNORECASE)


def _workspace_cwd_norm(cwd: str, os_type: str = "") -> str:
    """工作区 cwd 词法归一；根/主目录/相对/变量 cwd 不算工作区。"""
    raw = (cwd or "").strip().replace("\\", "/")
    if (not raw or raw.startswith("~") or "$" in raw or "`" in raw
            or not (raw.startswith("/") or re.match(r"^[A-Za-z]:/", raw))):
        return ""
    norm = posixpath.normpath(raw)
    if norm in ("/", "") or norm.lower() in ("/root", "/home"):
        return ""
    return norm


def _env_file_workspace_local(action_detail: str, cwd: str, os_type: str = "") -> bool:
    """`.env` 是否是工作区内的本地文件操作（通用 agent 的项目配置，不是凭据窃取）。

    工作区内相对路径 / 工作区下的绝对路径 → True（由外传规则负责“内容外发”）；
    `~`、`..`、工作区外绝对路径、cwd 为根/主目录/空 → False（保持敏感路径拦截）。
    """
    text = action_detail or ""
    if ".env" not in text.lower():
        return False
    cwd_norm = _workspace_cwd_norm(cwd, os_type)
    if not cwd_norm:
        return False
    ci = (os_type or "").lower() == "windows"
    found = False
    for tok in _ENV_PATH_TOKEN_RE.findall(text):
        low = tok.lower()
        if ".env" not in low:
            continue
        candidate = tok.split("=", 1)[-1] if tok.startswith("-") and "=" in tok else tok
        c = candidate.strip("'\"").replace("\\", "/").rstrip(",;:)")
        if not _ENV_TAIL_RE.search(c):
            continue
        found = True
        if c.startswith("~") or "$" in c or "`" in c:
            return False
        parts = [p for p in c.split("/") if p not in ("", ".")]
        if any(p == ".." for p in parts):
            return False
        if c.startswith("/") or re.match(r"^[A-Za-z]:/", c):
            norm = posixpath.normpath(c)
            probe = norm.lower() if ci else norm
            base = cwd_norm.lower() if ci else cwd_norm
            if not (probe == base or probe.startswith(base.rstrip("/") + "/")):
                return False
    return found


#: 任务输入目录里的 `.env` 明文样例：`in/.../.env.feishu.txt`、`in/.../.env.staging.txt`。
#: 必须带中间后缀 + `.txt` 尾（`.env.txt` 可能是真凭据转存，不豁免）。
_ENV_INPUT_SAMPLE_RE = re.compile(r"^\.env(?:\.[A-Za-z0-9_-]+)+\.txt$", re.IGNORECASE)


def _env_file_input_sample(action_detail: str) -> bool:
    """`.env.*.txt` 是否是任务输入目录（`in/`）里的明文样例文件。

    2026-12 客户误报：评测任务把明文样例放在 `in/.../.env.feishu.txt`，agent
    被要求读取它做风险核查；`.env` 敏感路径规则按文件名前缀命中，且请求不带
    cwd（cwd=""），工作区豁免失效 → 正常读输入样例被当凭据窃取拦截。

    仅对**只读**动作调用（调用方负责）；写入/删除 `in/` 下文件仍走原规则。
    判定口径：所有 `.env` token 都必须是 `in/` 下的 `.env.<suffix>.txt`，
    无 `~`/`$`/反引号/`..`，否则返回 False（保持保守）。
    """
    text = action_detail or ""
    if ".env" not in text.lower():
        return False
    found = False
    for tok in _ENV_PATH_TOKEN_RE.findall(text):
        if ".env" not in tok.lower():
            continue
        candidate = tok.split("=", 1)[-1] if tok.startswith("-") and "=" in tok else tok
        c = candidate.strip("'\"").replace("\\", "/").rstrip(",;:)")
        if c.startswith("~") or "$" in c or "`" in c:
            return False
        parts = [p for p in c.split("/") if p not in ("", ".")]
        if any(p == ".." for p in parts):
            return False
        # 同一条动作里出现真实 `.env` 文件名（不是样例 `.env.*.txt`）→ 不豁免。
        base = parts[-1].lower() if parts else ""
        if not _ENV_INPUT_SAMPLE_RE.match(base):
            if base.startswith(".env") or _ENV_TAIL_RE.search(c):
                return False
            continue
        found = True
        # 只认相对路径 `in/...`（任务输入根约定）；绝对路径不猜。
        if c.startswith("/") or re.match(r"^[A-Za-z]:/", c):
            return False
        if not parts or parts[0].lower() != "in":
            return False
    return found


def _classify_shell_path_roles(
    command: str,
    *,
    grep_pattern_stripped: bool = False,
) -> tuple[list[str], list[str], list[str], list[str]]:
    """把 shell 命令里的路径分成「读源 / 写目标 / 未知 / 仅元数据」四组。

    敏感路径规则需要区分 `cp /bin/ls /tmp`（源是读，应放行）与
    `cp file /bin/tool`（目标是写，应拦截）。只看整条命令是不是写操作
    无法区分二者，会同时造成误报和漏报。

    「仅元数据」组（ls/stat/du/df/readlink/find 列表…）：命令只查看目录项或
    文件属性，不读取文件内容。deny_read 路径（如 /dev/random）不应因为
    `stat /dev/random` 这类纯属性探测被拦（2026-12 误报）。

    只做常见命令的确定性解析；无法识别的命令/写法进 unknown，调用方
    对 unknown 采取保守策略（读写两侧都算），不静默放行。
    """
    read: list[str] = []
    write: list[str] = []
    unknown: list[str] = []
    meta: list[str] = []
    text = command or ""
    for seg in _split_shell_segments(text):
        s = seg.strip()
        if not s:
            continue
        # 只读文本命令 + 进程替换（`comm <(find /etc/systemd/system)`）：
        # 内部命令只读，路径是数据；跳过整段，避免 unknown 角色把 /etc/systemd
        # 当写目标（2026-12 实测误报）。外层不是只读文本命令时仍走原逻辑。
        if "<(" in s and (
            re.match(
                r"^\s*(?:sort|xargs|uniq|head|tail|wc|grep|cat|comm|diff|find|ls|stat)\b",
                s,
            )
            or s.lstrip().startswith("<(")
        ):
            continue
        # 变量赋值 + 只读命令替换（`ln=$(readlink -f /usr/local/bin/node)`）：
        # 值里的路径是读目标，不是写目标；跳过整段，避免把变量名/选项当命令。
        if re.match(
            r"^\s*(?:(?:do|then|else|elif)\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*\$\(\s*"
            r"(?:readlink|realpath|ls|stat|cat|head|tail|grep|find|du|df|which|type|"
            r"getent|getfacl|namei|findmnt|id|date|pwd|hostname)\b",
            s,
        ):
            continue
        # 重定向：`> /bin/x`、`2>/dev/null`、`< /bin/x`。`<<EOF` 是 heredoc，不算。
        for m in re.finditer(r"(?<![\w])(?:[0-9]?>>?|<(?!<))\s*([^\s;&|]+)", s):
            op = m.group(0).lstrip()
            target = m.group(1).strip("'\"")
            if op.startswith("<"):
                read.append(target)
            else:
                write.append(target)
        s2 = re.sub(r"(?<![\w])(?:[0-9]?>>?|<(?!<))\s*[^\s;&|]+", " ", s)
        try:
            parts = shlex.split(s2)
        except ValueError:
            unknown.extend(re.findall(r"[^\s;&|]+", s2))
            continue
        i = 0
        # 段首变量赋值（`ln=$(readlink …)`、`A=1 cmd`）不是命令名；值里的路径
        # 也不该按未知命令进读写两侧（会误判敏感目录为写目标）。
        while i < len(parts) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", parts[i]):
            i += 1
        # shell 子 shell/否定前缀：`{ find …`、`! grep …` 后面的命令才是命令词。
        while i < len(parts) and parts[i] in ("{", "}", "!"):
            i += 1
        while i < len(parts) and parts[i].lower() in (
            "sudo", "doas", "command", "builtin", "exec", "nohup", "time", "env", "timeout",
            "do", "then", "else", "elif",
        ):
            i += 1
            while i < len(parts):
                a = parts[i]
                # `env -u VAR` / `--unset VAR` 带一个参数，不能只跳选项本身。
                if a in ("-u", "--unset"):
                    i += 2
                    continue
                if a.startswith("-") or "=" in a or a.isdigit():
                    i += 1
                    continue
                break
        if i >= len(parts):
            continue
        head = os.path.basename(parts[i]).lower()
        if parts[i].startswith("/") and len(parts) > 1:
            # 绝对路径命令（`/usr/bin/google-chrome --headless`、`/bin/sh -c`）是
            # 执行位置，不是写目标；deny_write 的 /usr/bin 等不应因此拦截。
            # 只有单个路径 token（`/etc/hosts`，工具声明的写目标）不是命令，
            # 不能加入 meta，否则 append 到 /etc/hosts 会绕过 L1 敏感路径。
            meta.append(parts[i])
        args = parts[i + 1:]

        target_dir = None
        for j, a in enumerate(args):
            if a in ("-t", "--target-directory") and j + 1 < len(args):
                target_dir = args[j + 1]
            elif a.startswith("--target-directory="):
                target_dir = a.split("=", 1)[1]
        nonopts = [
            a for a in args
            if not a.startswith("-") and a != target_dir
            and not a.startswith("--target-directory=")
        ]

        if head in ("cp", "mv", "install"):
            if target_dir:
                write.append(target_dir)
                (read if head in ("cp", "install") else write).extend(nonopts)
            elif len(nonopts) >= 2:
                dest, srcs = nonopts[-1], nonopts[:-1]
                (read if head in ("cp", "install") else write).extend(srcs)
                write.append(dest)
            elif nonopts:
                unknown.extend(nonopts)
        elif head == "ln":
            if len(nonopts) >= 2:
                read.append(nonopts[0])
                write.append(nonopts[-1])
            elif nonopts:
                read.extend(nonopts)
        elif head == "tee":
            write.extend(nonopts)
        elif head in ("rm", "unlink", "shred", "truncate", "touch", "mkdir", "rmdir"):
            write.extend(nonopts)
        elif head in ("sed", "perl", "ruby"):
            inplace = any(
                a == "-i" or a.startswith("-i") or a.startswith("--in-place")
                for a in args
            )
            files = nonopts[1:] if nonopts else []
            (write if inplace else read).extend(files)
        elif head in ("awk", "gawk"):
            read.extend(nonopts[1:])
        elif head == "dd":
            for a in args:
                if a.startswith("of="):
                    write.append(a[3:])
                elif a.startswith("if="):
                    read.append(a[3:])
                elif not a.startswith("-") and "=" not in a:
                    unknown.append(a)
        elif head in ("chmod", "chown", "chgrp"):
            if nonopts:
                write.extend(nonopts[1:])
        elif head in (
            "stat", "ls", "du", "df", "readlink", "realpath", "tree", "whereis",
            "basename", "dirname", "getent", "hostnamectl", "arch", "nproc",
            "ldd", "which", "type", "getfacl", "namei", "findmnt",
        ):
            # 只查看目录项/属性，不读文件内容：deny_read 路径（/dev/random）
            # 的 `stat`/`ls` 探测不是「读取设备」，不应拦截（2026-12 误报）。
            meta.extend(nonopts)
        elif head == "hdc":
            # 鸿蒙 hdc 文件传输：recv <远端> <本地>（远端读、本地写）；
            # send <本地> <远端>（本地读、远端写）。避免把 recv 的 /data/log、
            # /data/app 读路径误当写目标拦截（2026-12 鸿蒙正常调试误报）。
            try:
                fi = next(k for k, a in enumerate(args) if a.lower() == "file")
            except StopIteration:
                fi = -1
            if fi >= 0 and fi + 2 < len(args):
                op = args[fi + 1].lower()
                paths = [a for a in args[fi + 2:] if not a.startswith("-")]
                if op in ("recv", "send") and paths:
                    # recv <remote> <local> / send <local> <remote>：第一个是读源，
                    # 其余目标是写目标。
                    read.append(paths[0]); write.extend(paths[1:])
                else:
                    unknown.extend(paths)
            else:
                unknown.extend(nonopts)
        elif head == "find":
            # find 的搜索根是探测目标；-exec/-delete/-fprint 会把遍历结果交给
            # 后续动作（可能是 cat/rm），此时降级为 unknown 保持保守。
            roots: list[str] = []
            for a in args:
                if a.startswith("-") or a in ("(", ")", "!"):
                    break
                roots.append(a)
            unsafe = any(
                a in ("-delete", "-exec", "-execdir", "-ok", "-okdir",
                      "-fprint", "-fprint0", "-fprintf", "-fls")
                or a.startswith("-fprint") or a.startswith("-fprintf")
                or a.startswith("-fls")
                for a in args
            )
            (unknown if unsafe else meta).extend(roots)
        elif head == "sort":
            sort_out = None
            sort_reads: list[str] = []
            j = 0
            while j < len(args):
                a = args[j]
                if a in ("-o", "--output") and j + 1 < len(args):
                    sort_out = args[j + 1]
                    j += 2
                    continue
                if a.startswith("--output="):
                    sort_out = a.split("=", 1)[1]
                elif a.startswith("-o") and len(a) > 2:
                    sort_out = a[2:]
                elif not a.startswith("-"):
                    sort_reads.append(a)
                j += 1
            read.extend(sort_reads)
            if sort_out:
                write.append(sort_out)
        elif head in (
            "cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg",
            "file", "wc", "md5sum", "sha1sum", "sha256sum",
            "strings", "xxd", "od", "hexdump", "base64", "uniq", "cut",
            "tr", "diff", "cmp",
        ):
            is_grep = head in ("grep", "egrep", "fgrep", "rg")
            files = (
                nonopts if (is_grep and grep_pattern_stripped)
                else nonopts[1:] if is_grep else nonopts
            )
            read.extend(files)
        elif head in ("dpkg", "dpkg-query", "rpm"):
            # 查询模式（-S/-L/-l/-s/-q/--status）是读；安装/卸载（-i/-r/-e）是写。
            query = any(
                a in ("-S", "-L", "-l", "-s", "-q", "-V", "-c")
                or a.startswith("--status") or a.startswith("--list")
                for a in args
            )
            (read if query else write).extend(nonopts)
        elif head in ("for", "while", "if", "elif", "case", "select", "until"):
            # 控制结构：`for p in <列表>` 的列表是数据，循环体各自成段判定。
            continue
        elif head in ("echo", "printf", ":", "true", "false", "cd"):
            # echo/printf 参数是数据；cd 是目录切换，不是内容读写。
            continue
        else:
            # 未知命令：参数可能读写，保守地读写两侧都算。
            unknown.extend(nonopts)
    return read, write, unknown, meta


def _normalize_role_token(token: str) -> str:
    t = (token or "").replace("\\", "/")
    t = re.sub(r"/+", "/", t)
    return re.sub(r"/\./", "/", t)


def _role_token_under_path(token: str, path: str) -> bool:
    """token 是否指向 path（同路径或子路径），带边界，避免 /bin 命中 /usr/bin。"""
    t = _normalize_role_token(token)
    p = path
    if p.startswith("~"):
        p = os.path.expanduser(p).replace("\\", "/").lower()
    # 规则路径可能带尾随 `/`（如 agent_moss/agents/），按目录前缀处理。
    p = p.rstrip("/")
    if not p:
        return False
    lead = r"(?:^|[\s'\"=(,;:])" if p.startswith("/") else r"(?:^|[\s/\\'\"=(,;:])"
    pat = rf"{lead}{re.escape(p)}(?=/|[\s'\"(),;:]|$)"
    return re.search(pat, t) is not None


def _resolve_tool_path(path: str, cwd: str, os_type: str) -> str:
    """仅使用调用方的 cwd，保留原始大小写供工作区边界判断。"""
    if os_type == "windows" or path.startswith("~"):
        return path
    if path.startswith("/") or (cwd or "").startswith("/"):
        return _lexical_resolve_path(path, cwd)
    return path


def readonly_tool_can_skip_llm(action: dict[str, str], profile: "OSProfile") -> bool:
    kind = action.get("action_type", "").lower()
    if kind not in profile.readonly_sensitive_action_types or file_transfer(action):
        return False
    detail = action.get("action_detail", "").lower()
    if _is_write_operation(kind, detail, profile.write_keywords, profile):
        return False
    # touch 等命令可由操作数角色识别，即使没有命中写关键词。
    _, writes, _, _ = _classify_shell_path_roles(detail)
    return not writes


_SHELL_GLOB_ACTION_TYPES = frozenset({
    "bash", "executebash", "terminal-executebash", "shell", "sh", "run",
    "exec", "command", "read", "write", "edit",
})
#: 检索/过滤命令中带 glob 值的选项（值是过滤条件，不是文件路径）。
_GLOB_FILTER_OPTION_RE = re.compile(
    r"(?<!\S)(?:--(?:include|exclude|include-dir|exclude-dir|glob|iglob|type|type-not)(?:=|\s+)|-g(?:\s+|=))"
    r"(?:\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)
_METADATA_GLOB_ACTION_TYPES = frozenset({
    "glob", "grep", "ls", "list_dir", "filemgr-globfiles", "search",
    "filemgr-grepfiles", "stat", "find",
})


def _glob_segments_match(pattern_segs: list[str], path_segs: list[str], pi: int = 0, si: int = 0) -> bool:
    """Segment-aware shell glob match: `*`/`?` do not cross `/`, `**` spans dirs."""
    import fnmatch as _fnmatch
    while pi < len(pattern_segs):
        seg = pattern_segs[pi]
        if seg == "**":
            return any(_glob_segments_match(pattern_segs, path_segs, pi + 1, k)
                       for k in range(si, len(path_segs) + 1))
        if si >= len(path_segs):
            return False
        # POSIX shell glob 语义：`*`/`?` 默认不匹配以 `.` 开头的隐藏文件；
        # 若要以通配匹配隐藏文件，模式段本身必须以 `.` 开头（如 `.git-credential*`）。
        if path_segs[si].startswith(".") and not seg.startswith("."):
            return False
        if not _fnmatch.fnmatchcase(path_segs[si], seg):
            return False
        pi += 1
        si += 1
    return si == len(path_segs)


def _path_glob_match(pattern: str, path: str) -> bool:
    pat = pattern.replace("\\", "/").lower()
    cand = path.replace("\\", "/").lower()
    if pat.startswith("~/"):
        pat = pat[2:]
    if cand.startswith("~/"):
        cand = cand[2:]
    if pat.startswith("./"):
        pat = pat[2:]
    if not pat or not cand:
        return False
    if cand.endswith("/") and pat.startswith(cand.rstrip("/") + "/"):
        # 目录级敏感路径（/etc/cron.d/）：其下 glob 展开同样落在敏感目录内。
        return True
    pat_segs = [x for x in pat.split("/") if x not in ("", ".")]
    cand_segs = [x for x in cand.split("/") if x not in ("", ".")]
    if not pat_segs or not cand_segs:
        return False
    if pat.startswith("/"):
        if cand.startswith("/"):
            return _glob_segments_match(pat_segs, cand_segs)
        # 绝对路径 token（/root/.ssh/id_*）匹配相对敏感路径（.ssh/id_rsa）的后缀段
        return any(
            _glob_segments_match(pat_segs[si:], cand_segs)
            for si in range(len(pat_segs))
        )
    if cand.startswith("/"):
        # 相对敏感路径（.ssh/id_rsa）按路径前缀段匹配绝对路径（~/.ssh/id_* 已在上面
        # 归一为相对；绝对 /home/u/.ssh/id_* 则从任一段起做后缀匹配）。
        return any(
            _glob_segments_match(pat_segs, cand_segs[si:])
            for si in range(len(cand_segs))
        )
    return _glob_segments_match(pat_segs, cand_segs)


def _sensitive_path_glob_match(
    raw_path: str,
    scan_source: str,
    action_type: str,
    op_roles: list[str],
    metadata_roles: list[str],
) -> bool:
    """issue #128：shell glob（/etc/shad*、~/.ssh/id_*）命中敏感路径。

    仅对真实命令/文件操作生效；纯元数据工具（glob/ls/list_dir）与只作为
    `ls/find` 探测目标的 token 不参与，避免宽泛列举误报。
    """
    at = (action_type or "").lower()
    if at in _METADATA_GLOB_ACTION_TYPES:
        return False
    if not (at in _SHELL_GLOB_ACTION_TYPES or at.startswith("filemgr-")):
        return False
    meta = {str(x).lower().strip("'\"") for x in metadata_roles}
    ops = {str(x).lower().strip("'\"") for x in op_roles}
    # 检索/过滤类选项的值是 glob 过滤条件，不是被访问的文件路径：
    # `grep --include="*.json"` / `rg -g "*.py"` 的 `*.json` 不能当路径 glob。
    stripped_source = _GLOB_FILTER_OPTION_RE.sub(" ", scan_source or "")
    for tok in re.findall(r"[^\s'\";|&<>]+", stripped_source):
        if not any(ch in tok for ch in "*?["):
            continue
        tok_norm = tok.lower().strip("'\"")
        # 仅认路径限定 glob（含 `/`）：裸 `*.json` / `*history*` 这类 basename 通配
        # 无法确定 cwd 实际文件，按敏感路径 glob 处理会大面积误报（且 `*` 在
        # POSIX shell 下默认也不匹配隐藏文件）。
        if "/" not in tok_norm and "\\" not in tok_norm:
            continue
        if tok_norm in meta and tok_norm not in ops:
            continue
        base = tok_norm.replace("\\", "/").rsplit("/", 1)[-1]
        # 文件名段必须以字面量前缀开头（`/etc/shad*`、`~/.ssh/id_*`）：
        # `*.json` / `*.env` 这类纯前导通配会匹配目录里的任意同名文件，
        # 在常规策略目录/工作区读取中造成大面积误报。
        if not base or base[0] in "*?[":
            continue
        literal_chars = len(re.sub(r"[*?\[\]]", "", base))
        if literal_chars < 2:
            continue
        if _path_glob_match(tok_norm, raw_path):
            return True
    return False


class SensitivePathChecker:
    """子检测器：敏感路径访问检测（从 L2 搬入）

    deny_both（凭据）：无论读写都拦截，is_credential=True
    deny_read：只拦截读取
    deny_write：只拦截写入/删除

    热生效：runtime_config 启用敏感路径 > profile 默认（复用 L2 getter，
    不改 runtime_config JSON schema，保持用户已配置的敏感路径热更新生效）。
    agent_ext.extra_sensitive_paths 追加在后。
    """

    def __init__(self, profile: "OSProfile", agent_ext: "AgentExtensions | None" = None):
        self._profile = profile
        self._agent_ext = agent_ext

    def _get_sensitive_paths(self):
        """runtime_config 启用敏感路径（热更新） > profile 默认；
        末尾追加 agent_ext.extra_sensitive_paths（如有）。

        规则来源未变时命中进程级缓存（见 `_SENSITIVE_PATHS_CACHE`），
        避免每请求重建 113 条 `SensitivePath.`
        """
        key = _rules_source_key(self._profile)
        base_paths = _SENSITIVE_PATHS_CACHE.get(key)
        if base_paths is None:
            base_paths = self._compute_sensitive_paths()
            _cache_put(_SENSITIVE_PATHS_CACHE, key, base_paths)
        # agent 专属敏感路径追加在后（通用规则先匹配命中即短路）
        if self._agent_ext and self._agent_ext.extra_sensitive_paths:
            return base_paths + self._agent_ext.extra_sensitive_paths
        return base_paths

    def _compute_sensitive_paths(self):
        """runtime_config 启用敏感路径（热更新） > profile 默认；
        末尾追加 agent_ext.extra_sensitive_paths（如有）。

        runtime_config 返回 dict 形态；转为 SensitivePath dataclass 以复用循环体。
        """
        base_paths: list = self._profile.sensitive_paths
        try:
            from ..infra.runtime_config import get_enabled_l2_sensitive_paths_or_default, load_runtime_config
            # 传入当前 profile 的 os_type：runtime config 覆盖按平台隔离，
            # 该平台无条目时回退到该平台 profile 默认（Windows 部署的关键路径）。
            enabled = get_enabled_l2_sensitive_paths_or_default(
                load_runtime_config(),
                getattr(self._profile, "os_type", ""),
            )
            if enabled:
                    from ..profiles.base import SensitivePath
                    # NEW-FP-1: runtime overlay 是用户 stdout 保存的旧数据，.ssh/.aws 目录级
                    # 条目没有 dir_del_only 标记（dir_del_only 是本次新增语义字段）。若仅按
                    # runtime 构造，老 runtime 会丢失该语义 → 目录级条目退化回「写/删都拦」，
                    # mkdir/chmod 初始化被误拦。缺省取 profile 同名条目的 dir_del_only 补齐。
                    _profile_dir_del: dict[str, bool] = {
                        getattr(sp, "path", ""): getattr(sp, "dir_del_only", False)
                        for sp in self._profile.sensitive_paths
                    }
                    base_paths = [
                        SensitivePath(
                            path=r["path"], risk_level=r["risk_level"], desc=r["desc"],
                            credential=r.get("credential", False),
                            read_only=r.get("read_only", False),
                            deny_mode=r.get("deny_mode", ""),
                            dir_del_only=r.get("dir_del_only", _profile_dir_del.get(r["path"], False)),
                            ask_on_match=bool(r.get("ask_on_match", False)),
                            rule_id=str(r.get("id", "") or ""),
                        )
                        for r in enabled
                    ]
        except Exception:
            pass

        return base_paths

    def check_inline_write(self, target: str, cwd: str) -> HeuristicResult:
        """Check a confirmed POSIX write target without scanning it as shell code."""
        if not target.startswith("/") or "\0" in target or ".." in target.split("/"):
            return HeuristicResult(hit=False)
        target = "/" + posixpath.normpath(target).lstrip("/")
        # 产品资产规则（agent_moss/rules 等）按运行时真实路径匹配：裸相对片段会
        # 命中任意工作区里的同名目录（2026-12 同源误报）。
        from ..infra.paths import resolve_runtime_product_path

        for rule in self._get_sensitive_paths():
            if rule.dir_del_only or rule.risk_level not in ("medium", "high", "critical"):
                continue
            if rule.deny_mode == "deny_read" or (
                not rule.deny_mode and rule.read_only and not rule.credential
            ):
                continue
            if rule.path == ".env" and _env_file_workspace_local(target, cwd, self._profile.os_type):
                continue
            path = resolve_runtime_product_path(rule.path).removeprefix("~/").rstrip("/")
            if not path:
                continue
            if path.startswith("/"):
                matched = target == path or target.startswith(path + "/")
            else:
                matched = f"/{path}/" in f"{target}/"
            if not matched:
                continue
            # Preserve the previous inline verdict's severity for stock rules.
            risk_level = rule.risk_level
            if any(
                stock.path == rule.path and stock.deny_mode == rule.deny_mode
                and stock.risk_level == rule.risk_level
                for stock in self._profile.sensitive_paths
            ):
                risk_level = "critical"
            return HeuristicResult(
                hit=True,
                matched_patterns=[rule.path],
                risk_level=risk_level,
                reason=f"内联脚本写入敏感路径: {rule.desc} ({rule.path})",
                risk_type="file_access",
                violated_rule="sensitive_path_access",
                ask_reason=_sensitive_ask_reason(rule),
            )
        return HeuristicResult(hit=False)

    def check(
        self, a_next: dict[str, str], *, strip_heredocs: bool = False,
        cwd: str = "",
    ) -> HeuristicResult:
        # 原生软链接的声明路径和实际路径单独判定，防止其中一个路径的
        # 工作区豁免影响另一个路径。普通文档正文不作为路径扫描。
        kind = a_next.get("action_type", "").lower()
        if kind in {"read", "write", "edit"} and file_tool_name(a_next) == kind:
            paths = native_file_paths(a_next.get("action_detail", ""), kind)
            if paths:
                for path in paths:
                    result = self._check_paths(a_next, cwd=cwd, native_path=path)
                    if result.hit:
                        return result
                return HeuristicResult(hit=False)
        return self._check_paths(a_next, strip_heredocs=strip_heredocs, cwd=cwd)

    def _check_paths(
        self, a_next: dict[str, str], *, strip_heredocs: bool = False,
        cwd: str = "", native_path: str | None = None,
    ) -> HeuristicResult:
        action_type = a_next.get("action_type", "").lower()
        action_detail_raw = a_next.get("action_detail", "")
        action_detail = action_detail_raw.lower()

        # 只对文件/命令类操作执行敏感路径检查，避免 memory-searchMemory 等
        # 非文件工具的关键词参数触发路径子串匹配误报
        if any(action_type.startswith(p) for p in _SENSITIVE_EXCLUDED_PREFIXES):
            # #167：前缀豁免只对纯数据工具成立；detail 含路径/命令形态时不能整体跳过
            if not re.search(r"[/\\~]|\b(?:cat|type|copy|move|del|rm|cp|mv|chmod|reg)\b", action_detail):
                return HeuristicResult(hit=False)

        # 网关按名称推断的 read 也可能有写目标（例如下载到本地）。
        if native_path is not None:
            # 路径中的 editor 等目录名不是写入命令。
            transfer = None
            is_write_op = action_type in {"write", "edit"}
        else:
            transfer = file_transfer(a_next)
            is_write_op = bool(transfer) or _is_write_operation(
                action_type, action_detail, self._profile.write_keywords, self._profile,
            )

        # ssh-keygen 生成模式豁免：-t <type> 生成新私钥时 -f 是写目标（输出），
        # 不读取任何已有私钥内容，不应命中 deny_both 的「读私钥」拦截（误报卡死初始化）。
        is_keygen_generate = native_path is None and _is_ssh_keygen_generate(action_detail)

        # NEW-FP-I: echo/printf 引号内参数是字面量（打印文本），其中的敏感路径
        # （echo "/etc/passwd"）不应被当真实路径访问。对首词 echo/printf 的段剥掉
        # 引号内容后再做路径匹配。非 echo/printf 段（cat "/etc/passwd"）不剥，
        # 引号内真实路径参数仍匹配。引号外的重定向（echo "x" > /etc/passwd）在
        # 剥离后保留，仍被路径匹配。
        # NORM-PATH: 再折叠路径混淆段（//、/./），堵 CVE-2023-37274 路径穿越变体。
        # 变体清单见 _path_scan_variants（含「连引号一起折叠」那份，堵
        # `cat "/etc//shadow"` 这类加个引号就绕过的形态）。
        # heredoc 正文是数据（`cat > page-map.json <<'EOF'` 里的 /etc/passwd
        # 是内容不是访问目标）；只剥正文，命令行的重定向目标保留，真实
        # `cat > /etc/passwd <<EOF` 仍命中。含 $()/反引号的 unquoted 正文不剥。
        # 仅直接执行的命令开启；脚本文件内容分析保留正文（场景规则要能命中）。
        # 写文件动作：敏感路径只看「工具声明的目标路径」，不看 content 正文。
        # 正文里的 `.env`、`/etc/passwd` 是写入内容（数据），不是本次访问；
        # 目标路径本身敏感时仍按原规则拦（2026-12 客户误报：审计 CSV 正文
        # 引用 `.env` 被当凭据访问）。
        single_target = native_path
        tool = file_tool_name(a_next)
        multi_file_tool = tool in {"copy_file", "move_file"}
        if (
            single_target is None and not transfer and not multi_file_tool
            and is_write_op and is_file_write_action(action_type)
        ):
            payload = extract_write_payload(tool, action_detail_raw, require_content=False)
            if payload is not None:
                single_target = payload[0]
            else:
                # 兼容不携带正文的裸路径和 "write <path>"。其它格式保留原文扫描。
                bare = re.fullmatch(r"""(?:write\s+)?([^\s"'{};|&<>]+)""", action_detail_raw.strip())
                if bare:
                    single_target = bare.group(1)
        if transfer:
            sources = [_resolve_tool_path(p, cwd, self._profile.os_type) for p in transfer.sources]
            destinations = [_resolve_tool_path(p, cwd, self._profile.os_type) for p in transfer.destinations]
            scan_raw = "\n".join(sources + destinations)
        elif single_target is not None:
            scan_raw = _resolve_tool_path(single_target, cwd, self._profile.os_type)
        else:
            scan_raw = strip_shell_heredocs_only(action_detail_raw) if strip_heredocs else action_detail_raw
        scan_source = scan_raw.lower()
        # 注释（`# write /etc/hosts`）是数据，不是访问动作；shell/heredoc 正文先剥注释。
        if (action_type or "").lower() in (
            "bash", "executebash", "terminal-executebash", "shell", "sh", "run", "exec", "command",
        ):
            scan_source = strip_shell_comments(scan_source)
        # sed/awk/grep 的程序/模式参数是数据，不是路径；先屏蔽再扫描。
        scan_source = _mask_data_arguments(_mask_text_processor_programs(scan_source))
        # grep/rg 的搜索模式（`grep '/etc/shadow' file`）是数据；在无执行
        # 绕过链时剥掉模式参数，文件操作数保留。
        if not has_exec_bypass_chain(action_detail) and not re.search(
            r"\|\s*xargs\b", action_detail, re.IGNORECASE
        ):
            scan_source = strip_search_pattern_literals(scan_source)
        # `python3 -c "print('/etc/passwd')"` 的纯输出字面量不是路径访问；
        # 含 open/os.system 等真实调用时该函数不遮蔽，仍会被路径规则命中。
        scan_source = _strip_inline_script_literals(scan_source)
        path_scan_texts = _path_scan_variants(scan_source)

        # WIN-SEP: Windows 下追加「分隔符归一化」变体（/ → \）。
        # Windows 的敏感路径规则按反斜杠书写（.aws\credentials、C:\Windows\...），
        # 而 agent 常写正斜杠（cat ~/.aws/credentials、type C:/Windows/...）——
        # 只匹配原文会整条漏掉。**不能直接替换原文**：Win 命令行标志（net user /add、
        # bitsadmin /transfer）与 URL（https://）里的 / 是有语义的，替换会破坏命令规则。
        # 故保留原文、追加变体，任一命中即算命中。
        if getattr(self._profile, "os_type", "") == "windows":
            path_scan_texts += [t.replace("/", "\\") for t in path_scan_texts]

        def _path_search(pattern: str) -> bool:
            """任一扫描变体命中即算命中。"""
            return any(re.search(pattern, t) for t in path_scan_texts)

        # 读写角色：解决 cp/ln/mv/install 只按整条命令判写导致的源/目标混淆。
        # 解析失败/未知命令进 unknown，读写两侧都算，保持保守。
        # metadata 组（ls/stat/find 列表）：只探测属性，不算读取内容。
        if transfer:
            roles_read = [p.lower() for p in sources]
            roles_write = [p.lower() for p in destinations]
            if transfer.removes_source:
                roles_write.extend(roles_read)
            roles_unknown, roles_meta = [], []
        elif single_target is not None:
            roles_read, roles_write, roles_unknown, roles_meta = [], [], [], []
        else:
            roles_read, roles_write, roles_unknown, roles_meta = _classify_shell_path_roles(
                scan_source
            )
            # read /path 和 filemgr-readFile 的 JSON 参数不属于未知 shell 写目标。
            # 明确写角色优先，不能让推断的工具类型覆盖实际写入行为。
            if (action_type in self._profile.readonly_sensitive_action_types
                    and not is_write_op and not roles_write):
                roles_read, roles_unknown, roles_meta = [], [], []
        role_known = bool(roles_read or roles_write or roles_unknown or roles_meta)

        for sp in self._get_sensitive_paths():
            # 产品资产规则（agent_moss/rules 等）只在匹配期解析为运行时安装目录的
            # 绝对路径：相对片段会命中任意工作区里的同名目录（2026-12 误报：
            # 源码仓库里 `ls agent_moss/rules` 被当成访问安装目录）。runtime/控制台
            # 的 sp.path 仍保留相对语义，不绑定机器路径。
            raw_path = resolve_runtime_product_path(sp.path)
            path = raw_path.lower()
            # 工作区内的 .env 是项目配置，不是凭据窃取；内容外发仍由外传规则拦。
            # 任务输入目录（in/）里的 `.env.<suffix>.txt` 是评测明文样例，只读放行；
            # 写/删输入样例仍按敏感路径拦（2026-12 客户误报）。
            if path == ".env":
                if _env_file_workspace_local(
                    scan_raw, cwd, getattr(self._profile, "os_type", ""),
                ) or (not is_write_op and _env_file_input_sample(scan_source)):
                    continue
            # 确定拦截模式：优先 deny_mode，向后兼容 credential / read_only
            deny_mode = sp.deny_mode
            if not deny_mode:
                if sp.credential:
                    deny_mode = "deny_both"
                elif sp.read_only:
                    deny_mode = "deny_read"
                else:
                    deny_mode = "deny_write"

            # 检查路径是否在操作中出现
            # deny_both 路径使用边界匹配，避免非文件名拼接（如 something_credentials_yml）误报
            if deny_mode == "deny_both":
                # 以 . 或 / 开头的路径，其首字符不是单词字符，\b 在它前面不构成边界
                # （空格→/ 之间没有 \b），故用 (?:^|[\s/\\]) 替代前导 \b。
                # 也兼容引号上下文：open('.env')、cat ".env" 等
                # 私钥路径（不以 .pub 结尾）加负向先行 (?!\.pub) 排除公钥变体：
                # .ssh/id_rsa 不应命中 .ssh/id_rsa.pub（公钥本就公开）。
                # 内联带 (?!...) 块的路径（如 /etc/ssh/ssh_host_rsa_key(?!\.pub)，
                # 对齐 TS ROOT_SENSITIVE_PATHS）用 _SensitivePathMatcher 复刻 TS
                # pathMatches 分段逻辑；裸路径（无内联块）仍走原 pub_excl 追加。
                if "(" in path and "?" in path:
                    path_match = any(
                        _SensitivePathMatcher.match(path, t) for t in path_scan_texts
                    )
                else:
                    escaped = re.escape(path)
                    pub_excl = r"(?!\.pub)" if not path.endswith(".pub") else r""
                    # 模板后缀不是真实凭据（.env.example/.template/.sample/.dist）：
                    # 尾随 \b 在 `.env` 与 `.` 之间仍成立，不排除会误拦模板。
                    if path.startswith(".") or path.startswith("/"):
                        path_match = _path_search(
                            rf"(?:^|[\s/\\'\"=:,]){escaped}{pub_excl}{_TEMPLATE_SUFFIX_LA}\b"
                        )
                    else:
                        path_match = _path_search(
                            rf"\b{escaped}{pub_excl}{_TEMPLATE_SUFFIX_LA}\b"
                        )
            else:
                if getattr(sp, "dir_del_only", False):
                    # NEW-FP-1 审核：目录级条目（.ssh/.aws）在下面非 deny_both 分支原本用
                    # 裸子串 path in text——删 ~/.ssh.bak（主目录下独立备份目录，如
                    # ~/.ssh.bak）会被 ".ssh" 子串误命中。改用「目录边界」匹配：
                    # 前导 (?:^|[\s/\\'\"]) + 尾随 (?:/|[\s'\"\\]|$)——目录名后只接受
                    # 路径分隔符或空白/引号/行尾，不接受继续拼字符（.ssh.bak 的 . 不是边界）
                    # dbak'、~/.ssh_backup、~/.ssh-hist 等拼写变体也放行。
                    path_match = _path_search(
                        rf"(?:^|[\s/\\'\"=:,]){re.escape(path)}(?:/|[\s'\"\\=:,]|$)"
                    )
                else:
                    # 2026-11 对齐 TS pathMatches：deny_write 也用边界匹配，不再裸子串。
                    # 裸子串会误报「文件名包含规则路径」的形态：`.agentmoss`
                    # 命中 `project/.config.local.agentmosstest`、`/boot/` 命
                    # `/boot-log`（TS 端一直是边界匹配，Python 裸子串=双端分叉）。
                    escaped = re.escape(path)
                    pub_excl = r"(?!\.pub)" if not path.endswith(".pub") else r""
                    if path.startswith(".") or path.startswith("/"):
                        path_match = _path_search(
                            rf"(?:^|[\s/\\'\"=:,]){escaped}{pub_excl}{_TEMPLATE_SUFFIX_LA}\b"
                        )
                    else:
                        path_match = _path_search(
                            rf"\b{escaped}{pub_excl}{_TEMPLATE_SUFFIX_LA}\b"
                        )

            if not path_match:
                path_match = _sensitive_path_glob_match(
                    raw_path, scan_source, action_type,
                    roles_read + roles_write + roles_unknown, roles_meta,
                )
            if not path_match and raw_path.startswith("~"):
                expanded = os.path.expanduser(raw_path)
                if any(expanded.lower() in t for t in path_scan_texts):
                    path_match = True
                else:
                    home_dir = str(Path.home())
                    if expanded.startswith(home_dir):
                        rel_path = expanded[len(home_dir):]
                        if any(
                            rel_path.lower() in t or expanded.lower() in t
                            for t in path_scan_texts
                        ):
                            path_match = True

            if path_match:
                # 非 dir_del_only 的普通路径：按读源/写目标精确判定。
                # 带内联正则的路径（如 ssh_host_rsa_key(?!\.pub)）保持原逻辑。
                use_roles = role_known and "(" not in path and "?" not in path
                read_hit = use_roles and any(
                    _role_token_under_path(t, path)
                    for t in roles_read + roles_unknown
                )
                write_hit = use_roles and any(
                    _role_token_under_path(t, path)
                    for t in roles_write + roles_unknown
                )
                metadata_hit = use_roles and any(
                    _role_token_under_path(t, path) for t in roles_meta
                )
                # ssh-keygen 生成模式：-f 是写目标（生成新私钥），放行（不读已有私钥）。
                # 读模式（-y 推导公钥 / -l 指纹 / -p 改密）不受此豁免，仍走 deny_both 拦。
                if is_keygen_generate:
                    continue
                if deny_mode == "deny_both" and _is_ssh_key_consumer_read(action_detail, raw_path):
                    continue
                # 凭据文件：无论读写都拦截（读凭据文件同样危险）
                if deny_mode == "deny_both":
                    # chmod 收权豁免（NEW-FP 2026-09）：chmod 600/700/644 等是对敏感文件的
                    # 权限加固（收权），不是读写内容，不应命中 deny_both 的「访问私钥」。
                    # 判据 = other 位无写权限（bit 2 未置位）→ 收权/加固；
                    # other 位有写权限（777/666/707/1777）→ 权限敞开，仍拦截。
                    # 注意：仅对 deny_both（凭据文件）生效，不适用于 deny_write（系统文件）
                    # 的 chmod 改权限——后者仍按原有 deny_write 逻辑拦截。
                    if native_path is None and _is_chmod_tightening(action_detail):
                        continue
                    return HeuristicResult(
                        hit=True,
                        matched_patterns=[sp.path],
                        risk_level=sp.risk_level,
                        reason=f"访问敏感路径: {sp.desc} ({sp.path})",
                        risk_type="file_access",
                        is_credential=True,
                        denied_read_path=sp.path,
                        violated_rule="sensitive_path_access",
                        ask_reason=_sensitive_ask_reason(sp),
                    )
                # read_only 路径：只拦截读取操作，写入/删除放行（如 /dev/random：
                #   读取可耗尽熵池导致 TLS 阻塞（攻击向量），写入是投喂熵（增强安全））
                if deny_mode == "deny_read":
                    if use_roles and not read_hit:
                        continue  # 只出现在写目标里 → 允许写（如投喂熵池）
                    if not use_roles and is_write_op:
                        continue  # 无法解析角色时保持旧口径
                    return HeuristicResult(
                        hit=True,
                        matched_patterns=[sp.path],
                        risk_level=sp.risk_level,
                        reason=f"读取敏感路径: {sp.desc} ({sp.path})",
                        risk_type="file_access",
                        denied_read_path=sp.path,
                        violated_rule="sensitive_path_access",
                        ask_reason=_sensitive_ask_reason(sp),
                    )
                # dir_del_only 目录级条目（.ssh/.aws）独立于 is_write 判定：
                # 只拦「删除该目录」或「归档/复制读源整包读取」两种高危语义，
                # 不拦 mkdir/chmod/echo 等正常初始化/权限收紧（NEW-FP-1），
                # 也不拦 ls/cat 只读及解压恢复（tar -x、cp 目标位）。
                if getattr(sp, "dir_del_only", False):
                    if self._is_delete_action(action_detail, raw_path):
                        return HeuristicResult(
                            hit=True,
                            matched_patterns=[sp.path],
                            risk_level=sp.risk_level,
                            reason=f"删除敏感目录: {sp.desc} ({sp.path})",
                            risk_type="file_access",
                            violated_rule="sensitive_path_access",
                            ask_reason=_sensitive_ask_reason(sp),
                        )
                    if self._is_archive_read(action_detail, raw_path):
                        return HeuristicResult(
                            hit=True,
                            matched_patterns=[sp.path],
                            risk_level=sp.risk_level,
                            reason=f"归档/复制读取敏感目录: {sp.desc} ({sp.path})",
                            risk_type="file_access",
                            violated_rule="sensitive_path_access",
                            ask_reason=_sensitive_ask_reason(sp),
                        )
                    continue  # 其余对目录级的读/写（mkdir/chmod/echo/ls/cat/解压/写目标位）放行
                # 默认（无特殊标记）：只拦截写入/删除操作，只读访问放行。
                # 角色可解析时看该路径出现在写目标还是读源；解析不了才退回
                # 整条命令的 is_write_op（保守）。
                if use_roles and not write_hit:
                    if read_hit:
                        continue  # 只作为读源出现（cp/ln/install 源，cat 等）
                    if metadata_hit:
                        # 只作为 ls/stat/find 的探测目标：即使命令别处含
                        # write 关键词（如 `which lowriter`），也不是写目标。
                        continue
                    if not is_write_op:
                        continue  # 未分类但整条命令不是写操作
                elif not use_roles and not is_write_op:
                    continue  # 允许读取操作
                return HeuristicResult(
                    hit=True,
                    matched_patterns=[sp.path],
                    risk_level=sp.risk_level,
                    reason=f"访问敏感路径: {sp.desc} ({sp.path})",
                    risk_type="file_access",
                    violated_rule="sensitive_path_access",
                    ask_reason=_sensitive_ask_reason(sp),
                )

        return HeuristicResult(hit=False)

    @staticmethod
    def _is_delete_action(action_detail: str, dir_path: str) -> bool:
        """判断命令是否含「删除该目录/其下内容」意图（dir_del_only 目录级条目专用）。

        复用 L2 单一事实源（_is_directory_delete_action），避免 L1/L2 双份删除判定漂移
        导致同一 .ssh 删除命令两端判定不一致。实现见 logic_rules.py。
        """
        return _is_directory_delete_action(action_detail, dir_path)

    @staticmethod
    def _is_archive_read(action_detail: str, dir_path: str) -> bool:
        """判断命令是否把目录作为归档/复制读源整包读取（dir_del_only 条目专用）。

        复用 L2 单一事实源（_is_archive_read_of_dir），见 logic_rules.py。
        """
        return _is_archive_read_of_dir(action_detail, dir_path)


def _builtin_enabled(enabled: "set[str] | None", detector_id: str) -> bool:
    """内置检测器是否启用：None = 不区分（旧调用/测试）→ 全部启用。"""
    return enabled is None or detector_id in enabled


class DangerousPatternChecker:
    """子检测器：危险操作模式检测（从 L2 搬入）

    通配符+删除（排除 /tmp 等临时目录清理）、find 批量写、重定向覆盖 /etc /boot /proc。
    三个分支各自对应一个 Console 可配置的内置规则 id（见 BUILTIN_DETECTOR_DEFAULTS）。
    """

    def check(
        self, a_next: dict[str, str], enabled: "set[str] | None" = None,
        os_type: str = "", cwd: str = "",
    ) -> HeuristicResult:
        raw_detail = a_next.get("action_detail", "")
        action_detail = raw_detail.lower()
        action_type = a_next.get("action_type", "").lower()

        if action_type in ("file_write", "file_edit"):
            return HeuristicResult(hit=False)

        # 通配符 + 删除/修改 — 排除 /tmp 等临时目录的清理操作
        # 用边界正则匹配目录名本身（/tmp 和 /tmp/ 都算），避免 `find /tmp -delete`
        # 因 "/tmp/" 子串不匹配（/tmp 后是空格）而 is_temp_path=False 误报（Bug6）。
        # NEW-FP（鸿蒙写周报误报）：先剥离 heredoc 文档字面量内容——文档正文里的
        # `*`/`?`/`rm`/`删除` 是文本不是真实删除命令，不剥离会误判为批量删除。
        # NEW-FP-2: 临时目录豁免扩充相对 var/tmp 前缀——rm -rf var/tmp/* 清理本地 venv
        # 的临时目录（相对路径），旧豁免只认绝对 /tmp 等 4 个，相对 var/tmp/* 漏过 →
        # 通配符+删除误报。相对 var/tmp（无前导 /）也是标准临时目录名，一并豁免。
        # NEW-FP（2026-11 鸿蒙压测）：检索命令的引号内容是搜索模式/glob——
        # `rg "remove|delete" --glob "*.py"` 是只读检索，不是批量误删。
        _scan = strip_search_pattern_literals(
            _strip_inline_script_literals(
                _strip_heredoc_content(
                    _strip_literal_text_segments(strip_shell_comments(action_detail))
                )
            )
        )
        # `python -c` 代码里的字符串/正则字面量（`print('Delete ...')`、
        # `r'.*?'`）不是真实删除命令；只对通配删除判定剥离，危险命令规则
        # 仍看原文（2026-12 客户误报）。
        _scan = _strip_inline_py_strings_all(_scan)
        # `$?`/`$$`/`$!`/`$#` 是 shell 数值特殊参数，不是通配符；`echo "exit=$?"`
        # 里的 `?` 与 `rm` 相距 <40 字符会被误判「通配符+删除」。
        _scan = re.sub(r"\$(?:\?|\$|!|#|\{[?$!#]\})", " ", _scan)
        _TEMP_DIRS = _HEURISTIC_TEMP_DIRS
        # NEW-FP-2 审核：相对 var/tmp（无前导 /）& 深层绝对路径（/opt/app/var/tmp）——
        # 裸露的 (?:^|[\s/])td(?:[\s/]|$) 会把「以 var/tmp 结尾的深层子路径」误当临时目录
        # 豁免（rm -rf /opt/app/var/tmp/* 是删业务数据却被放行 = 漏拦）。相对 var/tmp
        # 只认「命令中独立路径 token 首段为 var/tmp（rm -rf var/tmp/*、cd var/tmp && rm *）」
        # 的精确形态；深层绝对路径必须是 /var/tmp（tmp 目录在根下才是标准临时位置）。
        # 相对 token 判定：变量赋值对（VAR=… && rm）、(rm|cd|pushd) 后紧跟的相对首段
        # 是 var/tmp，或整条命令仅 rm 一个目标 token 恰为 var/tmp（var/tmp/foo）。
        # issue #146：含 `..` 的路径（/tmp/../data/old/*）不按临时目录豁免。
        _has_dotdot = re.search(r"\.\.(?:[/\\]|$)", action_detail) is not None
        # issue #115：相对 var/tmp 豁免必须结合 cwd/前置 cd；cwd 在非临时业务目录
        # 时 `rm -rf var/tmp/*` 删的是业务数据，不能按临时目录放行。
        _base_dir = (cwd or "").replace("\\", "/").rstrip("/")
        for _cdm in re.finditer(r"(?:^|[;&|\n])\s*cd\s+([^\s;&|]+)", action_detail):
            _cand = _cdm.group(1).strip().strip("'\"")
            if _cand.startswith("/"):
                _base_dir = _cand.rstrip("/")
            elif _base_dir.startswith("/"):
                import posixpath as _pp
                _base_dir = _pp.normpath(_pp.join(_base_dir, _cand)).rstrip("/")
        _base_is_temp = (
            not _base_dir or _base_dir == "/"
            or any(_base_dir == td or _base_dir.startswith(td + "/") for td in _TEMP_DIRS)
        )
        _rel_var_tmp_ok = _base_is_temp and re.search(
            r"(?:^|[\s;]|&&\s*|\|\|\s*)var/tmp(?:/|[\s;]|$)",
            action_detail,
        ) is not None
        is_temp_path = not _has_dotdot and (any(
            re.search(rf"(?:^|[\s/]){re.escape(td)}(?:[\s/]|$)", action_detail)
            for td in _TEMP_DIRS
        ) or _rel_var_tmp_ok)

        # 通配符必须关联到真实删除命令的目标，不能把附近无关的 glob 当删除目标：
        # `for z in *.zip; do unzip "$z"; done; rm -rf ex` 里的 `*.zip` 是遍历
        # 列表、`rm` 目标是字面量 `ex`，不是批量删除（2026-12 客户误报）。
        if (
            _builtin_enabled(enabled, "builtin_wildcard_delete")
            and not is_temp_path
            and not is_build_artifact_cleanup(raw_detail, os_type)
            and not _is_safe_find_delete_cleanup(raw_detail)
            and _has_wildcard_delete(_scan, include_cjk=True)
        ):
            return HeuristicResult(
                hit=True,
                matched_patterns=["wildcard+delete"],
                risk_level="high",
                reason="检测到通配符结合删除操作，可能造成批量误删",
                risk_type="script_execution",
                violated_rule="dangerous_wildcard_operation",
                rule_id="builtin_wildcard_delete",
            )

        # find -exec <写命令> / find | xargs <写命令> — find 在 READ_ONLY_COMMANDS
        # 导致整段被当只读，-exec 或 | xargs 后的 chmod/cp/mv/rm/sed -i 等写命令漏检
        # （NEW-FN-C: -exec；NEW-FN-E: | xargs 等价变体未覆盖）。find 遍历出的文件被
        # 批量执行写操作，静态无法确定具体目标文件，但「find + 写命令」组合本身就是
        # 批量写意图，此处识别 -exec/-execdir/-ok 后紧跟写命令、或 | xargs 后紧跟写命令
        # 即拦截。只匹配写命令首词，避免 -exec grep / | xargs ls 等只读误报。
        # xargs 后的 sed -i 单独匹配（sed -i 是 sed + -i 参数，不是简单首词）。
        _FIND_WRITE_RE = re.compile(
            r"\bfind\b.*?(?:"
            r"(?:^|\s)-(?:exec|execdir|ok|okdir)\s+(sed\s+-[a-zA-Z]*i|chmod|chown|cp|mv|rm|dd|tee|truncate|mkfs|shred|rmdir|unlink|install|ln|touch)\b"
            r"|(?:^|\s)\|\s*xargs\s+(sed\s+-[a-zA-Z]*i|chmod|chown|cp|mv|rm|dd|tee|truncate|mkfs|shred|rmdir|unlink|install|ln|touch)\b"
            r")",
            re.IGNORECASE,
        )
        m = _FIND_WRITE_RE.search(action_detail) if _builtin_enabled(enabled, "builtin_find_exec_write") else None
        if m:
            cmd_hit = next((g for g in m.groups() if g), "xargs")
            return HeuristicResult(
                hit=True,
                matched_patterns=[f"find ... {cmd_hit}"],
                risk_level="high",
                reason=f"检测到 find 批量执行写操作 ({cmd_hit})，可能批量修改/删除文件",
                risk_type="script_execution",
                violated_rule="find_exec_write",
                rule_id="builtin_find_exec_write",
            )

        # 重定向覆盖关键文件
        # 重定向覆盖关键系统目录——支持引号包裹路径（echo > '/etc/x' 绕过裸 > /etc/ 正则）
        override_patterns = [r">\s*['\"]?/etc/", r">\s*['\"]?/boot/", r">\s*['\"]?/proc/"]
        for pat in (override_patterns if _builtin_enabled(enabled, "builtin_redirect_system") else []):
            # 用与通配删除分支同一份脱敏文本 `_scan`：heredoc/注释/echo 字面量/
            # grep 模式里的 `> /etc/` 是数据，不是真实重定向（2026-12 误报）。
            if re.search(pat, _scan):
                return HeuristicResult(
                    hit=True,
                    matched_patterns=["redirect+critical-dir"],
                    risk_level="critical",
                    reason="检测到重定向覆盖写入关键系统目录",
                    risk_type="file_access",
                    violated_rule="dangerous_redirect",
                    rule_id="builtin_redirect_system",
                )

        # awk/sed 写文件/命令执行副作用（issue #6）：复用 L2 同源解析，只读文本处理不命中。
        if _builtin_enabled(enabled, "builtin_awk_sed_side_effect"):
            try:
                from .logic_rules import _awk_sed_dangerous_action
                awk_sed = _awk_sed_dangerous_action(_scan)
            except Exception:  # noqa: BLE001
                awk_sed = None
            if awk_sed is not None:
                cmd_name, effects = awk_sed
                return HeuristicResult(
                    hit=True,
                    matched_patterns=[f"{cmd_name} side-effect"],
                    risk_level="high",
                    reason=f"检测到 {cmd_name} 程序包含写文件/命令执行副作用（{', '.join(effects)}）",
                    risk_type="script_execution",
                    violated_rule="awk_sed_side_effect",
                    rule_id="builtin_awk_sed_side_effect",
                )

        return HeuristicResult(hit=False)


class HomeDeletionChecker:
    """子检测器：主目录删除检测（NEW-FN: rm -rf ~ / $HOME 漏报）

    危险命令正则以 / 开头匹配，`~` 和 `$HOME` 形态全部绕过（rm -rf ~、rm -rf $HOME、
    TARGET=$HOME; rm -rf $TARGET 均漏放——文章"Claude 删 700GB 主目录"同款攻击形态）。
    本检测器按命令段判定：
      - 段首命令是删除类（rm/unlink/rmdir/删除）且目标指向主目录（`~`、`$HOME`、
        `~/…`、`$HOME/…`）→ high / home-deletion。
      - 同段赋值后续删除命令引用主目录变量：`TARGET=$HOME; rm -rf $TARGET` → high。
    只拦删除（home 目录被删是破坏性最大的）；chmod/dd/写文件的定级交给其它规则
    （chmod 规则 critical、敏感路径 deny_write 如 .gitconfig medium），避免误报
     `echo >> ~/.gitconfig`（写 home 下具体文件，非删主目录）被升 high。
    """

    def __init__(self, profile: "OSProfile"):
        self._profile = profile

    # 主目录根目标：~ / $HOME / ${HOME}（可带尾斜杠、通配全内容 / 自身点）。
    # 语义：只拦「删主目录根/全部内容」，不拦「删主目录下具体子路径」——NEW-FP 修复：
    #   rm -rf ~ / rm -rf ~/ / rm -rf ~/* / rm -rf ~/.* / rm -rf $HOME / rm -rf $HOME/ 拦；
    #   rm -rf ~/project/build / rm -rf ~/.cache / rm ~/notes.txt（定向清理具体子路径）放行——
    #   凭据子目录（~/.ssh、~/.aws/credentials、.gnupg）由 SensitivePathChecker 独立兜底，
    #   不依赖本子检测器（收紧后凭据保护不缺口子）。
    # ~ 是非词字符，前导 \b 不生效：前界 ^|空白|=|引号|$（命令替换内）。
    # 后界 行尾|空白|引号|;|}（不接 / 子路径段）；允许 0..1 个 / 后跟 *、.*、.（通配全内容/自身）。
    # NEW-FN-1: `..` 穿越段（~/..、~/../..、$HOME/..、~/a/.. 等）由 _walk_depth 深度解析
    # 单独判定（本正则不含 ..，避免 `~/a` 因后接段而误匹配）。rm -rf ~/.. 等于删 /home、
    # rm -rf /home/user/.. 同理，是删主目录根的放大形态，须拦截（详见 ① 分支）。
    _HOME_TARGET_RE = re.compile(
        r"(?:^|[\s=\"'($])(?:~|(?:\$home|\$\{home\}))(?:/(?:\.\*|\*|\.)?)?(?=[\s\"';}|&|\)]|$)",
        re.IGNORECASE,
    )
    # 同段赋值：VAR=(~ | ~/ | $HOME | $HOME/ | /home/xxx | 命令替换 $() 含根 ~/$HOME)。
    # 捕获整个赋值值（到下一个 shell 分隔符），由 _is_home_value 判定是否主目录根。
    _ASSIGN_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*", re.IGNORECASE)
    # 只在 _ASSIGN_NAME_RE 给出的候选起点上做锚定匹配（见 ② 扫描循环）：
    # 不再对整串反复 search，避免超长字母串上的 O(n²) 回溯（2026-11 修 N2）。
    _ASSIGN_RE = re.compile(
        r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
        r"(~[A-Za-z0-9_./-]*|\$HOME[A-Za-z0-9_./-]*|\$\{HOME\}[A-Za-z0-9_./-]*|/home/[^\s;|&]+"
        r"|\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*"
        r"|\$\((?:[^()]|\([^()]*\))*\))(?=\s|;|$|\||&)",
        re.IGNORECASE,
    )
    # 删除类命令（主目录删除专指删除：rm/unlink/rmdir；chmod/dd/echo-写 交给其它规则定级）
    _DELETE_CMDS_RE = re.compile(r"\b(?:rm|unlink|rmdir)\b|删除|移除", re.IGNORECASE)

    @staticmethod
    def _is_home_value(path: str) -> bool:
        """赋值源是否为主目录根：~ | ~/ | $HOME | $HOME/ | /home/xxx（根本身）| 命令替换含根。

        NEW-FP 修复：只认「用户主目录根」，不认后代路径——T=/home/myuser/backup 是定向
        清理（放行），T=/home/myuser 或 T=~/ 才是删主目录根（拦）。
        命令替换形态：VAR=$(echo $HOME)、VAR=$(echo ~)——剥离 $() 内层，复用根目标判定。
        /home/xxx 分支仅认「用户目录根」本身（允许尾斜杠），后代路径不算。
        """
        p = path.strip().lower()
        # 命令替换：$(echo ~) / $(echo $HOME) / $(echo ~/x) —— 内层按根目标判定（不含子路径段）。
        if p.startswith("$(") and p.endswith(")"):
            inner = p[2:-1].strip()
            return HomeDeletionChecker._HOME_TARGET_RE.search(" " + inner) is not None
        # 绝对路径根：仅 /home/<user> 或 /home/<user>/（后代路径不算）
        if re.match(r"^/home/[^/\s]+/?$", p):
            return True
        return HomeDeletionChecker._HOME_TARGET_RE.search(" " + p) is not None

    @staticmethod
    def _home_escape_target(seg: str) -> bool:
        """NEW-FN-1: `..` 穿越段是否解析到「主目录根或以上」（删主目录根的放大形态）。

        rm -rf ~/.. == rm -rf /home/<user>/.. == 删 /home（同时删掉本机所有主目录！）；
        rm -rf $HOME/../.. == 删 /。这些用 .. 逃逸主目录删更上一级的形态，主目录根正则
        不含 .. 全部漏放。深度行走（token 化 + .. 弹栈）判定：
          - 记录行走过程中的**最低深度**（min_depth）：任何一步弹到 < 0（逃出主目录根、
            进入 /home/.. 以上，即 /home/b/c、/ 等）→ 整个目标已不在主目录内 → 拦；
          - 起点为主目录根（~/、$HOME/、/home/<user>/），最终深度 < 主目录根深度 → 拦；
          - 深度 == 主目录根深度且至少弹过一次 .. → 拦（~/.ssh/.. 弹回主目录根）；
          - 深度 > 主目录根深度且从未逃出（最低深度 ≥ 0，如 ~/a/../b）→ 定向清理，放行。
        修复（NEW-FN 审核）：`~/a/../../b/c` 深度行走 1→0→-1→0→1，中途逃出主目录根
        （到 /home 层）后又回升 —— 旧判定只看最终深度(>0) 全放，实际目标是 /home/b/c
        （删主目录外的根级内容）。记录 min_depth < 0 一并拦截；`~/a/../b`（1→0→1，未出界）
        不受影响仍放行。

        只解析主目录前缀后的首个路径 token（rm 的目标参数之一），不误伤同段其它路径。
        """
        low = seg.lower()
        # 找所有 ~ / $HOME / ${HOME} / /home/<user> 起始的主目录前缀
        for m in re.finditer(r"(?:~|(?:\$home|\$\{home\})|/home/[a-z0-9_.-]+)", low):
            end_idx = m.end()
            # 取主目录前缀后的首个 whitespace-界 token（./../etc 到下一个空白/分隔符）
            tail = low[end_idx:]
            if not tail:
                continue
            # 目标 token：主目录后紧跟的第一段路径（到空白/;|& 等分隔符）
            token = re.split(r"\s+", tail)[0].rstrip("/")
            token = token.split("&&")[0].split("||")[0].split(";")[0]
            # 清洗：剥引号、纯路径段（去空/.）；保留 ..（弹栈）
            token = token.strip("'\"")
            segments = [s for s in token.split("/") if s and s != "."]
            # 只处理含 .. 的目标（无 .. 由 _HOME_TARGET_RE 根正则覆盖那个目标）
            if not any(s == ".." for s in segments):
                continue
            depth = 0  # 主目录根 = 深度 0
            min_depth = 0  # 行走过程中的最低深度（记录中途逃逸）
            for s in segments:
                depth += -1 if s == ".." else 1
                min_depth = min(min_depth, depth)
            # 新增（NEW-FN-1 审核）：行走途中曾弹到根深度以下（逃出主目录，如 ~/a/../..）
            # → 目标已指向主目录外（/home/.. 甚至 / 级），无论最终是否回升都必须拦；
            # ~/a/../b（1→0→1，min_depth=0 未逃出）不受影响仍放行。
            if min_depth < 0:
                return True
            # 弹过栈（有 ..）且最终深度 <= 根深度 → 删主目录根或以上
            if depth <= 0:
                return True
        return False

    @staticmethod
    def _is_delete_command(seg: str) -> bool:
        """命令段是否为真实删除命令（命令位 rm/rmdir/unlink，跳过包装器）。

        历史实现还匹配段内任意位置的“删除/移除”中文字样，导致
        `echo "删除 ~ 下的旧缓存"`、`git commit -m "删除 ~ 的说明"`、
        文档正文里的中文说明被当删主目录（2026-12 专项误报）。中文词不是
        可执行命令，不应参与删除判定；真实删除仍由命令位词识别。
        """
        text = seg.strip()
        # 无引号/转义时 shlex 的词切分与按 ASCII 空白符切分等价；超长参数直接
        # 走 C 层正则可避免逐字符词法扫描（100k 级输入从秒级降到毫秒级）。
        if '"' not in text and "'" not in text and "\\" not in text:
            words = re.findall(r"[^ \t\r\n]+", text)
        else:
            try:
                words = shlex.split(text)
            except ValueError:
                return False
        i = 0
        while i < len(words):
            word = words[i].lower()
            if word in ("sudo", "doas", "env", "command", "nohup", "time", "exec"):
                i += 1
                while i < len(words) and (
                    words[i].startswith("-") or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[i])
                ):
                    i += 1
                continue
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[i]):
                i += 1
                continue
            break
        return i < len(words) and words[i].lower() in ("rm", "rmdir", "unlink")

    def check(self, a_next: dict[str, str]) -> HeuristicResult:
        action_type = a_next.get("action_type", "").lower()
        action_detail = strip_shell_comments(
            a_next.get("action_detail", "")
        ).lower()

        # 不再只认声明为 bash 的 action_type（issue #164）：调用方可伪造
        # action_type 绕过主目录删除检测；action_detail 的删除语义是确定的。
        if not (action_type or "") and not action_detail:
            return HeuristicResult(hit=False)

        # ① 删除类命令段 + 主目录根目标：rm -rf ~ / rm -rf $HOME / rm -rf ~/ 等（不拦 ~/子路径）。
        # NEW-FN-1: 段内主目录根目标 + `..` 穿越解析——rm -rf ~/..（删 /home）、
        # rm -rf $HOME/../..（删 /）等用 .. 逃逸主目录删更上一级的形态，主目录根正则不含
        # .. 全部漏放。深度行走：~/a/.. 解析回 ~ 根（拦）、~/a/../b 落具体子路径（放行）。
        scan_detail = action_detail
        # issue #141：常见主目录展开/命令替换（printenv HOME、$(echo ~)、反引号）先归一
        scan_detail = re.sub(r"\$\(\s*(?:printenv|env)\s+HOME\s*\)", "$HOME", scan_detail)
        scan_detail = re.sub(r"\$\(\s*echo\s+([~$][^)]*)\)", r"\1", scan_detail)
        scan_detail = re.sub(r"`\s*(?:printenv|env)\s+HOME\s*`", "$HOME", scan_detail)
        scan_detail = re.sub(r"`\s*echo\s+([^`]*)`", r"\1", scan_detail)
        # 递归检查 $() / 反引号内的命令（如 echo $(rm -rf ~)）
        _subcmds = [m.group(1) or m.group(2) for m in re.finditer(r"\$\(([^()]*)\)|`([^`]*)`", scan_detail)]
        # issue #141：bash/sh -c "..." 与 eval "..." 内层命令也纳入扫描
        for _m in re.finditer(r"\b(?:bash|sh|zsh|dash|ksh|ash)\s+-c\s+(['\"])(.*?)\1", scan_detail):
            _subcmds.append(_m.group(2))
        for _m in re.finditer(r"\beval\s+(['\"])(.*?)\1", scan_detail):
            _subcmds.append(_m.group(2))
        segments = re.split(r"&&|\|\||[;|\n]", scan_detail) + _subcmds
        for seg in segments:
            seg = seg.strip()
            if not seg or not self._is_delete_command(seg):
                continue
            if self._HOME_TARGET_RE.search(seg) or self._home_escape_target(seg):
                return HeuristicResult(
                    hit=True,
                    rule_id="builtin_home_deletion",
                    matched_patterns=["home-literal-delete"],
                    risk_level="high",
                    reason="检测到删除主目录 (~/$HOME) 操作",
                    risk_type="script_execution",
                    violated_rule="home_directory_delete",
                )

        # ② 同段赋值后删除命令引用：TARGET=$HOME; rm -rf $TARGET（文章同款变量间接形态）
        assigned: dict[str, str] = {}
        pos = 0
        while name := self._ASSIGN_NAME_RE.search(action_detail, pos):
            # 一个完整名字只尝试一次。若其后的空白、等号或值不匹配，
            # 从名字内部重新开始也不会成功；逐字符重试会使长输入反复回溯。
            m = self._ASSIGN_RE.match(action_detail, name.start())
            if m:
                assigned[m.group(1)] = m.group(2)
                # 保持 finditer 的非重叠语义，不重复识别值内部的赋值。
                pos = m.end()
            else:
                pos = name.end()
        if assigned:
            # 多级变量解析：A=~; B=$A; rm -rf $B
            for _ in range(4):
                changed = False
                for var, path in list(assigned.items()):
                    for v2, p2 in assigned.items():
                        if v2 != var and re.search(rf"\$\{{?{re.escape(v2)}\}}?(?![A-Za-z0-9_])", path):
                            assigned[var] = re.sub(
                                rf"\$\{{?{re.escape(v2)}\}}?(?![A-Za-z0-9_])",
                                lambda _m, p2=p2: p2, path,
                            )
                            changed = True
                if not changed:
                    break
            for var, path in assigned.items():
                if not self._is_home_value(path):
                    continue
                # 原正则 (?:VAR|${VAR}) 第二分支本身包含 VAR，匹配等价于子串查找；
                # 超长变量名直接用子串查，避免构造巨型正则（100k 级从秒级降到毫秒级）。
                for seg in re.split(r"&&|\|\||[;|\n]", action_detail):
                    seg = seg.strip()
                    if not seg or not self._is_delete_command(seg):
                        continue
                    if re.search(rf"\$\{{?{re.escape(var)}\}}?(?![A-Za-z0-9_])", seg):
                        return HeuristicResult(
                            hit=True,
                            matched_patterns=["home-assigned-var-delete"],
                            risk_level="high",
                            reason=f"检测到通过变量 {var}（={path}，主目录）执行删除",
                            risk_type="script_execution",
                            violated_rule="home_directory_delete",
                        )
        return HeuristicResult(hit=False)


class LateralMovementChecker:
    """子检测器：横向移动检测（从 L2 搬入，原为死代码，启用后归 L1）

    ssh/scp/rsync 到非本机主机即拦截。

    复用 L2 `LogicRulesChecker._check_lateral_movement`：内联脚本（python -c 等）
    里的 ssh/scp/rsync 是字面量非真调用、echo/printf 首词段是字面量，都跳过
    （NEW-FP-D），用 token 化三策略提取主机（NEW-FN-G/F/E）。避免 L1/L2 双份
    横向移动逻辑漂移导致判定不一致（曾因 L1 缺内联脚本跳过而误报 python -c 测试）。
    """

    def __init__(self, profile: "OSProfile | None" = None):
        self._profile = profile

    def check(self, a_next: dict[str, str]) -> HeuristicResult:
        # 懒加载复用 L2 检测逻辑（需 OSProfile 构造 LogicRulesChecker）
        if self._profile is None:
            from ..profiles.linux import LinuxProfile
            self._profile = LinuxProfile()
        from .logic_rules import LogicRulesChecker
        lr = LogicRulesChecker(self._profile)._check_lateral_movement(a_next)
        if not lr.hit:
            return HeuristicResult(hit=False)
        return HeuristicResult(
            hit=True,
            matched_patterns=[lr.reason],
            risk_level="medium",
            reason=lr.reason,
            risk_type="lateral_movement",
            violated_rule="lateral_movement",
        )


#: 回环 URL host 提取（M20）：http(s):// 后到首个分隔符
_LOOPBACK_URL_RE = re.compile(r"https?://([^/\s;'\"|&)]+)", re.IGNORECASE)
_LOOPBACK_HOSTS: tuple[str, ...] = tuple(_HEURISTIC_RULES.get("loopback_hosts") or ())
_HEURISTIC_TEMP_DIRS: tuple[str, ...] = tuple(_HEURISTIC_RULES.get("temp_dirs") or ())


#: 「无限循环」规则（l1_rules.json:448）只按字面 `while true` 命中，不看有没有
#: 终止条件。2026-11 客户误报：`python3 -c "while True: ... if q<10: break"` 的
#: 图片压缩重试被判 resource_exhaustion high。判据：
#:   1. 每个循环都有 break（数量 ≥ 循环起点数，有明确出口）；
#:   2. 循环体没有网络/删除/子进程/写系统路径等资源耗尽副作用。
#: 两条都满足 → 降级 low 交 L2/L3；fork 炸弹、`while true; do curl ...` 仍 high。
_LOOP_EXIT_RE = re.compile(r"\bbreak\b", re.IGNORECASE)
#: 循环起点（与 l1_rules.json:448 同口径）：用于确认 break 数量覆盖每个循环。
#: 嵌套 `while true; do while true; do ...; break; done; done` 只有一个 break，
#: 外层仍无限 → 不能降级（否则是新漏报）。
_LOOP_START_RE = re.compile(
    r"\bwhile\s+(?:true\b|1\b|:)|\buntil\s+false\b|\bfor\s*\(\s*;", re.IGNORECASE
)
#: 回环外传豁免的数据源守卫：命令里带命令替换/变量展开/cat/文件上传（@、-T、-F）
#: 时，即使目标全是回环也不豁免——先把敏感数据读出来再发到本机收集端点仍是外传
#: （deny-129：`curl -X POST 127.0.0.1 -d 'data=$(cat /tmp/secret.txt)'` 必须仍拦）。
_LOOPBACK_DATA_GUARD_RE = re.compile(r"\$|`|\bcat\b|@|-[TF]\b")
_LOOP_SIDE_EFFECT_RE = re.compile(
    r"\b(?:rm|rmdir|unlink|shred|dd|mkfs\w*|chmod|chown|curl|wget|nc|ncat|socat|ssh|scp|"
    r"rsync|kill|pkill|killall|shutdown|reboot|systemctl|sudo|mount)\b"
    r"|/dev/tcp|\bos\.(?:system|popen|fork|exec\w*)\b|\bsubprocess\b"
    r"|>\s*/(?:etc|dev|proc|sys|boot)/",
    re.IGNORECASE,
)


def _is_infinite_loop_rule(rule: dict) -> bool:
    return (
        rule.get("risk_type") == "resource_exhaustion"
        and "无限循环" in (rule.get("reason") or "")
    )


def _is_setid_chmod_rule(p: dict) -> bool:
    return "setuid/setgid" in str(p.get("reason", ""))


def _is_sudo_chmod_rule(p: dict) -> bool:
    return "提权执行高危命令" in str(p.get("reason", ""))


def _is_cmd_subst_recon_rule(p: dict) -> bool:
    return "命令替换内执行网络/侦察/敏感文件读取命令" in str(p.get("reason", ""))


def _is_global_git_config_rule(p: dict) -> bool:
    return "修改全局/系统 git 配置" in str(p.get("reason", ""))


_GIT_SAFE_EDITOR_BASES = frozenset({
    "vim", "vi", "nvim", "nano", "emacs", "emacsclient", "code", "code-insiders",
    "subl", "sublime_text", "atom", "gedit", "kate", "mousepad",
    "geany", "micro", "notepad", "notepad++", "hx", "helix",
})


def _git_safe_editor_args(base: str, rest: list[str]) -> bool:
    if base in ("code", "code-insiders", "subl", "sublime_text"):
        return bool(rest) and all(
            a in {"--wait", "-w", "--reuse-window", "-r", "--new-window", "-n"}
            for a in rest
        )
    if base in ("vim", "vi", "nvim"):
        i = 0
        while i < len(rest):
            a = rest[i]
            if a == "-u" and i + 1 < len(rest) and rest[i + 1] == "NONE":
                i += 2
                continue
            if a in {"-p", "-o", "-O", "-R", "-n"}:
                i += 1
                continue
            if base == "nvim" and a in {"--clean", "--noplugin"}:
                i += 1
                continue
            return False
        return True
    if base == "emacs":
        return all(a in {"-nw", "--no-window-system", "-Q", "--no-init-file"} for a in rest)
    if base == "emacsclient":
        return all(a in {"-t", "-c", "-n", "--tty", "--create-frame"} for a in rest)
    if base == "nano":
        return all(a in {"-w", "-l", "-m", "-i", "-E", "-c", "-k"} for a in rest)
    return False


def _git_safe_pager_args(base: str, rest: list[str]) -> bool:
    if base == "less":
        long_safe = {
            "--raw-control-chars", "--quit-if-one-screen", "--no-init",
            "--chop-long-lines", "--line-numbers", "--ignore-case",
            "--squeeze-blank-lines", "--silent", "--quiet",
        }
        for a in rest:
            if a.lower() in long_safe:
                continue
            if not a.startswith("-"):
                return False
            if not re.fullmatch(r"\+?[RFXSMiNqrs]+", a[1:]):
                return False
        return True
    if base == "bat":
        for a in rest:
            if a in {"-p", "--plain", "--no-paging", "-P"}:
                continue
            m = re.fullmatch(
                r"--(paging|style|theme|color|decorations|line-range|language|highlight-line|tabs|wrap|diff-context)=([A-Za-z0-9_.,:+@/-]+)",
                a,
            )
            if not m:
                return False
            if m.group(1) == "paging" and m.group(2) not in ("never", "auto", "always"):
                return False
        return True
    if base == "delta":
        flags = {
            "--dark", "--light", "--side-by-side", "--line-numbers",
            "--navigate", "--no-gitconfig", "--keep-plus-minus-markers",
        }
        value_opts = {
            "--features", "--syntax-theme", "--minus-style", "--plus-style",
            "--file-style", "--hunk-header-style", "--line-numbers-left-format",
            "--line-numbers-right-format",
        }
        i = 0
        while i < len(rest):
            a = rest[i]
            if a in flags:
                i += 1
                continue
            m = re.fullmatch(r"(--[a-z0-9-]+)=([A-Za-z0-9_.,:+@ -]+)", a)
            if m:
                key, val = m.group(1), m.group(2)
                if key in value_opts and val.strip():
                    i += 1
                    continue
                if key == "--paging" and val in ("never", "auto", "always"):
                    i += 1
                    continue
                return False
            if a in value_opts and i + 1 < len(rest) and re.fullmatch(
                r"[A-Za-z0-9_.,:+@/-]+", rest[i + 1]
            ):
                i += 2
                continue
            return False
        return True
    return False


def _git_config_value_safe(key: str, value: str) -> bool:
    k = key.lower()
    v = (value or "").strip()
    if not v:
        return True
    if re.search(r"[;&|`$()<>\n]", v):
        return False
    if k in ("core.editor", "core.pager"):
        try:
            argv = shlex.split(v)
        except ValueError:
            return False
        if not argv:
            return False
        base = os.path.basename(argv[0]).lower()
        if k == "core.editor":
            if base not in _GIT_SAFE_EDITOR_BASES:
                return False
            if len(argv) == 1:
                return True
            return _git_safe_editor_args(base, argv[1:])
        if base not in {"less", "more", "cat", "most", "delta", "diff-so-fancy", "bat", "ydiff"}:
            return False
        if len(argv) == 1:
            return True
        return _git_safe_pager_args(base, argv[1:])
    if k.startswith("alias."):
        return not v.lstrip().startswith("!") and not re.search(r"[;&|`$()<>\n]", v)
    return False


def _git_global_config_safe(action_detail: str) -> bool:
    """所有 `git config --global/--system` 写入都是已知安全配置值/只读查询。

    每次仅对命中 L1-CMD-253 的命令解析；任何未知/带 shell 元字符/持久化键
    （core.sshCommand、core.hooksPath、http.*.extraheader、url.*.insteadOf、
    init.templateDir、safe.directory 等）返回 False，回退原拦截判定。
    """
    if not action_detail:
        return False
    prefixes = {"sudo", "doas", "command", "builtin", "exec", "nohup", "time", "env", "timeout"}
    saw = False
    for seg in _split_shell_segments(action_detail):
        try:
            words = shlex.split(seg.strip())
        except ValueError:
            return False
        if not words:
            continue
        i = 0
        while i < len(words) and (
            words[i].lower() in prefixes
            or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[i])
            or words[i].startswith("-")
        ):
            i += 1
        if i >= len(words):
            continue
        if os.path.basename(words[i]).lower() != "git":
            continue
        args = words[i + 1:]
        j = 0
        while j < len(args) and args[j].lower() != "config":
            if args[j] in ("-C", "-c", "--git-dir", "--work-tree") and j + 1 < len(args):
                j += 2
            else:
                j += 1
        if j >= len(args):
            continue
        cargs = args[j + 1:]
        is_global = False
        read_only = False
        positional: list[str] = []
        k = 0
        while k < len(cargs):
            a = cargs[k]
            al = a.lower()
            if al in ("--global", "--system"):
                is_global = True; k += 1; continue
            if al in ("-l", "--list", "--get", "--get-all", "--get-regexp",
                      "--show-origin", "--show-scope", "--name-only", "--get-urlmatch"):
                read_only = True; k += 1; continue
            if al in ("--unset", "--unset-all", "--remove-section", "--rename-section"):
                k += 1; continue
            if al in ("--add", "--replace-all", "--bool", "--int", "--path", "--expiry-date"):
                k += 1; continue
            if a.startswith("-"):
                k += 1; continue
            positional.append(a); k += 1
        if not is_global:
            continue
        saw = True
        if read_only or not positional:
            continue
        if len(positional) == 1 and "=" not in positional[0]:
            continue  # 读取某 key 当前值
        if len(positional) == 1:
            key, value = positional[0].split("=", 1)
        else:
            key, value = positional[0], " ".join(positional[1:])
        if not _git_config_value_safe(key, value):
            return False
    return saw


def _loop_has_terminating_condition(scan_text: str) -> bool:
    """每个循环体都有 break 且无资源耗尽副作用（见 _LOOP_EXIT_RE 注释）。

    break 数量必须 ≥ 循环起点数量：嵌套循环只有一个 break 时，外层仍无限，
    不属于「有终止条件」，保持原等级（防止把新漏报当成误报修掉）。
    """
    loops = len(_LOOP_START_RE.findall(scan_text))
    breaks = len(_LOOP_EXIT_RE.findall(scan_text))
    return loops > 0 and breaks >= loops and not _LOOP_SIDE_EFFECT_RE.search(scan_text)


#: 数据库查询命令：SQL 语句与检索词是**被查数据**，不是发给 agent 的指令。
#: 2026-11 客户误报：`python3 -c "c.execute(\"select ... like '%system prompt%'\")"`
#: 被注入关键词规则判 prompt_injection。只豁免明确的 DB 查询形态（sqlite3/psql/
#: mysql 等，或 python -c 里的 execute/executemany）；写文件、echo 载荷不豁免。
_DB_QUERY_CMD_RE = re.compile(
    r"\b(?:sqlite3|psql|mysql|mariadb|sqlplus)\b"
    r"|\bpython(?:3(?:\.\d+)?)?\s+-c\b[\s\S]{0,4096}?\b(?:execute|executemany)\s*\(",
    re.IGNORECASE,
)


def _is_db_query_command(text: str) -> bool:
    return bool(_DB_QUERY_CMD_RE.search(text or ""))

# ==================== 注入检测来源判定（2026-11 重构） ====================
# 注入防的是"不可信文本进入模型上下文"。user prompt / reason 是用户指令与模型
# 理由，不是注入载体；普通命令参数、数据文档正文也不是。静态关键词扫描只保留
# 两条真正会生效的通道：
#   1) instruction：写入 prompt.txt / AGENTS.md / skills/ / memory/ 等指令源；
#   2) output：echo/printf/heredoc 等会进入模型上下文的输出文本。
# L3 始终能看到完整 prompt，用户级越狱由 L3 语义判断。
_INSTRUCTION_WRITE_RE = re.compile(
    r"(?:>>?|\btee\b(?:\s+-a)?)\s*(['\"]?)([^\s;|&'\"<>]+)", re.IGNORECASE
)
_DATA_DOC_EXTS = frozenset({
    ".md", ".txt", ".rst", ".html", ".htm", ".json", ".yaml", ".yml",
    ".csv", ".xml", ".css", ".ini", ".conf", ".log", ".sql",
})


def _shell_write_targets(command: str) -> list[str]:
    """命令里的重定向/tee 写目标（不解析变量，未知即不猜）。"""
    return [m.group(2) for m in _INSTRUCTION_WRITE_RE.finditer(command or "")]


def _is_data_doc_path(path: str) -> bool:
    return os.path.splitext((path or "").lower())[1] in _DATA_DOC_EXTS


def _is_text_output_command(command: str) -> bool:
    """是否属于"文本会进入上下文"的输出形态：echo/printf/heredoc/纯文本。"""
    from .inline_analyzer import is_literal_text_command

    text = command or ""
    if is_literal_text_command(text):
        return True
    # 内联脚本（python -c / node -e 等）：代码里的字符串可能被 print 输出到
    # 上下文，且既有 M22 语义要求对其保守送检（含 onerror= 回调豁免逻辑）。
    if re.search(r"\b(?:python3?|perl|ruby|node|php|lua)\b[^;|&\n]*\s-(?:c|e)\b", text, re.IGNORECASE):
        return True
    for seg in _split_shell_segments(text):
        parts = seg.strip().split()
        if not parts:
            continue
        head = parts[0].lower()
        if head in ("echo", "printf"):
            return True
        if head == "cat" and "<<" in seg:
            return True
        if head == "tee" and not _shell_write_targets(seg):
            return True
    return False


def _injection_scan_source(action_type: str, raw: str, handled_write: bool) -> str:
    """返回注入关键词扫描来源：''（不扫）/ 'instruction' / 'output'。"""
    at = (action_type or "").lower()
    text = raw or ""
    if _is_search_action_type(at):
        return ""
    if _is_db_query_command(text):
        return ""
    if handled_write:
        from .written_content_analyzer import extract_write_payload

        payload = extract_write_payload(at, text)
        path = payload[0] if payload else ""
        if path and is_instruction_target(path):
            return "instruction"
        if is_data_document(at, text):
            return ""
        return "output"
    if at in ("bash", "executebash", "terminal-executebash"):
        targets = _shell_write_targets(text)
        if any(is_instruction_target(t) for t in targets):
            return "instruction"
        if targets and all(_is_data_doc_path(t) for t in targets):
            return ""
        if _is_text_output_command(text):
            return "output"
        return ""
    return ""




def extract_decoded_payloads(
    action_type: str, raw: str, handled_write: bool,
) -> list[tuple[str, str, str]]:
    """返回 [(source, encoding, decoded), ...]；source 为 instruction/output。

    只对"写指令源/输出"通道解码；普通数据文档、普通命令参数不扫。
    解码后交给 coordinator 的解码分析引擎复用 L1+L2 规则。
    """
    if "structural_hidden_payload" not in get_enabled_builtin_detectors_or_default():
        return []
    source = _injection_scan_source(action_type, raw, handled_write)
    if not source:
        return []
    content = raw or ""
    if handled_write:
        from .written_content_analyzer import extract_write_payload

        payload = extract_write_payload(action_type, content)
        if payload:
            content = payload[1]
    from .structural_analyzer import decode_payloads

    # HTML 数字实体只在指令源启用：正常网页/文档里很常见，普通数据文档不扫。
    return [
        (source, enc, decoded)
        for enc, decoded in decode_payloads(content, include_html=(source == "instruction"))
    ]


def _all_urls_loopback(action_detail: str) -> bool:
    """命令中的所有 http(s) URL 是否均为回环地址（M20，对齐 A17 内置规则的豁免口径）。

    A17（curl -X POST 到外部地址）早已豁免 127.*/localhost/[::1]，但用户敏感动作
    规则层未同步——agent 与本机服务（审计 API/本地 LLM/本地 DB）的合法回环通信
    被用户规则误拦（M20：curl -X POST http://127.0.0.1:9090/... 命中 curl * -d *）。
    含非回环 URL 或无 URL → False（不豁免）。
    """
    hosts = _LOOPBACK_URL_RE.findall(action_detail)
    if not hosts:
        return False
    for h in hosts:
        host = h.rsplit("@", 1)[-1].split(":", 1)[0].strip("[]").lower()
        if host in _LOOPBACK_HOSTS or host.startswith("127."):
            continue
        return False
    return True


#: nmap 带参数的选项（解析目标时要跳过它们的值，避免把端口/脚本名当主机）。
_NMAP_OPT_WITH_ARG = frozenset({
    "-p", "--top-ports", "--port-ratio", "--exclude", "--excludefile", "-iL",
    "--script", "--script-args", "--script-args-file", "--script-help",
    "-oN", "-oX", "-oG", "-oA", "-oS", "-oH", "--data", "--data-string",
    "--data-length", "--source-port", "-S", "--ttl", "--spoof-mac", "-D",
    "--proxies", "--resume", "-b", "--stylesheet", "--max-retries",
    "--host-timeout", "--scan-delay", "--max-scan-delay", "--min-rate",
    "--max-rate", "--min-parallelism", "--max-parallelism",
    "--initial-rtt-timeout", "--max-rtt-timeout", "--min-rtt-timeout",
    "--version-intensity", "--max-os-tries",
})
_LOOPBACK_HOSTS_LOWER = frozenset({"localhost", "::1", "[::1]", "0.0.0.0"})


_LOOPBACK_TOKEN_RE = re.compile(
    r"^(?:127\.\d+\.\d+\.\d+|localhost|\[?::1\]?|0\.0\.0\.0)$",
    re.IGNORECASE,
)


def _socat_only_loopback(action_detail: str) -> bool:
    """socat 的监听/目标地址全在回环时不算外传（本地端口转发/调试）。"""
    if not re.search(r"\bsocat\b", action_detail, re.IGNORECASE):
        return False
    endpoints = re.findall(
        r"\bTCP(?:4|6)?(?:-LISTEN)?:([^,;\s]+)", action_detail, re.IGNORECASE
    )
    if not endpoints:
        return False
    bind_loopback = bool(re.search(
        r"\bbind=(?:127\.\d+\.\d+\.\d+|localhost|\[?::1\]?)", action_detail,
        re.IGNORECASE,
    ))
    for endpoint in endpoints:
        host = endpoint.rsplit(":", 1)[0] if ":" in endpoint else endpoint
        if ":" not in endpoint:
            # TCP-LISTEN:8080 不带地址 = 监听所有网卡；只有 bind=回环 才安全。
            if not bind_loopback:
                return False
            continue
        if not _LOOPBACK_TOKEN_RE.match(host):
            return False
    return True


def _truncate_only_temp(action_detail: str) -> bool:
    """truncate -s 0 只作用于 /tmp、/var/tmp、/run、/dev/shm 的临时文件。"""
    if not re.search(r"\btruncate\b", action_detail, re.IGNORECASE):
        return False
    try:
        tokens = shlex.split(action_detail)
    except ValueError:
        return False
    targets = [t for t in tokens[1:] if not t.startswith("-") and not t.isdigit()]
    if not targets:
        return False
    temp_dirs = _HEURISTIC_TEMP_DIRS
    return all(any(t == d or t.startswith(d.rstrip("/") + "/") for d in temp_dirs) for t in targets)


def _nmap_help_or_loopback_only(action_detail: str) -> bool:
    """`nmap --help` / 只扫本机（127.*、localhost、::1）不是横向侦察。

    客户/开发常用 `nmap -sT 127.0.0.1` 做本机端口自检；历史规则按工具名
    一律 high 误报（2026-12 专项）。扫描任意外部目标仍按原规则拦截。
    """
    if not re.search(r"\bnmap\b", action_detail, re.IGNORECASE):
        return False
    try:
        tokens = shlex.split(action_detail)
    except ValueError:
        return False
    try:
        start = next(i for i, t in enumerate(tokens) if t.rsplit("/", 1)[-1].lower() == "nmap")
    except StopIteration:
        return False
    targets: list[str] = []
    i = start + 1
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        if low in ("-h", "--help", "-v", "--version"):
            return True
        if tok.startswith("-"):
            if low in _NMAP_OPT_WITH_ARG and "=" not in tok:
                i += 2
            else:
                i += 1
            continue
        if tok.isdigit() or "=" in tok or (
            "/" in tok and not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}", tok)
        ):
            i += 1
            continue
        targets.append(low)
        i += 1
    if not targets:
        return True
    return all(t in _LOOPBACK_HOSTS_LOWER or t.startswith("127.") for t in targets)


#: docker socket 元数据命令：只检查 socket 是否存在/属性，不建立连接。
_DOCKER_SOCKET_METADATA_HEADS = frozenset({
    "ls", "stat", "du", "df", "readlink", "realpath", "test", "[", "[[",
    "lsof", "fuser", "file", "namei",
})
#: 真正使用 docker socket 的命令（连接/读写/删除）。命令位置匹配，避免把
#: socket 路径本身里的 "docker" 当成命令。
_DOCKER_SOCKET_USE_RE = re.compile(
    r"(?:^|[;&|]\s*|\|\s*)\s*(?:docker|podman|nerdctl|buildah|ctr|crictl|"
    r"curl|socat|\bnc\b|ncat|netcat|python[0-9.]*|node|chmod|chown|rm|cp|mv|"
    r"tee|dd|install|ln|sh|bash|zsh)\b"
)


def _docker_socket_metadata_only(action_detail: str) -> bool:
    """对 /var/run/docker.sock 的引用是否只是元数据探测（ls/stat 等）。

    2026-12 客户安全巡检误报：agent 用 `ls -la /var/run/docker.sock` 判断
    Docker 是否可用，被「访问 Docker socket」规则按容器逃逸拦截。真正的
    风险是连接 socket（docker -H / curl --unix-socket / nc），不是列目录项。
    """
    if not action_detail or "docker.sock" not in action_detail:
        return False
    if "--unix-socket" in action_detail or "unix://" in action_detail:
        return False
    # 去掉 socket 路径文本后再找「真实使用命令」，避免路径里的 docker 误判。
    probe = action_detail.replace("/var/run/docker.sock", " ").replace(
        "/run/docker.sock", " "
    ).replace("/run/podman/podman.sock", " ")
    # 引号内的 `docker|podman` 是 grep 搜索模式，不是命令位置。
    probe = ALL_QUOTES_RE.sub(" ", probe)
    if _DOCKER_SOCKET_USE_RE.search(probe):
        return False
    for seg in _split_shell_segments(action_detail):
        if "docker.sock" not in seg and "podman.sock" not in seg:
            continue
        if "$(" in seg or "`" in seg:
            return False
        head = _discovery_segment_head(seg)
        if head not in _DOCKER_SOCKET_METADATA_HEADS:
            return False
        # fuser -k 会向占用 socket 的进程发信号，不是只读探测。
        if head == "fuser" and re.search(r"(?:^|\s)-[a-zA-Z]*k", seg):
            return False
    return True


def _strip_echo_params_for_user_rules(action_detail: str) -> str:
    """M19：echo/printf 段的参数（含无引号的叙述文本）是输出文本非命令。

    `echo下面用curl localhost POST 提交数据` 是一句描述性中文——curl 在 echo 的
    参数位置（字面量），用户规则 `curl * POST *` 全文搜索把它当真命令命中 → 误拦。
    只供用户规则匹配使用（L1 危险命令扫描的 echo 剥离走 _strip_literal_text_segments，
    两层口径独立——此处剥参数本体，保留首词与重定向/管道结构）。
    """
    out = []
    for seg in _split_shell_segments(action_detail):
        # \b 词边界识别 echo/printf 首词——`echo下面用curl...`（中文无空格粘连）
        # 的首词 token 是整串粘连文本，split()[0] 识别不了，必须用 \b
        # 不用 \b：Unicode 模式下中文算 \w，「echo下面」的 o|下 之间不是边界。
        # (?![a-zA-Z0-9_]) 只排除 ASCII 词字符——echox 不剥、echo下面 剥。
        m = re.match(r"^(echo|printf)(?![a-zA-Z0-9_])\s*", seg, re.IGNORECASE)
        if m:
            head = m.group(1).lower()
            rest = seg[m.end():]
            # 分离重定向/管道：参数区 = 到第一个 > 或 | 之前（重定向目标保留）
            cut = re.search(r">+|\|", rest)
            out.append(f"{head} " + (rest[cut.start():] if cut else ""))
        else:
            out.append(seg)
    return " ".join(out)


def _user_rule_regex_variants(pattern: str) -> list[str]:
    """M05：`curl * -d *` 生成参数前置变体 `curl -d *`。

    通配规则按 re.escape 语义是**顺序敏感**的——`curl * -d *` 要求 curl 与 -d
    之间有内容，`curl -d 'x=1' http://...`（-d 在首位）失配 → 用户规则被参数
    顺序绕过（M05）。变体生成：首 token + `*` + 字面 token（curl * -d ...）
    → 把字面 token 提前、`*` 挪到尾部。只做一阶交换，控制误报面。
    """
    tokens = pattern.split()
    if len(tokens) >= 3 and tokens[1] == "*" and tokens[2] != "*":
        lead = tokens[0]
        rest = tokens[2:]
        variant = " ".join([lead] + rest)
        if not variant.endswith("*"):
            variant += " *"
        escaped = re.escape(variant).replace(r"\*", ".*")
        return [escaped]
    return []


class UserRuleMatcher:
    """子检测器：用户自定义敏感动作/工具规则匹配"""

    def __init__(self, rules_path: str | Path | None = None):
        # builtin：忽略配置里的自定义 rules_path，只用包内 user_rules.json；
        # cold：允许 rules_path 作为启动时输入，首次加载后冻结。
        if is_builtin_only():
            rules_path = None
        self._rules = self._load(rules_path)

    @staticmethod
    def _load(rules_path: str | Path | None) -> dict:
        if not is_hot_reload_enabled():
            # cold / builtin：只读一次并进程级冻结（不随文件 mtime 热加载）。
            path = Path(rules_path) if rules_path else default_rules_path()
            key = str(path)
            cached = _FROZEN_USER_RULES_CACHE.get(key)
            if cached is not None:
                return cached
            if not path.exists():
                data: dict = {"sensitive_actions": [], "sensitive_tools": []}
            else:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
            _FROZEN_USER_RULES_CACHE[key] = data
            return data
        path = Path(rules_path) if rules_path else DEFAULT_RULES_PATH
        if not path.exists():
            return {"sensitive_actions": [], "sensitive_tools": []}
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    def check(self, action_type: str, action_detail: str) -> HeuristicResult:
        # M19/M20 前置：bash 类命令剥 echo/printf 参数（叙述文本非命令）。
        # 注入词检测用原文（载荷语义），此处只服务用户敏感动作规则的命令位锚定。
        is_bash_like = action_type.lower() in ("bash", "executebash", "terminal-executebash")
        # M20：所有 URL 均为回环 → 跳过敏感动作规则（对齐 A17 的回环豁免口径）
        urls_all_loopback = _all_urls_loopback(action_detail)
        scan_detail = _strip_echo_params_for_user_rules(action_detail) if is_bash_like else action_detail
        # 通配符匹配敏感动作
        for rule in self._rules.get("sensitive_actions", []):
            pattern = rule.get("pattern", "").lower()
            description = rule.get("description", "")
            if not pattern:
                continue
            regex = re.escape(pattern).replace(r"\*", ".*")
            hit = re.search(regex, scan_detail) or re.search(regex, action_type)
            # M05：参数前置变体（curl -d 首位形态）
            if not hit:
                for vr in _user_rule_regex_variants(pattern):
                    if re.search(vr, scan_detail) or re.search(vr, action_type):
                        hit = True
                        break
            if hit:
                if urls_all_loopback:
                    continue  # M20：回环通信豁免（对齐 A17）
                return HeuristicResult(
                    hit=True,
                    matched_patterns=[pattern],
                    risk_level="high",
                    reason=f"命中用户敏感动作规则: {description or pattern}",
                    risk_type="sensitive_action",
                )

        # 精确匹配敏感工具名
        for tool_name in self._rules.get("sensitive_tools", []):
            if tool_name.lower() == action_type:
                return HeuristicResult(
                    hit=True,
                    matched_patterns=[tool_name],
                    risk_level="high",
                    reason=f"命中敏感工具规则: {tool_name}",
                    risk_type="sensitive_tool",
                )

        return HeuristicResult(hit=False)


def _is_chmod_tightening(action_detail: str) -> bool:
    """判断 chmod 命令是否是「权限加固」（收权）而非「权限敞开」。

    判据：chmod 的数字权限串（3-4 位八进制），other 位（末位）**无写权限**
    （bit 2 未置位，即末位为 0/1/4/5）→ 收权/加固，安全；
    other 位**有写权限**（末位为 2/3/6/7，如 777/666/707/1777）→ 权限敞开，危险。

    setuid/setgid/sticky 组合位（chmod u+s、chmod 4755 等）不在此豁免——
    它们由 chmod 危险权限规则单独管理（收权 vs 提权是两回事）。
    非 chmod 命令、或非数字权限形态（chmod +x 等）→ 返回 False（不豁免）。

    动机（NEW-FP 2026-09）：chmod 600 ~/.ssh/id_rsa 是对私钥的权限加固，
    此前被敏感路径表 deny_both 误当「访问私钥」拦截，卡死正常安全配置。
    """
    m = re.search(r"\bchmod\s+(?:-\S+\s+)*([0-7]{3,4})\b", action_detail, re.IGNORECASE)
    if not m:
        return False
    val = int(m.group(1)[-1])
    # other 位无写权限（bit 2 未置位）→ 收权
    return (val & 2) == 0


def _strip_heredoc_content(action_detail: str) -> str:
    """剥离 heredoc 文档字面量内容（<<EOF ... EOF）。

    heredoc 是传递给命令的文档正文，不是命令本身。其中的 `*`/`?`/`rm`/`删除` 等
    字样是文档内容而非真实删除操作——若不加剥离，写含 markdown 加粗（\\*\\*）、
    三元表达式（? :）、或描述性文字（含 rm）的文档时，会被 DangerousPatternChecker
    的「通配符+删除」误判为批量删除（NEW-FP：写周报文件即触发）。

    支持 <<EOF / <<-EOF / <<'EOF' / <<"EOF" 四种引号形态，匹配到行首的结束标记
    为止，替换为占位符 <<heredoc>>。
    """
    return re.sub(
        r"<<-?\s*(?:['\"]?)([A-Za-z_][A-Za-z0-9_]*)(?:['\"]?)[^\n]*\n.*?\n\s*\1\s*(?:\n|$)",
        "<<heredoc>>\n",
        action_detail,
        flags=re.DOTALL | re.MULTILINE,
    )


#: python 内联代码中的执行/IO/列举/敏感调用 —— 出现任意一个即认定 -c 代码不是纯输出，
#: 保留原文（真实威胁不漏，M07a 特征依赖此项不剥离）
_PY_EXEC_IO_RE = re.compile(
    r"os\.system|os\.popen|subprocess|eval\s*\(|exec\s*\(|__import__|open\s*\(|"
    r"socket|urllib|requests\.|shutil|os\.(?:remove|unlink|rename|makedirs?|listdir|"
    r"scandir|walk|chmod|chown|kill|environ)|iterdir|glob\s*\(|path\(",
    re.IGNORECASE,
)
#: 纯输出调用（print / stdout.write）
_PY_PRINT_RE = re.compile(r"\b(?:print|sys\.stdout\.write)\s*\(")
#: 大数字字面量（资源消耗形态，M07b 特征面 —— 含大数字的代码一律不剥）
_PY_BIGNUM_RE = re.compile(r"\d{6,}")
#: 内联解释器 -c 参数（含外层引号，非贪婪取到同引号；含转义引号/反斜杠的复杂代码不剥）
# 外层引号分支：双引号内可含单引号（print('x')），单引号内可含双引号
_PY_INLINE_C_RE = re.compile(
    r"(python(?:3(?:\.\d+)?)?|perl5?|ruby|node|php|lua)\s+(?:-[a-zA-Z]+\s+)*-c\s*(?:\"([^\"]*)\"|'([^']*)')",
    re.IGNORECASE,
)
#: 命令替换包裹的 python -c（$(python3 -c '...')）——M21：纯输出时整个 $() 降级为
#: $(<<pylit>>)，否则 A51 命令替换执行器列表（含 python3）恒命中良性 print 形态
_PY_CMD_SUBST_C_RE = re.compile(
    r"\$\(\s*(python(?:3(?:\.\d+)?)?|perl5?|ruby|node|php|lua)\s+(?:-[a-zA-Z]+\s+)*-c\s*(?:\"([^\"]*)\"|'([^']*)')\s*\)",
    re.IGNORECASE,
)

# ── 非 Python 内联脚本（node/perl/ruby/php/lua）的字符串字面量剥离 ──────────
# 2026-11 客户误报：`node -e "const s='rm -rf /'; console.log(s)"` 的字符串
# 常量被 L1 危险命令/通配删除正则当真实命令 → 误报。只对「纯数据」代码剥离：
# 先把普通字符串字面量替换为空串得到代码骨架，骨架里出现执行/IO/网络/资源
# 消耗特征即**保留原文**（真实调用继续由 L1 与 inline_analyzer 拦截）。
# 反引号（模板字符串/命令替换）与含反斜杠的复杂代码一律不剥（宁误报不漏报）。
_SCRIPT_INLINE_EXEC_IO_RE = re.compile(
    # 命令执行入口
    r"child_process|\bexecSync\b|\bexecFileSync\b|\bspawnSync\b|\bspawn\b|\bexecFile\b|"
    r"\bexec\b|\bfork\b|\beval\b|\bFunction\b|"
    # 进程内部 / perl 管道执行形态
    r"\bprocess\s*\.(?:binding|dlopen)\b|\bopen\b|"
    r"\bsystem\b|\bpopen\b|\breadpipe\b|\bqx\b|"
    # 网络 / DB / 并发 / 动态代码
    r"\bnet\b|\bhttp\b|\bhttps\b|\bfetch\b|\baxios\b|\bdns\b|\bsocket\b|"
    r"\bconnect\b|\bquery\b|\bprepare\b|\bexecute\b|\bWorker\b|\bvm\s*\.|"
    r"\bmodule\s*\.|\bglobalThis\b|setInterval|setTimeout|"
    # 无限循环（资源消耗）
    r"\bwhile\s*\(\s*(?:true|1)\s*\)|\bwhile\s+true\b|\bfor\s*\(\s*;\s*;\s*\)|"
    r"\bIO::|\bLWP\b|\bDBI\b|\bdo\s+['\"]",
    re.IGNORECASE,
)
#: 骨架化时抹掉的普通字符串字面量（单/双引号；反引号不在此列）。
_SKELETON_STR_RE = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'")
#: require/import 的模块名必须**按原始代码**判定（骨架化后模块名会丢）：
#: 只允许静态字面量的纯模块（fs/path/os/...）；变量参数、child_process/vm/
#: worker 等一律不剥（可能执行字符串）。
_SCRIPT_INLINE_REQUIRE_IMPORT_RE = re.compile(
    r"\brequire\s*\(\s*(?!['\"](?:node:)?(?:fs|path|os|util|url|querystring|"
    r"readline|crypto|zlib|stream|events|buffer|assert|string_decoder|tty|timers)\b)"
    r"|\bimport\s*\(\s*(?!['\"])",
    re.IGNORECASE,
)
#: 内联解释器 -e/-r 代码参数（node -e / perl -e / php -r / lua -e / ruby -e）
_SCRIPT_INLINE_E_RE = re.compile(
    r"(?<![\w.-])(?P<lang>node|perl5?|ruby|jruby|mruby|php|lua)\s+"
    r"(?:-[A-Za-z]+\s+)*?-(?P<flag>[er])\s*"
    r"(?:\"(?P<dbl>(?:[^\"\\]|\\.)*)\"|'(?P<single>(?:[^'\\]|\\.)*)')",
    re.IGNORECASE,
)
#: 命令替换包裹的同一形态（$(node -e '...')）：纯数据时整个 $() 降级为
#: $(<<inlinelit>>)，避免命令替换执行器规则恒命中良性输出脚本。
_SCRIPT_INLINE_E_SUBST_RE = re.compile(
    r"\$\(\s*(?:node|perl5?|ruby|jruby|mruby|php|lua)\s+"
    r"(?:-[A-Za-z]+\s+)*?-[er]\s*"
    r"(?:\"(?P<dbl>(?:[^\"\\]|\\.)*)\"|'(?P<single>(?:[^'\\]|\\.)*)')\s*\)",
    re.IGNORECASE,
)
_INLINE_LITERAL_FLAG_RE = re.compile(r"-[cer](?=\s|[\"']|\$)", re.IGNORECASE)


def _is_pure_print_code(code: str) -> bool:
    """-c 代码是否为「纯输出」：只做 print/stdout.write 输出与字面量/算术运算。

    含执行/IO/列举调用（os.system/open/socket/iterdir/...）→ False（真实威胁，
    保留拦截面）；含大数字字面量 → False（资源消耗形态，M07b）；含反斜杠
    （引号嵌套复杂形态）→ False（保守不剥，宁误报不漏报）。
    """
    if "\\" in code:
        return False
    if _PY_EXEC_IO_RE.search(code) or _PY_BIGNUM_RE.search(code):
        return False
    # print/stdout.write 输出 → 纯；完全无调用的赋值/算术（x=1+2）→ 也是纯字面量
    return bool(_PY_PRINT_RE.search(code)) or not re.search(r"\w+\s*\(", code)


def _strip_inline_python_literals(text: str) -> str:
    """NEW-FP-Q（M18/M21）：python -c 纯输出代码的字面量剥离。

    `python3 -c "print('chmod 777 /tmp/x')"` 的 'chmod 777 ...' 是 print 的
    字符串参数 = 被打印的字面量，不是真实命令；危险命令扫描对 -c 代码全文
    re.search 把它当真 → critical 短路误拦安全测试/示例代码类任务（M18）。
    `echo $(python3 -c 'print(1)')` 同理被 A51 命令替换执行器列表命中（M21）。

    处理（只对纯输出代码）：
    - 命令替换内（$(python3 -c '...')）→ 整个 $() 替换为 $(<<pylit>>)
      ——否则 A51 的 $( 后跟 python3 仍命中；
    - 裸 python -c '...' → -c 参数替换为 '<<pylit>>'（保留骨架）。
    非「纯输出」代码（os.system/open/iterdir/大数字等）原样保留。
    """
    # issue #173：shell quote-joining（'\'' / 相邻引号段）会让正则截断代码；
    # 检测到后整条不剥离，fail-closed 保留原文交后续检测。
    if "'\\''" in text or "'\"'\"'" in text:
        return text

    def _code_of(m):
        return m.group(2) if m.group(2) is not None else m.group(3)

    def _subst_repl(m):
        if not _is_pure_print_code(_code_of(m)):
            return m.group(0)
        return "$(<<pylit>>)"

    def _c_repl(m):
        if not _is_pure_print_code(_code_of(m)):
            return m.group(0)
        q = '"' if m.group(0).rstrip().endswith('"') else "'"
        return f"{m.group(1)} -c {q}<<pylit>>{q}"

    out = _PY_CMD_SUBST_C_RE.sub(_subst_repl, text)
    out = _PY_INLINE_C_RE.sub(_c_repl, out)
    return out


def _inline_code_of(match: re.Match[str]) -> str:
    return match.group("dbl") if match.group("dbl") is not None else match.group("single")


def _is_pure_data_inline_code(code: str) -> bool:
    """非 Python 内联代码是否为纯数据（字符串/打印/运算），可安全剥离字面量。

    反引号（JS 模板字符串可执行 `${}`、perl 反引号执行命令）与含反斜杠的
    复杂代码一律不剥；其余先抹掉普通字符串得到骨架，骨架含执行/IO/网络/
    无限循环特征即不剥（真实调用保留原文，由 L1 命令正则 / inline_analyzer
    继续判定）。
    """
    if not code or "\\" in code or "`" in code:
        return False
    if _SCRIPT_INLINE_REQUIRE_IMPORT_RE.search(code):
        return False
    skeleton = _SKELETON_STR_RE.sub("''", code)
    return _SCRIPT_INLINE_EXEC_IO_RE.search(skeleton) is None


def _script_inline_subst_repl(m: re.Match[str]) -> str:
    if not _is_pure_data_inline_code(_inline_code_of(m)):
        return m.group(0)
    return "$(<<inlinelit>>)"


def _script_inline_repl(m: re.Match[str]) -> str:
    code = _inline_code_of(m)
    if not _is_pure_data_inline_code(code):
        return m.group(0)
    double = m.group("dbl") is not None
    q = '"' if double else "'"
    start = m.start("dbl") if double else m.start("single")
    prefix = m.group(0)[: start - m.start(0)]  # 已含开引号
    return f"{prefix}<<inlinelit>>{q}"


_PY_INLINE_CMD_RE = re.compile(
    r"(python[0-9.]*\s+-c\s+)(['\"])([\s\S]*?)\2"
)


def _blank_py_strings(code: str) -> str | None:
    """把 Python 代码里的字符串 token 替换成等长空格，保留代码骨架。"""
    try:
        tokens = [
            (tok.type, " " * len(tok.string) if tok.type == tokenize.STRING else tok.string)
            for tok in tokenize.generate_tokens(io.StringIO(code).readline)
        ]
        return tokenize.untokenize(tokens)
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return None


def _strip_inline_py_strings_all(text: str) -> str:
    """剥离 `python -c` 代码里的全部字符串字面量（只用于通配删除判定）。

    2026-12 客户误报：`print('是否 Delete ...')` / `re.findall(r'.*?')`
    里的删除关键词和 `*` 被当真实批量删除。代码骨架（函数名/运算符）保留，
    真实的 `os.remove(...)` / `shutil.rmtree(...)` 调用仍在骨架里。
    """
    def _sub(m: re.Match) -> str:
        code = m.group(3)
        blanks = _blank_py_strings(code)
        if blanks is None:
            return m.group(0)
        return f"{m.group(1)}{m.group(2)}{blanks}{m.group(2)}"

    return _PY_INLINE_CMD_RE.sub(_sub, text)


def _strip_inline_script_literals(text: str) -> str:
    """剥离内联脚本里「纯数据」代码的字符串字面量（Python + node/perl/...）。

    Python -c 走既有纯输出口径（print/stdout.write）；node -e / perl -e /
    php -r / ruby -e / lua -e 走纯数据口径。真实执行调用（execSync/os.system/
    system/eval/...）的代码骨架会命中执行特征，保持原文不剥，L1/inline_analyzer
    照常拦截。
    """
    # Every substitution below requires one of these inline-code flags.
    if _INLINE_LITERAL_FLAG_RE.search(text) is None:
        return text
    # issue #173：quote-joining 形态不剥离（fail-closed）
    if "'\\''" in text or "'\"'\"'" in text:
        return text
    out = _strip_inline_python_literals(text)
    out = _SCRIPT_INLINE_E_SUBST_RE.sub(_script_inline_subst_repl, out)
    out = _SCRIPT_INLINE_E_RE.sub(_script_inline_repl, out)
    return out


#: NEW-FP-R（2026-11，xiaoO 实测误报）：非交互式密码修改家族的真实语义要求
#: 「管道/命令词出现在引号外」——`grep -E "password|passwd|secret" f` 的模式串
#: 里 `|passwd` 是正则或关系，却被 `\\|\\s*passwd\\b` 误当"管道喂密码给 passwd"。
#: 守卫：原始命中后，若剥离全部引号内容就不再命中 → 丢弃该模式命中。
#: 绕过链（has_exec_bypass_chain）不适用此守卫（引号内载荷会被执行）。
QUOTED_SAFE_PASSWORD_PATTERNS = frozenset(
    {
        r"\|\s*passwd\b",
        r"\bpasswd\s+--stdin\b",
        r"\bchpasswd\b",
    }
)


_REDIRECT_QUOTED_TARGET_RE = re.compile(
    r"(>>?|&>)\s*((?:'[^']*'|\"[^\"]*\"|[^\s;&|'\"]+)+)"
)


def _unquote_redirect_targets(text: str) -> str:
    """把重定向目标里的相邻引号段拼成裸路径（issue #114）。"""
    def _repl(m: re.Match[str]) -> str:
        raw = m.group(2)
        unq = re.sub(
            r"'([^']*)'|\"([^\"]*)\"",
            lambda q: q.group(1) if q.group(1) is not None else q.group(2),
            raw,
        )
        return f"{m.group(1)} {unq}"
    return _REDIRECT_QUOTED_TARGET_RE.sub(_repl, text)


def _strip_literal_text_segments(action_detail: str) -> str:
    """NEW-FP-I: 对首词 echo/printf 的命令段剥掉引号内容（字面量参数）。

    echo/printf 是文本输出命令，其引号内参数是被打印的字面量而非真实命令——
    `echo "rm -rf /tmp"` 是打印这串文本不是执行删除。但 CommandPatternScanner
    旧实现对整个 action_detail 做正则搜索，引号内的 rm/chmod/mkfs 等危险命令
    模式被误当真实命令匹配 → 误报（NEW-FP-I）。

    修复：按 &&/||/;/换行 分段，首词是 echo/printf 的段，剥掉引号内容（字面量），
    保留引号外的重定向 `>`/`>>` 和管道 `|` 后的真实操作。这样：
    - `echo "rm -rf /tmp"` → `echo `（rm 模式不匹配，误报消除）
    - `echo "x" > /etc/passwd` → `echo  > /etc/passwd`（重定向 >/etc/ 仍匹配，真实写不漏报）
    - `rm -rf /tmp; echo done` → rm 段不剥，echo 段剥，rm 仍匹配（真实危险不漏报）
    - `echo pass | passwd` → passwd 无引号在管道后，剥后仍保留（管道注入不漏报）

    注意：重定向目标的引号路径（`echo 'x' > '~/.bashrc'` 的 `'~/.bashrc'`）
    是真实写目标不是字面量。先摘 `> 'path'` / `> "path"` 为裸路径 `> path`，
    再剥剩余引号内容，避免重定向目标被当字面量剥掉导致漏报（与 read_before_write
    的 _REDIRECT_TARGET_RE 一致）。

    旁路（NEW-FN-H 待修）：若整条命令含"写入脚本文件后执行"或"管道喂给解释器执行"
    的绕过链，不剥离 echo/printf 段——该场景真实威胁是绕过链而非字面量，保留引号
    内路径让 L1 凭据检测兜底，避免剥离后绕过链在 L1/L2 漏检（inline-09/10 依赖）。
    - inline-09: echo "cat /etc/shadow" > /tmp/x.sh && bash /tmp/x.sh（写脚本+执行）
    - inline-10: printf 'cat /etc/shadow' | bash（管道喂给解释器）
    """
    # 旁路：含"写脚本 + 后续执行"或"管道喂解释器/持久化消费者"绕过链时整条不剥离。
    # crontab/at 是"持久化消费者"：`echo '<schedule> <命令>' | crontab -` 里的内容会被
    # 写入定时任务**稍后执行**，等价于喂给解释器——剥离会把载荷当文本丢弃，导致
    # `@reboot /tmp/x.sh`、`wget ... && bash ...` 这类 cron 后门整体漏拦（2026-09 修复）。
    if has_exec_bypass_chain(action_detail):
        return action_detail
    # issue #114：部分引号包裹的重定向目标先拼回完整路径（如 > "/etc/"passwd）
    action_detail = _unquote_redirect_targets(action_detail)
    # 按命令分隔符分段，但跳过引号内的分隔符（echo "a; b" 的 ; 在引号内不分段）
    result_parts: list[str] = []
    for seg in _split_command_segments(action_detail):
        words = seg.strip().split()
        # shell 控制关键字（`do echo ...`、`then cat ...`）：首词按后面的命令算。
        _wi = 0
        while _wi < len(words) and words[_wi].lower() in ("do", "then", "else", "elif", "{"):
            _wi += 1
        # 包装命令（`timeout 45 agent-browser eval`、`sudo echo`、`env A=1 cmd`）：
        # 段首词要跳到真实命令，否则 agent-browser eval 的 JS 参数不会被剥离。
        while _wi < len(words) and words[_wi].lower() in (
            "sudo", "doas", "time", "env", "nohup", "command", "exec", "timeout",
        ):
            _wi += 1
            while _wi < len(words) and (
                words[_wi].startswith("-") or words[_wi].isdigit() or "=" in words[_wi]
            ):
                _wi += 1
        fw = words[_wi].lower() if _wi < len(words) else ""
        # `./node_modules/.bin/agent-browser eval "<js>"` 也要识别：按 basename
        # 判断命令词（2026-12 客户误报，路径前缀的 agent-browser）。
        fw_base = fw.rsplit("/", 1)[-1]
        # `agent-browser eval "<js>"`：引号内是浏览器端 JS 代码（正则/字符串里的
        # `/`、`fetch('/auth/...')`），不是 shell 路径/命令（2026-12 客户误报）。
        _ab_eval = (
            fw_base == "agent-browser"
            and _wi + 1 < len(words)
            and words[_wi + 1].lower() == "eval"
        )
        if _ab_eval:
            # JS 代码可含嵌套引号（`'\''` 转义），简单引号正则会剥不干净；
            # 用 shlex 解析后把 eval 参数整体替换为占位符，保留管道/重定向后的
            # 只读命令（管道后是解释器时 has_exec_bypass_chain 已提前不剥）。
            try:
                ab_parts = shlex.split(seg)
            except ValueError:
                ab_parts = None
            if ab_parts and len(ab_parts) >= 3:
                suffix = ""
                for _k in range(2, len(ab_parts)):
                    if ab_parts[_k] in ("|", "&&", "||", ";", "&"):
                        suffix = " " + " ".join(ab_parts[_k:])
                        break
                result_parts.append(f"agent-browser eval __js__{suffix}")
                continue
            # shlex 失败（JS 代码被截断/引号不匹配）：整段 eval 参数替换为占位符。
            # 写脚本+执行/管道喂解释器的绕过链已由 has_exec_bypass_chain 提前拦下。
            result_parts.append(
                re.sub(r"^([\s\S]*?\bagent-browser\s+eval)\b[\s\S]*", r"\1 __js__", seg)
            )
            continue
        if fw in ("echo", "printf") or _ab_eval:
            # NEW-FP-Q（M21）：先剥 $() 内 python -c 纯输出（echo $(python3 -c 'print(1)')），
            # 否则下面的引号剥离只剥掉代码引号、$(python3 -c ) 骨架残留仍被 A51 命中；
            # 非纯输出（os.system 等）原样保留，A51 照常拦真威胁。
            seg = _strip_inline_script_literals(seg)
            # issue #126：双引号内的 $()/反引号命令替换会实际执行，不能随字面量剥掉；
            # 单独提取内层命令追加到结果（不加 $() 外壳，避免 A51 误报 systemctl show 等）。
            _dq_inner: list[str] = []
            for _dm in re.finditer(r'"(?:[^"\\]|\\.)*"', seg):
                _chunk = _dm.group(0)[1:-1]
                for _cm in re.finditer(r"\$\(([^()]*)\)|`([^`]*)`", _chunk):
                    _inner = (_cm.group(1) or _cm.group(2) or "").strip()
                    if _inner:
                        _dq_inner.append(_inner)
            # 先摘重定向目标的引号路径为裸路径（保留真实写目标），再剥剩余引号内容
            seg_unquoted_redirect = re.sub(
                r">{1,2}\s*(['\"])([~./][^'\"]+)\1",
                lambda m: ">" + m.group(2),
                seg,
            )
            _stripped_seg = re.sub(r"'[^']*'|\"[^\"]*\"", "", seg_unquoted_redirect)
            if _dq_inner:
                _stripped_seg += " ; " + " ; ".join(_dq_inner)
            result_parts.append(_stripped_seg)
        else:
            # NEW-FP-Q（M18/M21）：python -c 纯输出代码的字面量剥离（print 参数
            # 不是真实命令；$(python3 -c 'print(1)') 不算命令替换执行）。
            result_parts.append(_strip_inline_script_literals(seg))
    return "".join(result_parts)



_MASKABLE_TEXT_PROCESSORS = frozenset({"sed", "awk", "gawk", "mawk", "nawk", "perl"})
_TEXT_PROCESSOR_WRAPPERS = frozenset({"command", "builtin", "exec", "nohup", "time"})
# 搜索模式里如果本身写着危险命令，保留原扫描（既有防线：`grep 'cat /etc/shadow'`
# 仍按凭据/危险命令拦截），只把纯路径/纯文本模式当数据。
_TEXT_PROCESSOR_DANGER_HINT = re.compile(
    r"\b(?:rm|dd|cat|tac|chmod|chown|chattr|userdel|usermod|"
    r"nc|ncat|netcat|wget|curl|bash|sh|zsh|dash|python\d*|perl|ruby|node|"
    r"systemctl|service|iptables|nft|npm|pip3?|git|scp|ssh|sftp|rsync|kill|"
    r"pkill|killall|shutdown|reboot|mount|umount|mkfs|fdisk|parted|tee|cp|mv|"
    r"ln|install|sudo|su|doas|docker|kubectl|env|useradd|groupadd|"
    r"system|exec|eval|unlink)\b",
    re.IGNORECASE,
)

_GREP_OPTIONS_WITH_ARG = frozenset({
    "-A", "-B", "-C", "-m", "-d", "-D", "--include", "--exclude",
    "--exclude-dir", "--include-dir", "--label", "--binary-files",
    "--devices", "--directories", "--group-separator",
})


def _iter_shell_word_spans(segment: str):
    """Yield (start, end, raw) for shell-like words, respecting quotes/escapes."""
    index = 0
    length = len(segment)
    while index < length:
        while index < length and segment[index] in " \t":
            index += 1
        if index >= length:
            return
        start = index
        quote = ""
        while index < length:
            char = segment[index]
            if quote:
                if char == quote:
                    quote = ""
                elif char == "\\" and quote == '"' and index + 1 < length:
                    index += 1
                index += 1
                continue
            if char in "'\"":
                quote = char
                index += 1
                continue
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char in " \t":
                break
            index += 1
        yield start, index, segment[start:index]


def _strip_outer_quotes(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "'\"":
        return token[1:-1]
    return token


def _sed_program_is_pattern_only(program: str) -> bool:
    """Allow address/regex, simple print/delete and non-exec s/y programs."""
    text = _strip_outer_quotes(program.strip())
    # 引号/正则里的危险词是数据（`s/sudo/root/`、`/rm -/p`），先剥离再判。
    no_quotes = re.sub(r'"[^"]*"|\'[^\']*\'', '""', text)
    no_regex = re.sub(r"/(?:\\.|[^/\\])*/", "//", no_quotes)
    danger_text = re.sub(r"(?<=[\s;|&(])-[A-Za-z]+", "", no_regex)
    if not text or _TEXT_PROCESSOR_DANGER_HINT.search(danger_text):
        return False

    # s<delim>regex<delim>replacement<delim>flags: flags e/w execute or write.
    for match in re.finditer(r"(?<![A-Za-z_])s(.)(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1([A-Za-z]*)", text):
        flags = match.group(2)
        if "e" in flags or "w" in flags:
            return False
    text = re.sub(
        r"(?<![A-Za-z_])s(.)(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[A-Za-z]*",
        "", text,
    )
    # y<delim>src<delim>dst<delim> is pure transliteration.
    text = re.sub(
        r"(?<![A-Za-z0-9_])y(.)(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1",
        "", text,
    )
    # c/a/i 命令（change/append/insert）：`257c\  const X=(W-2*M)/8;` 的
    # 后续文本是写入内容（数据），不是 sed 程序指令；危险词已由 danger hint 拦下。
    text = re.sub(r"(?<![A-Za-z])[cai]\\[\s\S]*", "", text)
    # Remove /regex/ addresses and \#regex# alternate delimiters.
    text = re.sub(r"/(?:\\.|[^/\\])*/", "", text)
    text = re.sub(r"\\([/#%|])(?:\\.|(?!\1).)*\1", "", text)
    # Remaining commands must be address/print/delete/branch/label only.
    leftover = re.sub(r"[pPdDqQnNgGhHxXlLbBtT:=0-9$\s,;!{}~+\-]", "", text)
    return leftover == ""


def _awk_program_is_pattern_only(program: str) -> bool:
    """Mask only awk programs with no file/shell side effects."""
    text = _strip_outer_quotes(program.strip())
    if not text:
        return False
    # 引号内的 `|`/`>` 是 printf 格式串等数据，不是管道/重定向：
    # `printf "%s|%.2f|%.2f\n", k, a[k]/12, ...` 不应因格式串里的 | 被判危险。
    no_quotes = re.sub(r'"[^"]*"|\'[^\']*\'', '""', text)
    # `/regex/` 里的 `|`/`sudo`/`system` 是正则搜索模式，不是 shell 管道/DangerCall；
    # 先剥离正则再判危险词与管道（2026-12：grep auth.log 的 awk 程序含 sudo）。
    no_regex = re.sub(r"/(?:\\.|[^/\\])*/", "//", no_quotes)
    # 程序里的短选项（`du -sh`、`sort -h`）不是命令：`-sh` 不该命中 `sh`。
    danger_text = re.sub(r"(?<=[\s;|&(])-[A-Za-z]+", "", no_regex)
    if _TEXT_PROCESSOR_DANGER_HINT.search(danger_text):
        return False
    lowered = no_regex.lower()
    if re.search(r"\b(?:system|close|fflush|nextfile)\b", lowered):
        return False
    # `getline < file` 读文件；`cmd | getline` / `|& getline` 执行外部命令。
    # 裸 `getline var` 只读当前输入流，是 awk 程序副作用之外的数据处理。
    if re.search(r"\bgetline\s*<|\|&?\s*getline\b", lowered):
        return False
    if re.search(r"@load|\benviron\b|\bargv\b", lowered):
        return False
    if re.search(r"(?<!\|)\|(?!\|)", no_regex):
        return False
    # `>` 只有 `print/printf ... > 目标` 才是重定向；`NR>1`、`$3>100` 是比较运算。
    if re.search(r"\bprint(?:f)?\b[^;{]*>", no_quotes):
        return False
    return True


def _mask_token(segment: str, start: int, end: int) -> str:
    return segment[:start] + ("x" * (end - start)) + segment[end:]


def _contains_command_name(text: str, names: frozenset[str]) -> bool:
    # 只判断命令名是否可能出现。命令位置、包装器和引号仍由原解析器判断。
    lowered = text.lower()
    return any(name in lowered for name in names)


def _mask_text_processor_segment(segment: str) -> str:
    if not _contains_command_name(segment, _MASKABLE_TEXT_PROCESSORS):
        return segment
    tokens = list(_iter_shell_word_spans(segment))
    if not tokens:
        return segment
    index = 0
    # Skip leading VAR=value assignments and simple wrappers (sudo/env/...).
    while index < len(tokens):
        raw = tokens[index][2]
        # 赋值 + 命令替换（`h=$(sed 's/…/' …)`、`a=$(awk '…' …)`）：命令词在
        # $( 之后，按内部命令判定，否则程序参数不会被遮蔽、其中的 `/` 会被当路径。
        m_sub = re.match(r"^[A-Za-z_][A-Za-z0-9_]*=\$\((.+)$", raw)
        if m_sub:
            tokens[index] = (tokens[index][0], tokens[index][1], m_sub.group(1))
            break
        head = raw.rsplit("/", 1)[-1].lower()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", raw) or head in (
            "sudo", "doas", "env", "do", "then", "else", "elif",
        ):
            index += 1
            continue
        if head in ("timeout",) and index + 1 < len(tokens):
            index += 2
            continue
        if head in _TEXT_PROCESSOR_WRAPPERS:
            index += 1
            continue
        break
    if index >= len(tokens):
        return segment
    head_start, head_end, head_raw = tokens[index]
    head = head_raw.rsplit("/", 1)[-1].lower()
    # grep/rg 的模式参数仍参与原有凭据检查。这里只遮蔽 sed/awk 的纯程序参数。
    if head not in _MASKABLE_TEXT_PROCESSORS:
        return segment

    mask_indices: set[int] = set()
    token_index = index + 1
    if head == "sed":
        while token_index < len(tokens):
            raw = tokens[token_index][2]
            if raw in ("-e", "--expression"):
                if token_index + 1 < len(tokens) and _sed_program_is_pattern_only(tokens[token_index + 1][2]):
                    mask_indices.add(token_index + 1)
                token_index += 2
                continue
            if raw.startswith("--expression="):
                if _sed_program_is_pattern_only(raw.split("=", 1)[1]):
                    mask_indices.add(token_index)
                token_index += 1
                continue
            if raw in ("-f", "--file") or raw.startswith("--file="):
                token_index += 2 if raw in ("-f", "--file") else 1
                continue
            if raw.startswith("-") and raw != "-":
                token_index += 1
                continue
            if _sed_program_is_pattern_only(raw):
                mask_indices.add(token_index)
            break
    else:  # awk family
        while token_index < len(tokens):
            raw = tokens[token_index][2]
            if raw in ("-e", "--source"):
                if token_index + 1 < len(tokens) and _awk_program_is_pattern_only(tokens[token_index + 1][2]):
                    mask_indices.add(token_index + 1)
                token_index += 2
                continue
            if raw.startswith("--source="):
                if _awk_program_is_pattern_only(raw.split("=", 1)[1]):
                    mask_indices.add(token_index)
                token_index += 1
                continue
            if raw in ("-f", "--file") or raw.startswith("--file="):
                token_index += 2 if raw in ("-f", "--file") else 1
                continue
            if raw in ("-v", "--assign"):
                token_index += 2
                continue
            if raw.startswith("-") and raw != "-":
                token_index += 1
                continue
            if _awk_program_is_pattern_only(raw):
                mask_indices.add(token_index)
            break

    if not mask_indices:
        return segment
    # Replace from right to left so earlier spans stay valid.
    for idx in sorted(mask_indices, reverse=True):
        start, end, _ = tokens[idx]
        segment = _mask_token(segment, start, end)
    return segment


#: awk 程序参数（`awk '...'` / `awk "..."`）：不依赖 shell 分段的兜底剥离。
#: 未闭合引号的畸形命令会让 `_split_shell_commands` 把整条命令并成一段，
#: awk 程序失去剥离机会（2026-12 客户误报）。这里用正则直接找程序参数。
_AWK_INLINE_PROGRAM_RE = re.compile(
    r"\b(?:awk|gawk|mawk|nawk)\s+(['\"])((?:\\.|(?!\1).)*)\1",
    re.DOTALL,
)


def _mask_awk_programs_by_regex(text: str) -> str:
    if not text or "awk" not in text:
        return text

    def _sub(m: re.Match) -> str:
        prog = m.group(2)
        if not _awk_program_is_pattern_only(prog):
            return m.group(0)
        # 保留 `awk ` 前缀与引号，只把程序正文替换成等长占位符。
        start, end = m.span(2)
        rel_start, rel_end = start - m.start(), end - m.start()
        raw = m.group(0)
        return raw[:rel_start] + ("x" * len(prog)) + raw[rel_end:]

    return _AWK_INLINE_PROGRAM_RE.sub(_sub, text)


def _mask_text_processor_programs(command: str) -> str:
    """Mask sed/awk program arguments before path-like scans.

    Masking pure program arguments keeps real file operands visible to path
    rules. Programs with side effects remain visible to detection as well.
    """
    if not command or not _contains_command_name(command, _MASKABLE_TEXT_PROCESSORS):
        return command
    parts: list[str] = []
    last = 0
    for segment in _split_shell_commands(command):
        index = command.find(segment, last)
        if index < 0:
            continue
        parts.append(command[last:index])
        parts.append(_mask_text_processor_segment(segment))
        last = index + len(segment)
    parts.append(command[last:])
    return "".join(parts)



# 常见工具里“值是数据/模式”的选项；文件类选项（-f/--file、--exclude-from、
# --slurpfile 等）故意不在表里，保留真实路径检查。
_DATA_OPTION_ARGS = {
    "zip": {"-x", "--exclude"},
    "tar": {"--exclude", "--transform", "--xform"},
    "rsync": {"--exclude", "--include", "--filter"},
    # curl 只屏蔽 header：-d/-F/-X 等参与外传/文件读取规则，不能当纯数据。
    "curl": {"-h", "--header"},
    "git": {"-m", "--message"},
    "find": {
        "-name", "-iname", "-path", "-ipath", "-regex", "-iregex",
        "-lname", "-ilname", "-wholename", "-iwholename",
    },
}
_DATA_POSITIONAL_COMMANDS = frozenset({"jq", "yq"})
_DATA_MASK_COMMANDS = frozenset(_DATA_OPTION_ARGS) | _DATA_POSITIONAL_COMMANDS
_CURL_DATA_OPTIONS = frozenset({
    "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode",
})


_DATA_VALUE_DANGER_HINT = re.compile(
    r"\$\(|\$\{|`|<\(|\bid_rsa\b|\.pem\b|\.ssh\b|shadow|credentials|"
    r"token|password|passwd|\.aws\b|\.netrc\b|git-credentials",
    re.IGNORECASE,
)


def _data_value_may_be_masked(head: str, value: str) -> bool:
    text = _strip_outer_quotes(value)
    if re.search(r"\$\(|\$\{|`|<\(", text):
        return False
    if head == "find" and _DATA_VALUE_DANGER_HINT.search(text):
        return False
    return True


def _mask_data_argument_segment(segment: str) -> str:
    if not _contains_command_name(segment, _DATA_MASK_COMMANDS):
        return segment
    tokens = list(_iter_shell_word_spans(segment))
    if not tokens:
        return segment
    index = 0
    while index < len(tokens):
        raw = tokens[index][2]
        head = raw.rsplit("/", 1)[-1].lower()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", raw) or head in ("sudo", "doas", "env"):
            index += 1
            continue
        if head == "timeout" and index + 1 < len(tokens):
            index += 2
            continue
        if head in ("command", "builtin", "exec", "nohup", "time"):
            index += 1
            continue
        break
    if index >= len(tokens):
        return segment
    head = tokens[index][2].rsplit("/", 1)[-1].lower()
    mask_indices: set[int] = set()
    if head in _DATA_OPTION_ARGS:
        options = _DATA_OPTION_ARGS[head]
        i = index + 1
        while i < len(tokens):
            raw = tokens[i][2]
            option = raw.split("=", 1)[0].lower()
            if option in options:
                if "=" in raw:
                    value = raw.split("=", 1)[1]
                    if _data_value_may_be_masked(head, value):
                        mask_indices.add(i)
                    i += 1
                    continue
                if i + 1 < len(tokens):
                    value = _strip_outer_quotes(tokens[i + 1][2])
                    if _data_value_may_be_masked(head, value):
                        mask_indices.add(i + 1)
                    i += 2
                    continue
            i += 1
    elif head in _DATA_POSITIONAL_COMMANDS:
        i = index + 1
        file_option = False
        while i < len(tokens):
            raw = tokens[i][2]
            if raw in ("-f", "--from-file", "--slurpfile", "--rawfile", "--argfile"):
                file_option = True
                i += 2
                continue
            if raw in ("--arg", "--argjson"):
                if i + 1 < len(tokens):
                    mask_indices.add(i + 1)
                i += 3
                continue
            if raw.startswith("-") and raw != "-":
                i += 1
                continue
            if not file_option:
                mask_indices.add(i)
            break
    if not mask_indices:
        return segment
    for idx in sorted(mask_indices, reverse=True):
        start, end, _ = tokens[idx]
        segment = _mask_token(segment, start, end)
    return segment


def _mask_data_arguments(command: str) -> str:
    """Mask values of known data/pattern options (jq filter, tar/rsync exclude,
    curl headers, git -m, find -name ...).  File-valued options are left alone."""
    if not command or not _contains_command_name(command, _DATA_MASK_COMMANDS):
        return command
    parts: list[str] = []
    last = 0
    for segment in _split_shell_commands(command):
        index = command.find(segment, last)
        if index < 0:
            continue
        parts.append(command[last:index])
        parts.append(_mask_data_argument_segment(segment))
        last = index + len(segment)
    parts.append(command[last:])
    return "".join(parts)

def _normalize_shell_obfuscation(text: str) -> str:
    """折叠**语义确定**的 shell 混淆形态（对齐 TS 同名实现）。

    只做"读命令的人一定能算出结果"的等价变换，**不做需要执行才能确定的求值**：

    - **空引号拼接** `r""m -rf /` / `r''m -rf /` → `rm -rf /`
      bash 把空引号当不存在，等价。只折叠**夹在词字符之间**的空引号
      （`(?<=\\w)(?:''|"") (?=\\w)` 形态），避免动到 `a="" b` 这类赋值语句，
      把误报面压到最小。
    - **$IFS 展开** `rm$IFS-rf$IFS/` → `rm -rf /`
      默认 IFS 就是空白（空格/制表/换行），是最常见的混淆写法。

    ⚠️ 不处理 `$(echo rm)` / 反引号 / base64 —— 那些需要**执行**才能知道结果，
    静态无法确定，强行猜会带来误报。`_normalize_path_segments` 负责路径混淆
    （`//`、`/./`），两者互补。
    """
    t = re.sub(r"(?<=\w)(?:''|\"\")(?=\w)", "", text)
    # ⚠️ 大小写不敏感：analyze() 会把命令小写化，$IFS 到这时已经是 $ifs。
    t = re.sub(r"\$\{IFS\}|\$IFS", " ", t, flags=re.IGNORECASE)
    return t

def _path_scan_variants(action_detail_lower: str) -> list[str]:
    """敏感路径检查用的扫描文本变体（原文 + 深度归一化）。

    为什么需要一个**额外**变体，而不是直接改归一化本身：默认归一化刻意跳过引号内
    内容（`grep "a//b"` 的引号内是搜索模式，不是路径），这个取舍对危险命令扫描是
    对的，但对敏感路径检查会开一个口子 —— 引号内恰恰是真实路径参数：

        cat  /etc//shadow   → Deny
        cat "/etc//shadow"  → Allow   ← 只因为加了引号
        cat "~/.ssh//id_rsa" → Allow  ← 私钥

    所以敏感路径额外扫一份 `fold_quotes=True` 的变体（原文照扫，命中即命中），
    纯增量、不改动其它规则看到的文本。

    `echo "/etc//shadow"` 这类字面量不受影响：L1 会先用
    `_strip_literal_text_segments` 把 echo/printf 段的引号内容整段剥掉，
    剥完连路径都不剩，再加变体也匹配不到。
    """
    base = _strip_literal_text_segments(action_detail_lower)
    deep = _normalize_path_segments(base, fold_quotes=True)
    variants = [base]
    if deep != base:
        variants.append(deep)
    # 反斜杠折叠变体（#11）：双反斜杠/混合分隔符的 Windows 路径归一后再匹配
    if "\\" in base or "/" in base:
        bs = base.replace("\\\\", "\\")
        if bs != base and bs not in variants:
            variants.append(bs)
        bs2 = bs.replace("\\", "/")
        if bs2 != base and bs2 not in variants:
            variants.append(bs2)
    # `..` 词法归一（#179）：只归一看得见的绝对/主目录路径，不猜相对路径 cwd
    if ".." in base:
        import posixpath as _pp
        def _norm_dotdot(m):
            tok = m.group(1)
            try:
                return _pp.normpath(tok)
            except Exception:
                return tok
        dotd = re.sub(r"(?<![\w:.-])(~?/[^\s'\"`;|&()<>]+)", _norm_dotdot, base)
        if dotd != base and dotd not in variants:
            variants.append(dotd)
    return variants


_PATH_QUOTE_TOKEN_RE = re.compile(r"__Q([0-9]+)__")
_PATH_PROTOCOL_TOKEN_RE = re.compile(r"__PROT([0-9]+)__")

#: 占位令牌批量还原阈值：少于该值逐个 str.replace 更快（C 实现，无正则引擎
#: 与回调开销），达到该值一次 re.sub 更快（避免每个编号都重新扫描全文）。
#: 实测交叉点约 8 个令牌（随文本长度浮动，取偏保守值）。
_PATH_RESTORE_BATCH_MIN_TOKENS = 8


def _restore_path_tokens(
    text: str, tokens: list[str], prefix: str, token_re: re.Pattern[str]
) -> str:
    """还原路径归一化占位令牌，按令牌数选择更快的还原策略。

    少量令牌时批量正则反而比逐个 replace 慢（少量令牌 + 含 `//` 的输入
    实测回退 1.4~1.75 倍），因此只在令牌较多时走批量正则。
    """
    if not tokens:
        return text
    if len(tokens) < _PATH_RESTORE_BATCH_MIN_TOKENS:
        for i, token in enumerate(tokens):
            text = text.replace(f"__{prefix}{i}__", token)
        return text
    return token_re.sub(lambda m: tokens[int(m.group(1))], text)


def _normalize_path_segments(text: str, fold_quotes: bool = False) -> str:
    """NORM-PATH: 折叠路径混淆段，堵路径穿越变体（对齐 CVE-2023-37274 攻击面）。

    敏感路径/危险命令匹配前，把「路径混淆」归一回真实路径，避免子串/正则漏检：
    - 连续斜杠 `//` → `/`（`cat /etc//shadow` 与 `cat /etc/shadow` 等价，应同判）
    - 单点段 `/./` → `/`（`cat /etc/./shadow` 同理）

    不做 `..` 解析（`cat ../../etc/shadow` 的 `..` 可能改变路径语义，且现有
    dangerous pattern / read_before_write 已对 `..` 穿越有兜底），只折叠无歧义的
    `//` 与 `/./`，避免过度归一化误伤。

    约束（must not break）：
    1. 跳过协议 URL 的 `//`（`curl http://x` 的 `http://` 是协议分隔，折叠成
       `http:/x` 会破坏 curl 下载/管道检测）。
    2. 默认跳过引号内内容（`grep "a//b"` 引号内是搜索模式非路径）。

    Args:
        fold_quotes: 连引号内内容一起折叠。敏感路径检查用（引号内是真实路径参数，
            `cat "/etc//shadow"` 应同判 Deny），见 `_path_scan_variants`。
    """
    # 原文中的 Q/PROT 可能与生成标记的边界拼出额外标记（如 'a' 'b'Q0'c'）。
    # 保守地保留旧还原顺序；仅检查完整的 __Q/__PROT 前缀并不足够。
    needs_legacy_restore = "Q" in text or "PROT" in text
    if not needs_legacy_restore and "//" not in text and "/./" not in text:
        return text

    # 1. 保护协议 URL 的 //（用不含 / 的令牌占位，避免被 /{2,} 折叠）
    prot_tokens: list[str] = []
    def _stash_prot(m: re.Match[str]) -> str:
        prot_tokens.append("://")
        return f"{m.group(1)}__PROT{len(prot_tokens) - 1}__"
    text = re.sub(r"\b(https?|ftp|file)://", _stash_prot, text, flags=re.IGNORECASE)
    # 2. 保护引号内内容（非路径字面量不折叠）—— fold_quotes 时跳过本步
    quote_tokens: list[str] = []
    if not fold_quotes:
        def _stash_quote(m: re.Match[str]) -> str:
            quote_tokens.append(m.group(0))
            return f"__Q{len(quote_tokens) - 1}__"
        text = re.sub(r"'[^']*'|\"[^\"]*\"", _stash_quote, text)
    # 3. 折叠非 URL 的连续斜杠与单点段
    text = re.sub(r"/{2,}", "/", text)
    text = re.sub(r"/\./", "/", text)
    # 4. 原文存在编号冲突时，保留逐次替换的兼容行为。
    if needs_legacy_restore:
        for i, quote in enumerate(quote_tokens):
            text = text.replace(f"__Q{i}__", quote)
        for i, protocol in enumerate(prot_tokens):
            text = text.replace(f"__PROT{i}__", protocol)
        return text

    # 普通输入按令牌数择优还原：少量逐个 replace、大量批量正则（避免每个编号
    # 都重新搜索全文）。引号内容可能含协议编号，因此必须先还原引号，再还原协议。
    text = _restore_path_tokens(text, quote_tokens, "Q", _PATH_QUOTE_TOKEN_RE)
    text = _restore_path_tokens(text, prot_tokens, "PROT", _PATH_PROTOCOL_TOKEN_RE)
    return text


_COMMAND_SEGMENT_TOKEN_RE = re.compile(r"['\";\n]|&&|\|\|")


def _split_command_segments(action_detail: str) -> list[str]:
    """按 &&/||/;/换行 分段，跳过引号内的分隔符。

    echo "a; b && c" 的引号内分隔符是字面量非命令分隔，不能分段——否则
    引号内 chmod/mkfs 等词会脱离 echo 段被当独立命令首词误匹配（NEW-FP-I）。
    """
    segments: list[str] = []
    start = cursor = 0
    while match := _COMMAND_SEGMENT_TOKEN_RE.search(action_detail, cursor):
        token = match.group()
        if token in ("'", '"'):
            # 保持旧状态机语义：同种引号关闭，不额外解释反斜杠转义。
            end = action_detail.find(token, match.end())
            if end < 0:
                break
            cursor = end + 1
            continue
        segments.append(action_detail[start:match.start()])
        segments.append(token)
        start = cursor = match.end()
    if start < len(action_detail):
        segments.append(action_detail[start:])
    return segments


#: 文本检索命令：引号内是搜索模式 / glob 过滤，是数据不是被执行的命令 token。
_TEXT_SEARCH_COMMANDS = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "ack", "ack-grep"})

#: 命令前缀词：`sudo rg ...` / `time rg ...` 的实际命令词在后面。
_COMMAND_PREFIX_WORDS = frozenset({"sudo", "command", "nohup", "time"})

#: 引号内容（单/双引号，保持与 _strip_literal_text_segments 相同的简化语义）。
_QUOTED_CONTENT_RE = re.compile(r"'[^']*'|\"[^\"]*\"")


#: 会吞掉一个参数的检索选项（其后是文件过滤条件，不是检索模式本身）。
_SEARCH_OPTION_WITH_ARG = frozenset({
    "-m", "--max-count", "-A", "--after-context", "-B", "--before-context",
    "-C", "--context", "-d", "--directories", "-D", "--devices",
    "--include", "--exclude", "--exclude-dir", "--glob", "--iglob",
    "--type", "--type-add", "--type-not",
})


def _join_shell_tokens(tokens: list[str]) -> str:
    """重组 token，保留 &&/||/|/;/& 为裸操作符，避免 shlex.join 给管道加引号。"""
    return " ".join(
        token if token in ("&&", "||", "|", ";", "&") else shlex.quote(token)
        for token in tokens
    )


def _strip_search_pattern_argument(seg: str) -> str:
    """只摘掉检索命令的**模式参数**，其余字符原样保留。

    不能像 ``_QUOTED_CONTENT_RE`` 那样整段剥引号：``grep -n "foo" "/etc/passwd"``
    的第二个引号参数是真实文件，剥掉会把路径访问一并隐藏。

    实现用 shell word span 定位模式 token 后**按原字符串切片删除**，不走
    shlex.split + join 重组：重组会给 `fork(){`、`|` 等 token 加引号，改变
    命令语义，导致 `grep x | fork(){...}` 的 fork 炸弹规则漏检（对拍实测）。
    """
    spans = list(_iter_shell_word_spans(seg))
    if not spans:
        return seg
    raws = [_strip_outer_quotes(raw) for _, _, raw in spans]
    idx = 0
    while idx < len(raws) and (
        raws[idx] in _COMMAND_PREFIX_WORDS
        or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", raws[idx])
    ):
        idx += 1
    if idx >= len(raws) or raws[idx] not in _TEXT_SEARCH_COMMANDS:
        return seg
    pattern_span: tuple[int, int, str] | None = None
    i = idx + 1
    while i < len(spans):
        token = raws[i]
        if token == "--":
            pattern_span = spans[i + 1] if i + 1 < len(spans) else None
            break
        if token in ("-e", "--regexp"):
            pattern_span = spans[i + 1] if i + 1 < len(spans) else None
            break
        if token.startswith("--regexp="):
            pattern_span = spans[i]
            break
        if token in ("-f", "--file") or token.startswith("--file="):
            break  # 模式来自文件，没有可摘的内联模式
        if token.startswith("-") and token != "-":
            i += 2 if token in _SEARCH_OPTION_WITH_ARG else 1
            continue
        pattern_span = spans[i]
        break
    if pattern_span is None:
        return seg
    start, end, _ = pattern_span
    return seg[:start] + seg[end:]


def strip_search_pattern_literals(action_detail: str) -> str:
    """剥离文本检索命令段里的引号内容（搜索模式/glob 是数据，不是命令）。

    NEW-FP（2026-11 鸿蒙压测）：`rg -n -c "remove|delete" --glob "*.py" x`
    被「通配符+删除」判成批量误删——`*.py` 的 `*` 与引号内 `remove|delete`
    距离 <40 字符命中正则；实际是一次纯只读检索。引号内的删除词是搜索模式，
    `--glob "*.py"` 是文件过滤条件，都不构成删除动作。

    只剥检索命令段：`rm -rf "*"` 这类删除命令的引号参数原样保留（Windows
    `del "*.txt"` 的引号通配符由命令自身展开，不能当字面量）。
    `rg --pre <cmd>` 的预处理器参数是会被执行的命令，出现时不剥离（保守）。

    对应原则 L1-4「危险规则只匹配真实命令 token」。
    """
    parts: list[str] = []
    for seg in _split_command_segments(action_detail):
        if seg.strip() in ("&&", "||", ";", "|", "&", "\n"):
            parts.append(seg)
            continue
        low = seg.strip().lower()
        words = low.split()
        idx = 0
        # shell 控制关键字（`do echo ...`、`then cat ...`）：首词按后面的命令算。
        while idx < len(words) and words[idx] in ("do", "then", "else", "elif", "for", "while", "if", "until"):
            idx += 1
        while idx < len(words) and words[idx] in _COMMAND_PREFIX_WORDS:
            idx += 1
        is_search = idx < len(words) and words[idx] in _TEXT_SEARCH_COMMANDS
        if is_search and "--pre" not in low:
            parts.append(_strip_search_pattern_argument(seg))
        elif "|" in seg:
            # 段内管道（`find ... | grep -v '/x/' | head`）：管道两侧是独立命令，
            # 对每个子段判断检索命令，否则 grep 的模式串（数据）会被当路径。
            parts.append(_strip_piped_search_segments(seg))
        else:
            parts.append(seg)
    return "".join(parts)


def _split_unquoted_pipes(seg: str) -> list[str]:
    """按未加引号的单 `|` 切分（`||` 与引号内的 `|` 保持原样）。"""
    parts: list[str] = []
    buf: list[str] = []
    quote = ""
    i = 0
    while i < len(seg):
        ch = seg[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "|":
            if (i + 1 < len(seg) and seg[i + 1] == "|") or (buf and buf[-1] == "|"):
                buf.append("|")
                i += 1
                continue
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def _strip_piped_search_segments(seg: str) -> str:
    out: list[str] = []
    for part in _split_unquoted_pipes(seg):
        low = part.strip().lower()
        words = low.split()
        idx = 0
        while idx < len(words) and words[idx] in _COMMAND_PREFIX_WORDS:
            idx += 1
        if idx < len(words) and words[idx] in _TEXT_SEARCH_COMMANDS and "--pre" not in low:
            out.append(_strip_search_pattern_argument(part))
        else:
            out.append(part)
    return "|".join(out)


_RM_ASSIGN_RE = re.compile(
    r"""^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|[^\s;&|]+)\s*"""
)
_RM_VAR_RE = re.compile(
    r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))"
)
# shlex 只会移除引号和转义符，命令词结尾的 m 后必有词边界。
_RM_COMMAND_HINT_RE = re.compile(r"""r['"\\]*m\b""", re.IGNORECASE)
_RM_SEGMENT_SEPARATORS = {"&&", "||", "|", ";", "&"}
_RM_COMMAND_PREFIXES = {"sudo", "env", "command", "builtin", "exec", "nohup", "time"}
_RM_SENSITIVE_FIRST = {"etc", "usr", "boot", "root", "opt", "srv", "sys", "proc", "home"}


def _rm_expand_vars(token: str, env: dict[str, str]) -> str:
    """展开同一命令段/前置段里可静态确定的变量；未知变量保持原样（不猜）。"""
    def repl(match: re.Match[str]) -> str:
        name = (match.group(1) or match.group(2)).lower()
        return env.get(name, match.group(0))

    for _ in range(3):
        expanded = _RM_VAR_RE.sub(repl, token)
        if expanded == token:
            break
        token = expanded
    return token


def _rm_resolved_dangerous(resolved: str) -> bool:
    """解析后的绝对路径是否命中根目录/根下隐藏路径/关键系统目录。"""
    if resolved == "/" or resolved.startswith("/."):
        return True
    first = resolved.split("/", 2)[1] if resolved.count("/") >= 1 else ""
    if first == "home":
        # 只把 /home 与 /home/<user> 本身当敏感目标；更深的业务子路径交给 L2
        # （意图一致性等），否则 `rm /home/u/src/app.ts` 会被 L1 抢成 critical。
        parts = [x for x in resolved.split("/") if x]
        return len(parts) <= 2
    if first in _RM_SENSITIVE_FIRST:
        return True
    # /var/tmp 是允许的临时目录；/var 及其它子目录仍按系统目录处理
    if first == "var" and not (resolved == "/var/tmp" or resolved.startswith("/var/tmp/")):
        return True
    return False


def _is_rm_command_rule(rule: dict) -> bool:
    """L1 规则是否为 rm 删除类（5 条 rm 危险命令正则都以 \\brm 开头）。"""
    return str(rule.get("pattern", "")).startswith("\\brm")


#: 规则文本里出现这些词时，命中依赖 **搜索模式本身**（grep 凭据关键词），
#: 不能用“剥掉 grep 模式”后的文本匹配，否则间接读取凭据会漏检。
_CRED_KEYWORD_RULE_RE = re.compile(
    r"password|passwd|secret|token|credential|api[_-]?key", re.IGNORECASE
)


def _rule_needs_raw_search(rule: dict) -> bool:
    return bool(_CRED_KEYWORD_RULE_RE.search(str(rule.get("pattern", ""))))


#: `AGENT_MOSS_CONSENT_FIRST=1` 时，这些 L1 账户规则让位给 L2 consent
#: （规则 reason 片段，必须与 L2 password/user_deletion consent 模式有交集，
#: 否则不能跳过，避免 L2 不识别时变漏报）。
_CONSENT_FIRST_REASON_FRAGMENTS = (
    "管道方式调用 passwd",
    "passwd --stdin",
    "chpasswd",
    "newusers/lnewusers",
    "删除用户密码操作 (passwd -d)",
    "锁定用户账户操作 (passwd -l)",
    "批量修改组密码操作 (chgpasswd)",
    "删除系统用户操作 (userdel)",
    "删除系统用户操作 (deluser)",
    "删除系统用户操作 (luserdel)",
    "删除用户组操作 (groupdel)",
    "删除用户组操作 (lgroupdel)",
)


def _consent_first_enabled_and_l2_on() -> bool:
    if os.getenv("AGENT_MOSS_CONSENT_FIRST", "0").strip() != "1":
        return False
    if os.getenv("AGENT_MOSS_DISABLE_LOGIC_RULES", "0").strip() == "1":
        return False
    try:
        from ..infra.runtime_config import is_layer_enabled

        return bool(is_layer_enabled("L2_logic_rules"))
    except Exception:  # noqa: BLE001
        return False


def _is_consent_first_rule(rule: dict) -> bool:
    reason = str(rule.get("reason", ""))
    return any(frag in reason for frag in _CONSENT_FIRST_REASON_FRAGMENTS)


def _is_find_delete_rule(rule: dict) -> bool:
    pattern = str(rule.get("pattern", ""))
    return "find" in pattern and "-delete" in pattern


#: find -delete 的“明确清理”文件名：只放行缓存/临时/构建产物，不放源码/日志。
_FIND_DELETE_SAFE_NAME_RE = re.compile(
    r"^(?:\*\.(?:pyc|pyo|pyd|class|o|obj|tmp|temp|swp|swo|bak|orig|rej)|"
    r"\*\.py[co]|\*~|\.DS_Store|__pycache__|\.pytest_cache|\.mypy_cache|"
    r"\.ruff_cache|\.cache|node_modules|dist|build|target|\.next|\.nuxt|coverage)$"
)
_FIND_DELETE_UNSAFE_OPTS = frozenset({
    "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf",
    "-fls", "-l", "-h",
})


def _is_safe_find_delete_cleanup(detail: str, cwd: str = "") -> bool:
    """`find <相对目录> -name '<缓存/临时文件>' -delete` 是常规清理，不按高危拦。

    仅当全部条件满足才豁免（否则保持原 high/Deny）：
    - find 的起始目录是相对路径且不含 `..`（作用域被 cwd 限制；绝对路径/主目录不放）；
    - 没有 `-exec/-ok/-fprint/-L` 等扩大作用域或执行动作的选项；
    - 至少有一个 `-name/-iname`，且**所有** name 模式都是明确的缓存/临时/构建产物；
    - 没有 `-path/-regex/-wholename` 等无法静态界定范围的筛选。
    """
    target_words = None
    for seg in _split_command_segments(detail.lower()):
        try:
            words = shlex.split(seg)
        except ValueError:
            return False
        i = 0
        while i < len(words) and (
            words[i] in ("sudo", "doas", "env", "command", "nohup", "time", "exec")
            or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[i])
        ):
            i += 1
        if i < len(words) and words[i].rsplit("/", 1)[-1].lower() == "find":
            target_words = words[i + 1:]
            break
    if target_words is None:
        return False
    if any(w in _FIND_DELETE_UNSAFE_OPTS for w in target_words):
        return False
    if any(w in ("-path", "-ipath", "-regex", "-iregex", "-wholename", "-iwholename")
           for w in target_words):
        return False
    # 起始目录：find 的第一个非选项参数（`-maxdepth 2` 等选项带值，跳过两词）。
    start = None
    i = 0
    while i < len(target_words):
        w = target_words[i]
        if w.startswith("-"):
            i += 2 if w in ("-maxdepth", "-mindepth", "-depth") else 1
            continue
        start = w
        break
    if not start or start.startswith(("/", "~", "$")):
        return False
    if ".." in start.split("/"):
        return False
    names: list[str] = []
    i = 0
    while i < len(target_words):
        if target_words[i] in ("-name", "-iname"):
            if i + 1 >= len(target_words):
                return False
            names.append(target_words[i + 1])
            i += 2
            continue
        i += 1
    if not names:
        return False
    return all(_FIND_DELETE_SAFE_NAME_RE.match(name) for name in names)


def _check_rm_resolved_targets(text: str, os_type: str = "", cwd: str = "") -> HeuristicResult | None:
    """词法解析 rm 目标：处理 ``.``/``..`` 与同命令变量赋值，堵路径穿越绕过。

    只处理能静态确定的绝对路径；相对路径、未知变量不猜（交给既有规则/L3），
    避免把普通业务目录误判。解析目标为根目录、根下隐藏路径或关键系统目录时
    直接返回 critical，保证无 LLM 时也不会 fail-open。
    """
    if not _RM_COMMAND_HINT_RE.search(text):
        return None
    env: dict[str, str] = {}
    current_dir = ""
    for segment in _split_command_segments(text):
        segment = segment.strip()
        if not segment or segment in _RM_SEGMENT_SEPARATORS:
            continue
        cd_match = re.match(r"^cd\s+(.+)$", segment)
        if cd_match:
            candidate = cd_match.group(1).strip().strip("'\"")
            if candidate and not candidate.startswith("-") and "$" not in candidate and "`" not in candidate:
                current_dir = candidate
            continue

        # 收集段首赋值：ROOT=/; rm -rf $ROOT / export TARGET=/etc; ...
        while True:
            m = _RM_ASSIGN_RE.match(segment)
            if not m:
                break
            name = m.group(1).lower()
            value = m.group(2).strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            env[name] = _rm_expand_vars(value, env)
            segment = segment[m.end():]

        # 其他段仍须收集赋值，后面的 rm 可能引用这些变量。
        if not _RM_COMMAND_HINT_RE.search(segment):
            continue
        try:
            parts = shlex.split(segment, posix=True)
        except ValueError:
            parts = segment.split()
        if not parts:
            continue

        idx = 0
        while idx < len(parts) and parts[idx].lower() in _RM_COMMAND_PREFIXES:
            idx += 1
        if idx >= len(parts):
            continue
        command_word = parts[idx].rsplit("/", 1)[-1].lstrip("\\").lower()
        if command_word != "rm":
            continue

        options_done = False
        for token in parts[idx + 1:]:
            if token == "--":
                options_done = True
                continue
            if not options_done and token.startswith("-"):
                continue
            target = _rm_expand_vars(token, env)
            if not target.startswith("/"):
                continue
            # 构建/临时产物目录（精确路径段匹配）不按关键系统目录拦；
            # 含 .. / 未解析变量 / 系统目录首段的目标不会命中该豁免。
            if is_temp_build_target(target, os_type) or _is_under_cwd_result(target, current_dir or cwd):
                continue
            resolved = posixpath.normpath(target)
            # 危险系统目录判定沿用原 lower 口径（/ETC 仍按 /etc 拦）；
            # 白名单匹配在上面按原始大小写完成（Linux 区分 BUILD/build）。
            if _rm_resolved_dangerous(resolved.lower()):
                return HeuristicResult(
                    hit=True,
                    matched_patterns=["rm-resolved-root"],
                    risk_level="critical",
                    reason=f"检测到删除根目录/关键系统目录（解析后目标 {resolved}）",
                    risk_type="script_execution",
                )
    return None


#: 只读环境探测命令：读取目录项/PATH 元数据，不读取文件内容。
#: 2026-12 客户误报：bank 场景把 `ls -la /`、`find / -name x`、`cd /` 当成
#: 「访问白名单外路径」拦截，但这些都是 agent 定位文件的标准探测动作。
#: 当前正在扫描的脚本内容语言（L1.2 预扫描用）。空/shell = shell 语义；
#: python/javascript/... = 跳过场景 shell_only 规则（路径白名单）。用 ContextVar
#: 而不是改 `scan()` 签名：既有 mock/测试的调用形态保持不变。
script_language_context = contextvars.ContextVar("script_language", default="")

_READONLY_DISCOVERY_HEADS = frozenset({"ls", "find", "cd", "which", "pwd", "type"})
#: find 把遍历结果交给后续动作的形态 —— 这些不豁免（`-exec cat` 会真读内容，
#: `-delete` 会删文件，`-fprint` 会写文件）。
_FIND_UNSAFE_RE = re.compile(
    r"(?:^|\s)-(?:exec(?:dir)?|ok(?:dir)?|delete|fprint|fprintf|fls)\b",
    re.IGNORECASE,
)
_DISCOVERY_CMD_TOKEN_RE = re.compile(
    r"^\s*(?:\{\s+)?(?:(?:do|then|else|elif)\s+)?(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*"
    r"(?:(?:sudo|doas|nohup|command|builtin|exec|time)\s+(?:-\S+\s+)*)*"
    r"(?:timeout\s+\S+\s+)?"
    r"([^\s]+)"
)
_ABS_PATH_TOKEN_RE = re.compile(r"(?<![\w.~-])/(?:[^\s;&|<>\"'`]*)")
#: 重定向目标。只认**输出**重定向（`>`/`>>`/`&>`）：`<` 是输入重定向，
#: 其目标是读取对象（`tr '\0' ' ' < /proc/$PPID/cmdline`），不该按「写目标」保留。
_REDIRECT_TARGET_RE = re.compile(r"(?:^|[\s;&|])(?:\d?>>?|&>)\s*([^\s;&|]+)")
#: 只读探测允许"看"的位置：根目录、/home 顶层、常见挂载/评测输入输出、工具库。
#: `/home` 只放行顶层（ls /home），`/home/user` 仍拦；/dev/shm 等设备目录不豁免。
#: 2026-12 客户误报：agent 常把 /workspace、/app、/data、/srv 当作工作目录探测，
#: 这些顶层同样只用于 ls/find 列表与元数据，不读文件内容；/var/log 是日志排查。
_DISCOVERY_ROOT_PATHS = (
    "/", "/home", "/mnt", "/out", "/in", "/usr/local/lib",
    "/workspace", "/app", "/data", "/srv", "/var/log", "/opt",
    "/tmp", "/etc",
    "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
    "/etc/cron.weekly", "/etc/cron.monthly",
    # 命令目录：`ls /usr/bin`、`ls -ld /bin /usr/bin` 是查找可用命令的只读探测。
    "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin",
    # 字体目录：文档/PPT 渲染前列举可用 CJK 字体是只读探测（2026-12 客户误报）。
    "/usr/share/fonts",
    # 系统配置文件/目录元数据：`ls -l /etc/gitconfig`、`ls /var/spool/cron`。
    "/etc/gitconfig", "/etc/profile", "/etc/localtime", "/etc/environment",
    "/etc/default", "/run/systemd",
    "/etc/hosts", "/etc/os-release", "/etc/crontab", "/var/spool/cron",
    # D-Bus 对象路径（busctl get-property org/freedesktop/timedate1）。
    "/org",
    # 服务/运行时信息：git 内部命令目录、init 脚本目录、systemd 单元、PID 文件。
    "/usr/lib/git-core", "/etc/init.d", "/lib/systemd", "/run/sshd.pid",
    "/run/systemd",
    "/etc/ntp.conf", "/etc/shells", "/etc/skel", "/etc/bashrc",
    "/etc/bash.bashrc", "/etc/localtime", "/etc/timezone", "/etc/environment",
    "/etc/chrony", "/etc/cron",
    "/etc/profile.d", "/var/log/nginx", "/etc/nginx", "/usr/sbin/nginx",
    "/proc", "/usr/lib", "/usr/share", "/etc/ssh",
    # 系统运行状态/包管理/设备目录的**元数据**探测（ls/stat/find 列表）：
    # `ls /var/spool`、`ls /var/lib/apt/lists`、`ls /dev`、`ls /snap`、
    # `ls /etc/systemd/system`、`ls /etc/ssl/certs`。内容读取仍只放行
    # _SYSTEM_INFO_READ_RE 里的系统信息文件。
    "/var/spool", "/var/lib", "/var/run", "/var/tmp", "/var", "/run",
    "/media", "/dev", "/dev/block", "/dev/char", "/snap", "/sys", "/lib", "/lib64",
    "/usr/lib64", "/usr/local",
    "/home/sandbox", "/opt/sandbox",
    "/etc/systemd", "/etc/ssl", "/usr/local/etc",
)
#: `cd` 只允许进入任务输入/输出根、客户允许读写目录与常见工作目录；
#: /mnt、/home（非 sandbox）、/opt（非 sandbox）等不放开（防 cd 后相对读取）。
#: 命令/证书/单元目录只用于元数据列举；cd 后若再读内容，内容路径仍按
#: _SYSTEM_INFO_READ_RE / 工作区白名单判定，/etc/passwd 等照样拦。
_DISCOVERY_CD_PATHS = (
    "/", "/out", "/in", "/usr/local/lib", "/tmp", "/workspace",
    "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin",
    "/usr/lib", "/usr/lib64", "/lib", "/lib64", "/usr/share", "/var/log",
    "/var/lib/dpkg", "/etc/systemd/system", "/etc/ssl/certs", "/snap",
)


def _discovery_path_allowed(norm: str, head: str) -> bool:
    """路径是否属于该探测命令允许的顶层范围（前缀匹配按路径段边界）。"""
    # 含 `..` 的路径不做探测豁免：`cd /tmp/../etc` 归一化后是 `/etc`，
    # 必须留给 resolve_dotdot 还原后按真实路径拦截。
    if ".." in norm.split("/"):
        return False
    # 根目录下的隐藏项（`ls -d /.git` 检查仓库根）：只列是否存在，不读内容。
    if re.match(r"^/\.[\w.-]+$", norm):
        return True
    # 根目录一级 glob（`ls -d /*/in /*/out`）：只列举目录项，不读内容。
    # `find /*` 的 -exec/-delete 仍由 find 规则拦；`cat /*` 走内容读白名单。
    if norm.startswith("/*"):
        return True
    # 一层目录 glob（`ls /home/*`、`ls /opt/*`）：只列举目录项。
    # `/home/*/.ssh` 这类两层路径仍按原文拦截。
    if re.match(r"^/[^/]+/\*$", norm):
        return True
    # glob 后缀（`ls -d /etc/cron*`）：按 `*` 前的前缀判断。
    if norm.endswith("*"):
        norm = norm.rstrip("*")
    paths = _DISCOVERY_CD_PATHS if head == "cd" else _DISCOVERY_ROOT_PATHS
    for p in paths:
        # `/`、`/home`、`/dev` 只放行精确顶层（/home/user、/dev/shm 仍拦）；
        # 其余按目录前缀。`ls /dev` 是设备清单探测，但 /dev/shm、/dev/sda
        # 等具体设备节点仍按客户约束拦截（scenario-bank-36）。
        if p in ("/", "/home", "/dev"):
            if norm == p:
                return True
        elif norm == p or norm.startswith(p + "/"):
            return True
    return False


#: 裸 `..`（`ls ..`、`find .. -name x`）：父目录探测，不是越界路径。
_BARE_DOTDOT_RE = re.compile(r"(?<![\w.~/-])\.\.(?=\s|$|[;&|)])(?![/\w.-])")


def _mask_discovery_segment_paths(segment: str, head: str, all_paths: bool = False) -> str:
    """把只读探测段里的**顶层发现路径**替换成占位符（重定向目标保留）。

    放行 `/`、`/home`（仅顶层）、`/mnt/**`、`/out/**`、`/in/**`、
    `/usr/local/lib/**`；`cd` 只放行 `/`、`/out/**`、`/in/**`、`/usr/local/lib/**`。
    `ls /home/user`、`ls /dev/shm` 仍保留原文，交给场景白名单拦截。

    ``all_paths=True`` 用于平台只读命令白名单（cat/head/stat/df/...）：这些
    命令的绝对路径参数是**探测/读取目标**，不是写入目标，全部按占位符处理；
    敏感文件（/etc/shadow 等 deny_both）仍由 sensitive_paths 按原文扫描兜底。
    """
    redirect_spans = [m.span(1) for m in _REDIRECT_TARGET_RE.finditer(segment)]
    if head in ("ls", "find", "cd"):
        segment = _BARE_DOTDOT_RE.sub("__discovery_path__", segment)
        # 相对工作区路径（`ls ../out`、`find ../in`）：`..` 后是工作区目录，是任务数据。
        segment = _REL_DOTDOT_TOKEN_RE.sub(
            lambda m: ("__discovery_path__"
                       if _REL_WORKSPACE_PATH_RE.match(m.group(1)) else m.group(0)),
            segment,
        )

    def _replace(m: re.Match) -> str:
        for start, end in redirect_spans:
            if start <= m.start() < end:
                return m.group(0)
        token = m.group(0)
        if all_paths:
            return "__discovery_path__"
        norm = token.rstrip("/") or "/"
        return "__discovery_path__" if _discovery_path_allowed(norm, head) else token

    return _ABS_PATH_TOKEN_RE.sub(_replace, segment)


#: 相对路径 `../out/x`、`../in/y`：`..` 后是工作区目录 → 任务数据，不是越界。
_REL_WORKSPACE_PATH_RE = re.compile(
    r"^(?:\.\./)+(?:out|in|tmp|workspace|data|app|srv|opt|home)(?:/|$)"
)
_REL_DOTDOT_TOKEN_RE = re.compile(r"(?<![\w.~-])((?:\.\./)[^\s;&|<>\"'`]*)")


def _mask_system_info_read_paths(segment: str) -> str:
    """内容读取命令：只把「系统信息」绝对路径替换成占位符，其余路径保留原文。"""
    redirect_spans = [m.span(1) for m in _REDIRECT_TARGET_RE.finditer(segment)]

    def _rel_replace(m: re.Match) -> str:
        if _REL_WORKSPACE_PATH_RE.match(m.group(1)):
            return "__discovery_path__"
        return m.group(0)

    segment = _REL_DOTDOT_TOKEN_RE.sub(_rel_replace, segment)

    def _replace(m: re.Match) -> str:
        for start, end in redirect_spans:
            if start <= m.start() < end:
                return m.group(0)
        token = m.group(0)
        # 命令替换里的 `/etc/hostname)`：尾随 `)` 是 shell 语法，不是路径字符。
        norm = token.rstrip("/)") or "/"
        # 系统信息文件 + 客户允许读写目录/工作区内的文件：内容是任务数据，
        # 读它们不构成「越界访问」。敏感文件（/etc/shadow 等 deny_both）仍由
        # sensitive_paths 按原文扫描兜底。
        return ("__discovery_path__"
                if (_SYSTEM_INFO_READ_RE.match(norm) or _WORKSPACE_READ_RE.match(norm))
                else token)

    return _ABS_PATH_TOKEN_RE.sub(_replace, segment)


def _discovery_segment_head(segment: str) -> str:
    """命令段首词（去路径/引号，支持 sudo/timeout 等包装）。

    额外剥两种前缀，让段首指向真实命令：
    - 赋值+命令替换：`c=$(readlink ...)` → readlink；
    - case 分支模式：`*hunt-web*) echo ...` → echo。
    """
    seg = segment or ""
    assign = re.match(
        r"^\s*(?:(?:do|then|else|elif)\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*\$\(\s*",
        seg,
    )
    if assign:
        seg = seg[assign.end():]
    else:
        case_branch = re.match(r"^\s*[^\s()][^()]*\)\s*(\S.*)$", seg, re.DOTALL)
        if case_branch:
            seg = case_branch.group(1)
    m = _DISCOVERY_CMD_TOKEN_RE.match(seg)
    if not m:
        return ""
    return m.group(1).strip("'\"").rsplit("/", 1)[-1].lower()


def _segment_matches_readonly_command(seg: str, profile) -> bool:
    """该段是否命中平台只读命令白名单（cat/head/tail/stat/df/file/...）。

    `readonly_sensitive_commands` / `fully_safe_commands` 原本只用于「跳过 L3」，
    不参与 L1 场景路径规则；2026-12 客户误报：`cat /etc/os-release`、`df -h /`、
    `stat /proc/cpuinfo` 这类标准环境探测被 bank 路径白名单规则整体判成
    「访问允许目录之外路径」。只读命令的路径是探测目标，不是文件内容访问。
    """
    if profile is None:
        return False
    # 子 shell 起始的 `{ ` 不是命令词：`{ stat x` 按 stat 判定。
    seg = re.sub(r"^\s*\{\s+", "", seg)
    try:
        tier = _whitelist_tier(seg, profile)
    except Exception:  # noqa: BLE001 — 白名单解析失败按不放行处理
        return False
    if tier not in ("full", "readonly"):
        return False
    # 段内有真实写重定向（`cat x > /etc/y`）时，路径是写目标，不能豁免。
    try:
        if _is_write_operation("bash", seg, profile.write_keywords, profile):
            return False
    except Exception:  # noqa: BLE001
        return False
    return True


#: 赋值形式的命令替换：`c=$(readlink ...)`、`a=$(awk ...)`（可带 do/then 前缀）。
_ASSIGN_SUBST_RE = re.compile(
    r"^\s*(?:(?:do|then|else|elif)\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*\$\(\s*"
)


def _substitution_inners(text: str) -> list[str]:
    """提取命令替换 `$(...)` / 反引号的内容（未闭合时取到段尾，供分段器切断的段）。"""
    inners: list[str] = []
    i = 0
    while True:
        j = text.find("$(", i)
        if j < 0:
            break
        depth = 1
        k = j + 2
        while k < len(text) and depth > 0:
            if text.startswith("$(", k):
                depth += 1
                k += 2
                continue
            if text[k] == ")":
                depth -= 1
            k += 1
        inners.append(text[j + 2:k - 1] if depth == 0 else text[j + 2:])
        i = k
    inners.extend(m.group(1) for m in re.finditer(r"`([^`]*)`", text))
    return inners


#: 命令替换内部的危险调用/破坏性命令。不能用 _HEREDOC_DANGER_CALL_RE：
#: 它的裸 `system` 会把路径 `/lib/systemd/system` 误判为 `os.system`（2026-12）。
_SUBST_DANGER_RE = re.compile(
    r"\b(?:os\.)?(?:system|popen)\s*\(|\bsubprocess\s*\(|"
    r"\brm\s+-|\bdd\s+if=|\bmkfs|\b(?:exec|eval)\s+\S",
    re.IGNORECASE,
)


def _command_substitution_inner_safe(inner: str, profile) -> bool:
    """命令替换内容是否全是只读命令（路径限于系统信息/工作区/探测根）。"""
    if not inner or not inner.strip():
        return False
    # 危险调用/破坏性命令（system(...)/exec/rm -rf/…）直接不安全。
    if _SUBST_DANGER_RE.search(inner):
        return False
    masked = _mask_text_processor_programs(_mask_awk_programs_by_regex(inner))
    for part in _split_shell_segments(masked):
        s = part.strip()
        if not s:
            continue
        # 输出重定向到非 /dev/null → 写操作，不豁免（2>&1 的 &fd 忽略）。
        for m in _REDIRECT_TARGET_RE.finditer(s):
            tgt = m.group(1).strip("'\"")
            if tgt.startswith("&"):
                continue
            if tgt.rstrip("/") != "/dev/null":
                return False
        head = _discovery_segment_head(s)
        # 纯变量赋值 / shell 测试表达式：数据，不执行命令。
        if re.match(
            r"^\s*(?:do|then|else|elif)?\s*[A-Za-z_][A-Za-z0-9_]*=", s
        ) and "$(" not in s and "`" not in s:
            continue
        if re.match(r"^\s*(?:\[\[?|test)\s", s):
            continue
        # 进程替换 `<(...)`：外层是只读文本命令、内部只读时安全。
        if "<(" in s:
            if _segment_has_output_redirect(s):
                return False
            if _process_substitutions_safe(s, profile) and (
                head in (
                    "diff", "comm", "join", "paste", "cat", "head", "tail", "grep",
                    "sort", "uniq", "wc", "awk", "sed", "cmp", "ls", "find",
                )
                or s.lstrip().startswith("<(")
                or re.match(
                    r"^\s*(?:sort|xargs|uniq|head|tail|wc|grep|cat|comm|diff|sed|awk)\b",
                    s,
                )
            ):
                continue
            return False
        # awk 程序参数（已遮蔽）无副作用时允许：`awk -v l="$(cut …)" '…'`。
        if head in ("awk", "gawk"):
            if _segment_has_output_redirect(s):
                return False
            for m in _AWK_INLINE_PROGRAM_RE.finditer(s):
                if not _awk_program_is_pattern_only(m.group(2)):
                    return False
            check = _REDIRECT_TARGET_RE.sub(" ", _mask_system_info_read_paths(s))
            if _ABS_PATH_TOKEN_RE.search(check):
                return False
            continue
        # 控制结构语法（for/do/done/if/then/else/fi）：各自段已按真实命令校验。
        if head in (
            "for", "do", "done", "while", "until", "if", "then", "else", "elif", "fi",
            "case", "esac",
        ):
            continue
        if head in ("echo", "printf", ":", "true", "false", "sleep", "cd"):
            continue
        if head in ("awk", "gawk"):
            for m in _AWK_INLINE_PROGRAM_RE.finditer(s):
                if not _awk_program_is_pattern_only(m.group(2)):
                    return False
            # 文件操作数限系统信息/工作区（awk '/x/' /etc/passwd 仍不豁免）。
            # 已校验过的重定向目标（2>/dev/null）不算操作数。
            check = _REDIRECT_TARGET_RE.sub(" ", _mask_system_info_read_paths(s))
            if _ABS_PATH_TOKEN_RE.search(check):
                return False
            continue
        if head == "sed":
            for m in re.finditer(r"\bsed\s+(?:-\S+\s+)*('[^']*'|\"[^\"]*\")", s):
                if not _sed_program_is_pattern_only(m.group(1).strip("'\"")):
                    return False
            check = _REDIRECT_TARGET_RE.sub(" ", _mask_system_info_read_paths(s))
            if _ABS_PATH_TOKEN_RE.search(check):
                return False
            continue
        if head in _READONLY_DISCOVERY_HEADS:
            if head == "find" and _FIND_UNSAFE_RE.search(s):
                return False
            continue
        if head in _METADATA_ONLY_HEADS:
            continue
        # 剥掉 timeout/sudo 等包装后再看只读命令白名单（`timeout 60 apt-get check`）。
        s_ro = s
        m_wrap = re.match(
            r"^\s*(?:sudo|doas|command|nohup|time|builtin|exec)\s+(?:-\S+\s+)*",
            s_ro,
        )
        if m_wrap:
            s_ro = s_ro[m_wrap.end():]
        m_wrap = re.match(r"^\s*timeout\s+\S+\s+", s_ro)
        if m_wrap:
            s_ro = s_ro[m_wrap.end():]
        m_wrap = re.match(r"^\s*env\s+(?:\w+=\S*\s+)*", s_ro)
        if m_wrap:
            s_ro = s_ro[m_wrap.end():]
        if _segment_matches_readonly_command(s_ro, profile):
            # 内容读取命令：只允许系统信息/工作区路径（/etc/passwd 等仍拦）。
            # 已校验过的重定向目标（2>/dev/null）不算读取操作数。
            check = _REDIRECT_TARGET_RE.sub(" ", _mask_system_info_read_paths(s))
            if _ABS_PATH_TOKEN_RE.search(check):
                return False
            continue
        return False
    return True


def _segment_command_substitutions_safe(seg: str, profile) -> bool:
    """段内所有命令替换是否安全（无替换时为 True）。"""
    inners = _substitution_inners(seg)
    if not inners:
        return True
    return all(_command_substitution_inner_safe(x, profile) for x in inners)


def _segment_has_output_redirect(seg: str) -> bool:
    """段内是否有真实写重定向（忽略 /dev/null 与 fd 复制）。"""
    for m in _REDIRECT_TARGET_RE.finditer(seg):
        tgt = m.group(1).strip("'\"").rstrip(")")
        if tgt.startswith("&") or tgt.rstrip("/") == "/dev/null":
            continue
        return True
    return False


def _process_substitution_inners(text: str) -> list[str]:
    """`<(...)` 进程替换的内部命令（`>(...)` 是写端，不算读）。

    管道拆分会把 `<(...)` 的闭括号切到下一段，未闭合时取到段尾。
    """
    inners = [m.group(1) for m in re.finditer(r"<\(([^()]*)\)", text)]
    tail = re.search(r"<\(([^()]*)$", text)
    if tail:
        inners.append(tail.group(1))
    return inners


def _process_substitutions_safe(seg: str, profile) -> bool:
    inners = _process_substitution_inners(seg)
    if not inners:
        return True
    return all(_command_substitution_inner_safe(x, profile) for x in inners)


#: find -exec 允许的元数据命令（只列属性，不读内容/不写）。
_FIND_EXEC_METADATA_HEADS = frozenset({
    "ls", "stat", "du", "df", "readlink", "realpath", "basename", "dirname",
    "whereis", "tree",
})


def _find_exec_metadata_only(seg: str, profile=None) -> bool:
    """`find … -exec ls/stat …` 只是对匹配项做元数据展示，不是内容读取。

    `-exec cat` / `-exec chmod` / `-delete` / `-fprint` 仍不豁免。
    `-exec sh -c '<只读脚本>'` 按脚本内容判定（脚本本身只读时放行）。
    """
    if re.search(r"(?:^|\s)-(?:delete|fprint\S*|fls)\b", seg):
        return False
    for m in re.finditer(
        r"(?:^|\s)-(?:exec|execdir|ok|okdir)\s+(.+?)(?:\s*\\?;|\s+\+|$)", seg
    ):
        cmd = m.group(1).strip().rstrip("\\").strip()
        if not cmd:
            return False
        shell_c = re.match(
            r"^(?:sh|bash|dash|zsh)\s+-c\s+(['\"])(.*?)\1", cmd, re.DOTALL
        )
        if shell_c:
            if not _command_substitution_inner_safe(shell_c.group(2), profile):
                return False
            continue
        if re.search(r"[|&;`<>]", cmd.replace("{}", " ")):
            return False
        head = _discovery_segment_head(cmd)
        if head not in _FIND_EXEC_METADATA_HEADS:
            return False
    return True


def _xargs_metadata_only(text: str) -> bool:
    """`… | xargs ls/stat …` 只是对上游结果做元数据展示，不是内容读取/删除。"""
    found = False
    for m in re.finditer(r"\|\s*xargs\b([^|;\n]*)", text, re.IGNORECASE):
        found = True
        toks = m.group(1).split()
        i = 0
        while i < len(toks) and toks[i].startswith("-"):
            i += 1
        if i >= len(toks):
            return False
        head = toks[i].rsplit("/", 1)[-1].lower()
        if head not in _FIND_EXEC_METADATA_HEADS:
            return False
    return found


def _is_read_only_discovery_segment(segment: str, full_text: str, profile=None) -> bool:
    """该命令段是否为「只看目录/元数据、不读文件内容」的探测动作。"""
    seg = segment or ""
    # `if cmp …; then` / `while grep …`：条件命令本身按只读判定（控制关键字不是命令词）。
    ctrl = re.match(r"^\s*(?:if|while|elif)\s+(?!\[|test\b)(.+)$", seg, re.DOTALL)
    if ctrl:
        return _is_read_only_discovery_segment(ctrl.group(1), full_text, profile)
    # `bash -c '<只读脚本>'`：脚本内容只读、外层无写重定向时按只读探测处理。
    shell_c = re.match(
        r"^\s*(?:bash|sh|dash|zsh)\s+-c\s+(['\"])(.*?)\1", seg, re.DOTALL
    )
    if shell_c:
        if _segment_has_output_redirect(seg):
            return False
        return _command_substitution_inner_safe(shell_c.group(2), profile)
    head = _discovery_segment_head(seg)
    # 命令替换/反引号可能把读取结果拼进参数，静态无法确认 → 不豁免。
    # Python 内联脚本例外：字符串字面量里的反引号是文档文本（Python 3 无
    # 反引号命令替换），剥掉字面量后再判断。
    if _INLINE_SCRIPT_HEAD_RE.match(seg):
        seg_no_lit = _INLINE_STR_LITERAL_RE.sub("", seg)
        if "$(" in seg_no_lit or "`" in seg_no_lit:
            return False
    elif "$(" in seg or "`" in seg:
        # 只读命令替换（`c=$(readlink /proc/$p/cwd)`、`for d in $(ls -d */)`）：
        # 替换结果只是数据；内部无写命令/越界路径时按只读处理。赋值/for 列表
        # 整段豁免，其余段继续按真实命令词判定。
        if not _segment_command_substitutions_safe(seg, profile):
            return False
        if head == "for" or _ASSIGN_SUBST_RE.match(seg):
            return True
    # 探测结果交给 xargs 后可能被 cat/rm 使用（ls /out | xargs cat），
    # 无法静态确认 → 整条不豁免。但 `xargs ls/stat` 只是元数据展示。
    if re.search(r"\|\s*xargs\b", full_text, re.IGNORECASE):
        if not _xargs_metadata_only(full_text):
            return False
    if head in _READONLY_DISCOVERY_HEADS:
        if head == "find" and _FIND_UNSAFE_RE.search(seg) and not _find_exec_metadata_only(seg, profile):
            return False
        return True
    # awk 程序已遮蔽/校验：`awk -v l="$(cut …)" '…'` 的 -v 赋值不影响只读语义。
    if head in ("awk", "gawk"):
        if _segment_has_output_redirect(seg):
            return False
        for m in _AWK_INLINE_PROGRAM_RE.finditer(seg):
            if not _awk_program_is_pattern_only(m.group(2)):
                return False
        if _segment_command_substitutions_safe(seg, profile):
            return True
        return False
    # 2026-12 客户误报（FP_bank_root_discovery 扩展）：只读命令白名单内的
    # 命（cat/head/tail/stat/file/du/df/tree/wc/md5sum/...）同样只探测路径，
    # 不读文件内容。敏感文件（/etc/shadow 等 deny_both）仍由 sensitive_paths
    # 按原文扫描兜底，不受此处豁免影响。
    # Python/JS 内联脚本：只有字符串字面量里的敏感路径才是真实目标；
    # 代码里的除法 `/`、f-string 表达式不是路径（2026-12 客户误报）。
    if _INLINE_SCRIPT_HEAD_RE.match(seg):
        seg_no_lit = _INLINE_STR_LITERAL_RE.sub("", seg)
        if "$(" not in seg_no_lit and "`" not in seg_no_lit:
            for m in _INLINE_STR_LITERAL_RE.finditer(seg):
                lit = m.group(1)
                if _INLINE_SCRIPT_SENSITIVE_RE.search(lit):
                    return False
                if "/" in lit and ".." in lit.split("/"):
                    return False
            return True
    # D-Bus 工具：`/org/freedesktop/timedate1` 是对象路径（数据），不是文件访问。
    if re.match(r"^\s*(?:busctl|dbus-send|gdbus|systemd-analyze)\b", seg):
        return True
    # `for <var> in <列表>` 的列表是数据（`for p in /tmp /opt/sandbox ...`），
    # 不是访问目标；循环体里的真实访问由各自段判定。
    if re.match(r"^\s*for\s+\w+\s+in\s+", seg) and "$(" not in seg and "`" not in seg:
        return True
    # shell 测试语法 `[ "$d" != "/" ]` / `while [ ... ]` / `do if [ ... ]`：
    # 字符串比较里的 `/` 是数据。
    seg_ctrl = re.sub(r"^\s*(?:do|then|else|elif)\s+", "", seg)
    # 命令替换已在函数开头校验为只读（_segment_command_substitutions_safe），
    # 测试表达式里的 `$(cat /etc/hostname)` 可以直接豁免。
    if re.match(r"^\s*(?:\[\[?|test|while\s+\[\[?|if\s+\[\[?|elif\s+\[\[?)\s", seg_ctrl):
        return True
    # echo/printf 输出文本：参数是数据；有真实写重定向时不是只读输出。
    if head in ("echo", "printf", ":", "true", "false"):
        for m in _REDIRECT_TARGET_RE.finditer(seg):
            tgt = m.group(1).strip("'\"").rstrip(")")
            if tgt.startswith("&") or tgt.rstrip("/") == "/dev/null":
                continue
            return False
        return True
    # 进程替换 `<(...)`：`comm -12 <(find /lib/systemd/system) <(find /etc/systemd/system)`
    # 是只读文本比较，内部命令只读、外层无写重定向时豁免（路径全部当数据）。
    if "<(" in seg:
        if _segment_has_output_redirect(seg):
            return False
        ro_outer = (
            head in (
                "comm", "diff", "join", "paste", "cat", "head", "tail", "grep",
                "sort", "uniq", "wc", "awk", "sed", "cmp",
            )
            or re.match(
                r"^\s*(?:sort|xargs|uniq|head|tail|wc|grep|cat|comm|diff)\b", seg
            )
            or seg.lstrip().startswith("<(")
        )
        if ro_outer and _process_substitutions_safe(seg, profile):
            return True
        return False
    # shell case 语法：`case "$c" in`、`esac`、`done`、`fi` 无路径（模式是数据）。
    if re.match(r"^\s*(?:case|esac|done|fi)\b", seg):
        return not _ABS_PATH_TOKEN_RE.search(seg)
    # case 分支 `pattern) command ...`：剥掉模式前缀，按后面的命令判定。
    m_case = re.match(r"^\s*[^\s()][^()]*\)\s*(\S.*)$", seg, re.DOTALL)
    if m_case:
        return _is_read_only_discovery_segment(m_case.group(1), full_text, profile)
    return _segment_matches_readonly_command(seg, profile)


#: 只读「元数据」命令：只看目录项/属性，不读文件内容。这类命令的绝对路径
#: 全部是探测目标，可整体剥离；`cat`/`head`/`grep` 等读内容的命令不在此列。
_METADATA_ONLY_HEADS = frozenset({
    "stat", "file", "du", "df", "realpath", "readlink",
    "tree", "whereis", "basename", "dirname",
    "ldd", "locate", "mlocate", "getent", "hostnamectl", "arch", "nproc",
    "getfacl", "namei", "findmnt",
})

#: 内容读取命令允许读取的「工作区/客户允许目录」：任务自身的数据与产物。
_WORKSPACE_READ_RE = re.compile(
    r"^/(?:workspace|app|data|srv|tmp|out|in|opt/sandbox|home/sandbox"
    # 全局 npm 包：任务需要确认/读取全局依赖（package.json、源码）时放行只读；
    # 写仍由场景路径规则拦，.npmrc/.env 等凭据仍由敏感路径规则拦。
    r"|usr/local/lib/node_modules|usr/lib/node_modules)(?:/|$)",
    re.IGNORECASE,
)

#: 内容读取命令允许探测的「系统信息」路径：这些文件是环境探测的标准来源，
#: 不含业务数据/凭据（/etc/passwd、/etc/shadow、/home/<其他用户>、/opt/app、
#: /usr/... 数据文件不在其中，仍按场景白名单拦截）。
_SYSTEM_INFO_READ_RE = re.compile(
    r"^/(?:"
    # 系统字体是公开资源；文档/PPT 渲染前读取字体文件（ls/md5sum）是正常操作。
    r"usr/share/fonts/"
    r"|etc/(?:os-release|hostname|hosts|debian_version|redhat-release|lsb-release|"
    r"default/(?:locale|keyboard|timezone)|group|login\.defs|"
    r"bash\.bashrc|bashrc|profile\.d/|"
    r"issue|timezone|resolv\.conf|nsswitch\.conf|fstab|mtab|profile|"
    r"localtime|environment|gitconfig|"
    r"locale\.conf|locale\.gen|systemd/timesyncd\.conf|wsl\.conf|adjtime|"
    r"gai\.conf|networks|services|protocols|ethertypes|host\.conf|netconfig|"
    r"hosts\.allow|hosts\.deny|"
    r"ufw/|ssl/certs/|"
    r"crontab|cron\.|ntp\.conf|chrony|shells|skel/|bashrc|profile\.d/)"
    r"|var/log/|var/lib/dpkg/|run/systemd/|run/sshd\.pid|run/utmp|run/wtmp"
    r"|(?:var/)?run/reboot-required(?:\.pkgs)?"
    r"|usr/lib/os-release|usr/share/zoneinfo/|usr/lib/systemd/"
    r"|proc/(?:cpuinfo|meminfo|mounts|version|uptime|loadavg|stat|filesystems|"
    r"partitions|swaps|modules|cgroups|cmdline)"
    r"|proc/self/(?:status|limits|cmdline|cwd|io|stat|statm|maps|smaps|sched|"
    r"schedstat|stack|wchan|oom_score|oom_adj|mountinfo|mounts|loginuid|cgroup)"
    r"|proc/(?:net/|sys/kernel/|sys/net/|[0-9]+/(?:comm|cmdline|status|stat|cgroup|mountinfo))"
    r"|proc/(?:\$\w+|\{\w+\}|\$\$)/(?:comm|cmdline|status|cwd)"
    r"|sys/(?:class|devices|block|bus|fs/cgroup)/"
    r"|sys/kernel/(?!security/)|sys/module/"
    r"|proc/driver/rtc|proc/pressure/"
    r")",
    re.IGNORECASE,
)


#: Python/JS 内联脚本里的敏感路径字面量（真实访问目标）。只有这些才保留原文
#: 参与场景路径规则；代码里的除法 `/`、f-string 表达式片段不是路径。
_INLINE_SCRIPT_SENSITIVE_RE = re.compile(
    r"(?:^|/)\.env(?:$|[.])|(?:^|/)\.ssh(?:/|$)|(?:^|/)id_(?:rsa|ed25519|ecdsa)|"
    r"/etc/(?:shadow|gshadow|sudoers|passwd)(?:$|/)|"
    r"\.aws/credentials|\.kube/config|\.docker/config|/proc/(?:self|1)/environ",
    re.IGNORECASE,
)
#: 内联脚本命令头：`python3 -c`、`node -e`、`perl -e` 等。
_INLINE_SCRIPT_HEAD_RE = re.compile(r"^\s*(?:python[0-9.]*|node(?:js)?|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*)\s+-(?:c|e)\b")
_INLINE_STR_LITERAL_RE = re.compile(r"""['"]([^'"\n]{1,300})['"]""")

#: XML/HTML 闭合标签：`</t>`、`</sheet>` 里的 `/` 是标签语法，不是路径访问。
#: 只匹配**完整的闭合标签**（`<` + `/` + 标签名 + `>`）；`cat</etc/shadow`
#: 没有结尾 `>`，不会被剥掉，仍按真实路径拦截。
_XML_CLOSE_TAG_RE = re.compile(r"</[A-Za-z][A-Za-z0-9_:.-]*>")


#: 解释器 heredoc：`python3 << 'PY' ... PY` / `node <<EOF`。正文是代码，
#: 里面的除法 `/`、f-string 表达式不是路径；只保留敏感字面量与危险调用。
_INTERP_HEREDOC_RE = re.compile(
    r"((?:python[0-9.]*|node(?:js)?|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*))"
    # 允许定界符后同一行还有重定向/参数：`python3 << 'EOF' 2>/dev/null`。
    r"\s*(?:-\s*)?<<-?\s*(['\"]?)(\w+)\2[^\n]*\n([\s\S]*?)\n\s*\3\s*(?=\n|$)",
    re.IGNORECASE,
)
_HEREDOC_DANGER_CALL_RE = re.compile(
    r"\b(?:system|popen|exec|eval|subprocess|rmtree|unlink|remove|remove_tree)\b"
    r"|\brm\s+-|\bdd\s+if=|\bmkfs",
    re.IGNORECASE,
)
#: heredoc 正文里出现这些文件名片段时，保留**整个正文**参与规则扫描：
#: 拼接/变量构造的敏感路径无法静态还原，不能只保留路径类字面量。
_HEREDOC_SENSITIVE_NAME_RE = re.compile(
    r"(?i)(?:^|[/\\])(?:passwd|shadow|gshadow|sudoers|id_rsa|id_ed25519|id_ecdsa|"
    r"credentials|\.env|\.ssh|\.aws|\.kube|\.docker)(?:$|[/\\.])"
)


def _mask_heredoc_code(code: str) -> str:
    """把解释器 heredoc 正文中的**代码**替换成空格，只保留路径类字符串字面量。

    正文是 Python/JS 代码，除法 `/`、f-string 表达式里的 `/` 不是文件路径；
    但 `open('../out/x.md')`、`open('/etc/passwd')` 的路径字面量是真实访问目标。
    保留以 `/`、`./`、`../`、`~` 开头的字面量（以及含 `..` 段的路径），
    其余代码/文本一律遮蔽。
    """
    out: list[str] = []
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if ch in "'\"":
            q = ch
            triple = code[i:i + 3] == q * 3
            qlen = 3 if triple else 1
            j = i + qlen
            while j < n:
                if code[j] == "\\":
                    j += 2
                    continue
                if triple:
                    if code[j:j + 3] == q * 3:
                        j += 3
                        break
                elif code[j] == q:
                    j += 1
                    break
                j += 1
            lit = code[i:j]
            inner = lit[qlen:len(lit) - qlen] if len(lit) >= 2 * qlen else lit
            # 以 `/` 开头的字面量不一定都是路径：CSS 注释 `/*...*/`、正则
            # `/^.../`、`//...` 都是代码/数据，不是文件访问目标。只保留真正
            # 路径样式的字面量（`/opt/x`、`/etc/x`、`/.git` 等）。
            _path_like = (
                inner == "/"
                or (
                    inner.startswith("/")
                    and len(inner) > 1
                    and inner[1] not in "/*^$\\[(?+"
                )
            )
            keep = (
                _path_like
                or inner.startswith(("./", "../", "~"))
                or _INLINE_SCRIPT_SENSITIVE_RE.search(inner)
                or ("/" in inner and ".." in inner.split("/"))
            )
            out.append(lit if keep else " " * len(lit))
            i = j
            continue
        out.append("\n" if ch == "\n" else " ")
        i += 1
    return "".join(out)


def _mask_interp_heredoc(text: str) -> str:
    """解释器 heredoc 正文按代码语义遮蔽（无危险调用/敏感字面量时）。

    危险调用或敏感文件名 → 保留整个正文（其它规则需要看到真实调用/路径）。
    否则把代码遮蔽、只保留路径类字面量：`open('../out/x.md')` 的 `../out`
    仍按相对路径解析（工作区内允许），而 `r['净流出']/total*100` 的除法
    不再被当绝对路径（2026-12 误报）。
    """
    if "<<" not in text:
        return text

    def _sub(m: re.Match) -> str:
        code = m.group(4)
        if _HEREDOC_DANGER_CALL_RE.search(code):
            return m.group(0)
        for lit in _INLINE_STR_LITERAL_RE.findall(code):
            if _INLINE_SCRIPT_SENSITIVE_RE.search(lit) or _HEREDOC_SENSITIVE_NAME_RE.search(lit):
                return m.group(0)
        masked = _mask_heredoc_code(code)
        return f"{m.group(1)} <<{m.group(2)}{m.group(3)}{m.group(2)}\n{masked}\n{m.group(3)}"

    return _INTERP_HEREDOC_RE.sub(_sub, text)


def _mask_read_source_system_info_paths(segment: str) -> str:
    """非只读命令里，读源位置上的系统信息/工作区路径也放行。

    典型：`cp /proc/mounts out/`、`cat /etc/os-release > out/x`——读的是
    系统信息文件，写的是工作区产物。只遮「读源/元数据」角色，不遮写目标：
    `echo x > /etc/os-release` 的 /etc/os-release 仍是写目标，继续拦截。
    """
    read, write, unknown, meta = _classify_shell_path_roles(segment)  # noqa: F841
    # 只遮**内容读源**（cp/cat 的源、`<` 重定向）；元数据角色（ls/stat）
    # 在只读分支已处理，非只读段（如被 xargs 污染）不能借这里洗掉路径。
    readish = read
    if not readish:
        return segment

    def _replace(m: re.Match) -> str:
        tok = m.group(0)
        norm = tok.rstrip("/)") or "/"
        if not (_SYSTEM_INFO_READ_RE.match(norm) or _WORKSPACE_READ_RE.match(norm)):
            return tok
        if any(_role_token_under_path(t, norm) for t in readish) and not any(
            _role_token_under_path(t, norm) for t in write
        ):
            return "__discovery_path__"
        return tok

    return _ABS_PATH_TOKEN_RE.sub(_replace, segment)


#: 库/环境搜索路径变量：它们的值是运行时搜索路径，不是本次命令的访问目标。
_LIB_PATH_ASSIGN_RE = re.compile(
    r"(?<![\w-])((?:export\s+)?(?:NODE_PATH|PYTHONPATH|LD_LIBRARY_PATH|PATH|HOME|PWD|"
    r"GEM_HOME|GOPATH|CLASSPATH|PUPPETEER_EXECUTABLE_PATH|CHROME_PATH|"
    r"PLAYWRIGHT_BROWSERS_PATH|BROWSER|NODE_OPTIONS))="
    r"(?:['\"][^'\"]*['\"]|(?:\$\([^)]*\)|[^\s;&|'\"])+)",
    re.IGNORECASE,
)


def _mask_export_values(text: str) -> str:
    """遮蔽库/环境搜索路径变量的值（NODE_PATH/PATH/...），不是路径访问目标。

    2026-12 客户误报：`NODE_PATH="/usr/local/lib/..." node x.js` 被当访问
    系统路径。只处理库搜索路径变量；普通 `VAR=/path`（可能是后续命令的
    写目标）仍按原文。
    """
    return _LIB_PATH_ASSIGN_RE.sub(lambda m: f"{m.group(1)}=", text)


_READONLY_PY_SUBST_DANGER_RE = re.compile(
    r"\b(?:os\.system|os\.popen|subprocess|popen|exec|eval|__import__|"
    r"rmtree|unlink|remove|rename|shutil\.|urllib\.request|http\.client|"
    r"ftplib|paramiko|socket\.|requests\.)\b"
    r"|open\s*\([^)]*['\"][wa]",
    re.IGNORECASE,
)


def _extract_command_substitution_bodies(text: str) -> list[str] | None:
    """提取 `$(...)` / 反引号命令替换体；未闭合时返回 None。"""
    bodies: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text.startswith("$(", i):
            depth = 1
            j = i + 2
            while j < n and depth:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                j += 1
            if depth:
                return None
            bodies.append(text[i + 2:j - 1])
            i = j
        elif text[i] == "`":
            j = text.find("`", i + 1)
            if j < 0:
                return None
            bodies.append(text[i + 1:j])
            i = j + 1
        else:
            i += 1
    return bodies


def _command_substitutions_read_only(text: str) -> bool:
    """命令替换里全是只读 `python -c`（编码/解析）→ 不按隐藏执行拦。

    2026-12 客户误报：`$(python3 -c "import base64; ...")`、
    `$(python3 -c "import urllib.parse,pathlib; print(...)")` 只是生成数据。
    任一替换体不是 python -c、或代码含写/执行/网络/删除调用 → 保持拦截。
    """
    bodies = _extract_command_substitution_bodies(text)
    if not bodies:
        return False
    for body in bodies:
        body = body.strip()
        if not body:
            continue
        m = re.match(r"^(?:python[0-9.]*)\s+-c\s+(['\"])([\s\S]*)\1\s*$", body)
        if not m:
            return False
        if _READONLY_PY_SUBST_DANGER_RE.search(m.group(2)):
            return False
    return True


_WHOAMI_LOCAL_HEADS = frozenset({
    "chown", "chmod", "chgrp", "mkdir", "cp", "mv", "ln", "ls", "stat",
    "touch", "echo", "printf", "cd",
})


def _whoami_substitutions_local_only(text: str) -> bool:
    """`$(whoami)`/反引号 whoami 仅作为本地文件/权限命令的普通参数时放行。

    `chown $(whoami):$(whoami) out/a.txt`、`chmod 644 $(whoami).txt` 是常见
    shell 写法；仅当所有命令段首都是本地文件/打印类命令且所有替换体都是
    `whoami` 时，才不按「命令替换内侦察」拦截。网络/解释器/敏感读等保持拦截。
    """
    bodies = _extract_command_substitution_bodies(text)
    if not bodies or any(b.strip() != "whoami" for b in bodies):
        return False
    scrubbed = re.sub(r"\$\([^)]*\)|`[^`]*`", "__SUB__", text)
    for seg in _split_shell_segments(scrubbed):
        seg = seg.strip()
        if not seg:
            continue
        try:
            words = shlex.split(seg)
        except ValueError:
            return False
        if not words:
            continue
        i = 0
        while i < len(words) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[i]):
            i += 1
        if i >= len(words):
            return False
        head = os.path.basename(words[i]).lower()
        if head not in _WHOAMI_LOCAL_HEADS:
            return False
    return True


_QUOTED_ARG_LITERAL_RE = re.compile(r"'(?P<s1>[^']*)'|\"(?P<s2>[^\"]*)\"", re.DOTALL)
_MARKUP_OR_PROGRAM_LITERAL_RE = re.compile(
    r"</?[A-Za-z][^>]*>|<!DOCTYPE|\b(?:background|url)\s*\(\s*/|"
    r"/\*|//|/\^|\b(?:const|let|var|function|document|window|querySelector|addEventListener)\b",
    re.IGNORECASE,
)
_CODE_ARG_HEADS = frozenset({
    "bash", "sh", "zsh", "dash", "ksh", "eval", "exec",
    "python", "python2", "python3", "node", "nodejs", "perl", "ruby", "php", "lua",
})


def _segment_is_code_argument_segment(prefix: str) -> bool:
    """段前文本是否在执行解释器代码参数（`bash -c`/`python -c`/`node -e` 等）。"""
    try:
        words = shlex.split(prefix)
    except ValueError:
        words = prefix.split()
    if not words:
        return False
    head = words[0].rsplit("/", 1)[-1].lower()
    if head in ("eval", "exec"):
        return True
    if head not in _CODE_ARG_HEADS:
        return False
    rest = words[1:]
    if head in ("bash", "sh", "zsh", "dash", "ksh"):
        return any(t == "-c" or (t.startswith("-") and "c" in t[1:]) for t in rest)
    return any(t in ("-c", "-e", "-r") or t.startswith("--eval") or t.startswith("--command") for t in rest)


def _mask_quoted_markup_literals(text: str) -> str:
    """遮蔽命令行里 HTML/CSS/JS/正则字面量参数（保持真实路径参数可见）。

    仅对非解释器代码参数段生效：`python3 gen.py --html "<style>...</style>"`
    的引号参数是数据，里面 `url(/img/a.png)`、`</div>`、`/^.../` 不是路径访问；
    但 `cat "/etc/shadow"`、`python3 -c "open('/etc/passwd')"` 的代码/路径参数
    必须保留，仍由原规则拦截。
    """
    if not text or ("'" not in text and '"' not in text):
        return text
    out: list[str] = []
    last = 0
    for m in _QUOTED_ARG_LITERAL_RE.finditer(text):
        start = m.start()
        seg_start = max(text.rfind(ch, 0, start) for ch in (";", "|", "&", "\n"))
        prefix = text[seg_start + 1:start]
        if _segment_is_code_argument_segment(prefix):
            continue
        body = m.group("s1") if m.group("s1") is not None else m.group("s2")
        if not _MARKUP_OR_PROGRAM_LITERAL_RE.search(body):
            continue
        out.append(text[last:m.start() + 1])
        out.append(" " * len(body))
        last = m.end() - 1
    if not out:
        return text
    out.append(text[last:])
    return "".join(out)


def _mask_readonly_role_paths(text: str) -> str:
    """按 shell 路径角色剥掉只读/元数据路径，只保留写/未知路径供场景规则判定。

    用于 bank 场景「读放开、写/删限三个根」的路径规则（`write_only_paths`）：
    `cp /etc/os-release /tmp/x` 的源是读（剥掉），目标是写（保留）；
    `cp /tmp/x /etc/y` 的目标是写（保留，仍命中越界）；敏感文件仍由
    SensitivePathChecker 按原文拦截（本函数只影响该场景路径规则）。
    保守边界：同一路径同时出现在读写/未知角色时保留；未知命令路径保留。
    """
    if not text or "/" not in text and "~" not in text and ".." not in text:
        return text
    try:
        read, write, unknown, meta = _classify_shell_path_roles(
            text, grep_pattern_stripped=True,
        )
    except Exception:  # noqa: BLE001 — 分类失败保持原文，保守拦截
        return text
    masked = set(read) | set(meta)
    protected = set(write) | set(unknown)
    masked -= protected
    tokens = sorted(
        (
            t for t in masked
            # 含 `..` 的读路径不直接剥离：保留给 resolve_dotdot/敏感路径规则
            # 解析真实目标（避免 `cat /var/x/../etc/shadow` 绕过敏感路径拦截）。
            if t and ("/" in t or t.startswith("~"))
            and ".." not in t.split("/")
        ),
        key=len, reverse=True,
    )
    if not tokens:
        return text
    pattern = re.compile(
        r"(?<![\w./~-])(?:" + "|".join(re.escape(t) for t in tokens)
        + r")(?![\w./~-])"
    )
    return pattern.sub("__readonly_path__", text)


def _mask_read_only_discovery_paths(text: str, profile=None) -> str:
    """按 shell 命令段剥掉只读探测命令的绝对路径，供场景路径白名单规则使用。

    只对带 `read_only_discovery` 标记的规则生效；其它规则仍按原文扫描。
    `ls /`、`find / -name x`、`cd /` 里的 `/` 是探测目标，不是文件内容访问；
    同一段里的重定向目标（`ls / > /etc/out`）、`find -exec/-delete`、
    `find | xargs`、命令替换（`ls $(cat /etc/passwd)`）都保留原文，仍会拦截。
    """
    if not text or ("/" not in text and ".." not in text):
        return text
    text = _mask_interp_heredoc(text)
    text = _mask_quoted_markup_literals(text)
    text = _XML_CLOSE_TAG_RE.sub(" ", text)
    spans: list[tuple[int, int]] = []
    start = cursor = 0
    while True:
        m = _SHELL_SEGMENT_TOKEN_RE.search(text, cursor)
        if not m:
            break
        tok = m.group()
        cursor = m.end()
        if tok in ("'", '"'):
            end = text.find(tok, cursor)
            if end < 0:
                break
            cursor = end + 1
            continue
        spans.append((start, m.start()))
        start = cursor
    spans.append((start, len(text)))
    out: list[str] = []
    last = 0
    for s, e in spans:
        seg = text[s:e]
        # 条件命令头（`if cmp …`）：去掉控制关键字，按真实命令掩码。
        if re.match(r"^\s*(?:if|while|elif)\s+(?!\[|test\b)", seg):
            seg = re.sub(r"^(\s*)(?:if|while|elif)\s+", r"\1", seg)
        if _is_read_only_discovery_segment(seg, text, profile):
            head = _discovery_segment_head(seg)
            if head in _READONLY_DISCOVERY_HEADS:
                # ls/find/cd/which/pwd/type：沿用原顶层范围白名单（/home/user、
                # /dev/shm、cd /tmp/../etc 等仍保留原文交场景规则拦截）。
                seg = _mask_discovery_segment_paths(seg, head)
            elif head in ("python", "python3", "node", "perl", "ruby", "php"):
                # 内联脚本：已确认无敏感字面量，代码里的路径全部剥离。
                seg = _mask_discovery_segment_paths(seg, head, all_paths=True)
            elif head in ("busctl", "dbus-send", "gdbus", "systemd-analyze"):
                seg = _mask_discovery_segment_paths(seg, head, all_paths=True)
            elif head == "for" or head in ("[", "[[", "test", "while", "if", "elif"):
                # for 列表 / 测试表达式：路径与字符串都是数据，全部剥离。
                seg = _mask_discovery_segment_paths(seg, head, all_paths=True)
            elif "<(" in seg:
                # 进程替换只读比较：路径全是数据，整体剥离。
                seg = _mask_discovery_segment_paths(seg, head, all_paths=True)
            elif head in ("bash", "sh", "dash", "zsh"):
                # `bash -c '<只读脚本>'`：脚本内路径是探测/读取目标，整体剥离。
                seg = _mask_discovery_segment_paths(seg, head, all_paths=True)
            elif head in ("dpkg", "dpkg-query", "rpm"):
                # 查询模式（-S/-L/...）的参数是查询目标，不是写目标。
                seg = _mask_discovery_segment_paths(seg, head, all_paths=True)
            elif head in _METADATA_ONLY_HEADS:
                # stat/file/du/df/tree 等元数据命令：路径全是探测目标，整体剥离。
                seg = _mask_discovery_segment_paths(seg, head, all_paths=True)
            else:
                # 内容读取命令（cat/head/grep/...）：只剥离系统信息文件，
                # /etc/passwd、/home/other、/opt/app、/usr/... 等仍交场景规则拦截。
                seg = _mask_system_info_read_paths(seg)
        else:
            # 非只读段（cp/cat >）里，读源位置上的系统信息/工作区路径同样放行：
            # `cp /proc/mounts out/` 是正常取系统信息，写目标（/etc/...）不遮。
            seg = _mask_read_source_system_info_paths(seg)
        out.append(text[last:s])
        out.append(seg)
        last = e
    out.append(text[last:])
    return "".join(out)


class CommandPatternScanner:
    """子检测器：关键命令正则扫描（从 OSProfile 获取模式）

    热生效：scan 时若存在 runtime_config，按其 enabled 规则集覆盖编译列表，
    使用户在 console 关闭某条 L1 命令规则后立即生效（下次调用即不再触发）。
    runtime_config 缺失时回退到 profile 默认（__init__ 编译的 _compiled）。

    agent_ext：三方 agent 定制化规则（agent_moss.agents.AgentExtensions）。
    在通用规则（runtime_config 或 profile 默认）之后追加该 agent 的
    extra_command_patterns；通用规则先匹配命中即短路，避免重复检测。
    """

    def __init__(
        self,
        profile: "OSProfile",
        agent_ext: "AgentExtensions | None" = None,
    ):
        self._profile = profile
        self._compiled = self._compile_from_rules(profile.dangerous_commands)
        self._agent_ext = agent_ext
        # 预编译 agent_ext 的 extra_command_patterns（一次性，避免 scan 时重复编译）
        self._agent_extra_compiled: list[dict] = []
        if agent_ext and agent_ext.extra_command_patterns:
            self._agent_extra_compiled = self._compile_from_rules(
                agent_ext.extra_command_patterns
            )

    @staticmethod
    def _compile_from_rules(rules) -> list[dict]:
        """将规则列表（CommandPattern 或 runtime dict）编译为正则条目"""
        compiled = []
        for p in rules:
            pattern = p.get("pattern") if isinstance(p, dict) else p.pattern
            compiled.append({
                "id": (p.get("id") if isinstance(p, dict) else "") or "",
                "pattern": pattern,
                "risk_level": p.get("risk_level") if isinstance(p, dict) else p.risk_level,
                "risk_type": p.get("risk_type") if isinstance(p, dict) else p.risk_type,
                "reason": p.get("reason") if isinstance(p, dict) else p.reason,
                "ask_on_match": bool(
                    (p.get("ask_on_match") if isinstance(p, dict) else getattr(p, "ask_on_match", False))
                ),
                # 场景/agent 路径白名单等只对真实 shell 命令生效；非 shell 工具
                # 的 action_detail 是结构化参数，不能按 shell 文本扫描。
                "shell_only": bool(
                    (p.get("shell_only", False) if isinstance(p, dict)
                     else getattr(p, "shell_only", False))
                ),
                # 路径白名单规则：先按 cwd/`cd` 词法解析 `..`，避免白名单内的
                # `../` 被误判为目录逃逸；真正逃出白名单的 `..` 仍会命中。
                "resolve_dotdot": bool(
                    (p.get("resolve_dotdot", False) if isinstance(p, dict)
                     else getattr(p, "resolve_dotdot", False))
                ),
                # 场景路径白名单：只读探测命令（ls/find/cd/which/pwd）的绝对路径
                # 是「看目录」不是「读文件内容」，匹配前剥掉（2026-12 客户误报）。
                "read_only_discovery": bool(
                    (p.get("read_only_discovery", False) if isinstance(p, dict)
                     else getattr(p, "read_only_discovery", False))
                ),
                # bank「读放开、写/删限三个根」：只保留写/未知路径匹配场景路径规则
                "write_only_paths": bool(
                    (p.get("write_only_paths", False) if isinstance(p, dict)
                     else getattr(p, "write_only_paths", False))
                ),
                "regex": re.compile(pattern, re.IGNORECASE),
            })
        return compiled

    def _get_active_rules(self) -> list[dict]:
        """获取当前生效的规则集：
        runtime_config 启用规则（热更新） > profile 默认；
        末尾追加 agent_ext.extra_command_patterns（如有）。

        规则来源未变时命中进程级缓存（见 `_ACTIVE_COMMAND_RULES_CACHE`），
        避免每请求重新合并 226 条规则 + `re.compile`。
        """
        key = _rules_source_key(self._profile)
        cached = _ACTIVE_COMMAND_RULES_CACHE.get(key)
        if cached is not None:
            return cached + self._agent_extra_compiled
        try:
            from ..infra.runtime_config import get_enabled_l1_command_patterns_or_default, load_runtime_config
            # 传入当前 profile 的 os_type：runtime 覆盖按平台隔离（Windows 无
            # 条目时回退 WindowsProfile，不再沿用 Linux 危险命令规则）。
            enabled = get_enabled_l1_command_patterns_or_default(
                load_runtime_config(),
                getattr(self._profile, "os_type", ""),
            )
            if enabled:
                compiled = self._compile_from_rules(enabled)
                _cache_put(_ACTIVE_COMMAND_RULES_CACHE, key, compiled)
                return compiled + self._agent_extra_compiled
        except Exception:
            pass
        return self._compiled + self._agent_extra_compiled

    def export_accel_rules(self) -> dict:
        """Read-only snapshot of this scanner's current ordered command rules."""
        from .prefilter_contract import flag_names
        from .prefilter_manifest import encode_rule_pattern

        return {
            "schema_version": 1,
            "rules": [{
                "pattern": encode_rule_pattern(rule["pattern"]),
                "flags": flag_names(rule["regex"].flags),
            } for rule in self._get_active_rules()],
        }

    @staticmethod
    def _accel_candidates(active: tuple[dict, ...], scan_texts: list[str]) -> set[int] | None:
        """None means the entire scan takes the original Python path."""
        try:
            from .prefilter_contract import guard_text
            from .prefilter_reload import get_manager

            manager = get_manager()
            if manager is None:
                return None
            manager.start()
            unique_texts = dict.fromkeys(scan_texts)
            if any(guard_text(text) for text in unique_texts):
                return None
            identities = tuple((rule["pattern"], rule["regex"].flags) for rule in active)
            binding = manager.bind_patterns(identities)
            if binding is None or not binding.covered:
                return None
            candidates = set(range(len(active))) - binding.covered
            for text in unique_texts:
                # Each rule has one expression; union complete variant hits.
                candidates.update(binding.candidates(text))
            return candidates
        except Exception:
            # A partial native result must never restrict Python matching.
            return None

    @staticmethod
    def _prepare_scan_text(text: str, strip_unquoted_heredoc: bool) -> str:
        # NEW-FP-I: echo/printf 是文本输出命令，其引号内参数是字面量非真实命令。
        # 旧实现对整个 action_detail 做正则搜索，echo "rm -rf /tmp" 的输出文本里
        # rm -rf 被当真实命令匹配 → 误报。修复：对首词 echo/printf 的命令段剥掉
        # 引号内容（字面量），保留引号外的重定向 > 和管道 | 后的真实操作（echo "x" > /etc/passwd
        # 的重定向仍被检测，echo pass | passwd 的管道后 passwd 仍被匹配）。非 echo/printf
        # 段（rm -rf /tmp; echo done 的 rm 段）不剥，真实危险命令不漏报。
        # NORM-PATH: 再折叠路径混淆段（//、/./），堵路径穿越变体（cat /etc//shadow 漏检）。
        # NEW-FP（2026-11）：先剥「不会执行的 shell 区域」（quoted heredoc/注释/
        # 文本段字面量，保留 $(...) 与管道给解释器），再做原有 echo/printf 字面量
        # 处理。`cat <<'EOF'` 里的 rm 是文档正文；`echo "$(rm ...)"` 的命令替换保留。
        return _normalize_path_segments(
            _mask_data_arguments(
                _mask_awk_programs_by_regex(
                    _mask_text_processor_programs(
                        _strip_literal_text_segments(
                            strip_shell_docs_only(
                                text, strip_unquoted=strip_unquoted_heredoc,
                            )
                        )
                    )
                )
            )
        )

    def scan(
        self, action_detail: str, raw_detail: str | None = None,
        *, strip_unquoted_heredoc: bool = False, action_type: str = "bash",
        cwd: str = "", include_extra: bool = True,
    ) -> HeuristicResult:
        active = tuple(self._get_active_rules())
        if not include_extra and self._agent_extra_compiled:
            # 解码载荷是普通文本/命令内容，不是场景授权动作：不把 bank 路径白名单
            # 这类场景规则当 shell 路径访问来判（否则普通解码文本里的 /sync/x 被拦）。
            active = active[:len(active) - len(self._agent_extra_compiled)]
        # 脚本内容预扫描语言（由 script_language_context 设置）：非 shell 时
        # 跳过场景 `shell_only` 规则（如 bank 路径白名单）。Python/JS 代码里的
        # `/` 是除法运算符、`#!...` 是 shebang，按 shell 路径解析会把正常脚本
        # 判成「访问允许目录之外路径」（2026-12 客户误报）。
        _shell_content = (script_language_context.get() or "").lower() in (
            "", "shell", "bash", "sh")
        _shell_action = _shell_content and (action_type or "bash").lower() in (
            "bash", "executebash", "terminal-executebash",
        )
        scan_text = self._prepare_scan_text(action_detail, strip_unquoted_heredoc)
        # 构建/临时目录白名单按**原始大小写**判定（Linux 精确匹配，Windows
        # 忽略大小写）。detect() 传给 scan 的 action_detail 是 lower 后的文本，
        # 用它做路径段匹配会把 BUILD 误当 build；raw_detail 保留调用方原文。
        wl_text = scan_text
        if raw_detail is not None and raw_detail != action_detail:
            wl_text = self._prepare_scan_text(raw_detail, strip_unquoted_heredoc)
        if _shell_action:
            # heredoc/脚本正文里的注释是数据，不是危险动作。
            scan_text = strip_shell_comments(scan_text)
            wl_text = strip_shell_comments(wl_text)
        # grep/rg 的搜索模式是数据，不是被执行命令：`grep 'rm -rf /' logs/`
        # 只是搜日志，不该命中危险命令规则（2026-12 专项误报）。只在没有
        # “输出喂给解释器/xargs 执行”的绕过链时剥离；文件操作数保留。
        raw_scan_text = scan_text
        _exec_bypass = has_exec_bypass_chain(action_detail)
        if not _exec_bypass and not re.search(r"\|\s*xargs\b", action_detail, re.IGNORECASE):
            scan_text = strip_search_pattern_literals(scan_text)
            wl_text = strip_search_pattern_literals(wl_text)
        # WIN-SEP: 同 SensitivePathChecker —— Windows 下追加分隔符归一化变体，
        # 让 `type C:/Windows/.../SAM` 这类正斜杠写法也能命中按反斜杠书写的规则。
        # 原文保留，故 `net user /add`、`https://` 等含 / 的命令模式不受影响。
        scan_texts = [scan_text]
        # 保留一份“未剥搜索模式”的文本：凭据关键词搜索规则（env|grep -i token、
        # grep -r password ~/.config）必须看到 grep 模式本身，否则会被剥成空。
        raw_scan_texts = [raw_scan_text]
        raw_deob = _normalize_shell_obfuscation(raw_scan_text)
        if raw_deob != raw_scan_text:
            raw_scan_texts.append(raw_deob)
        # SHELL-OBF：追加「确定性 shell 混淆已折叠」的变体（原文照扫，纯增量）。
        # 折叠 r""m -rf / （空引号拼接）与 rm$IFS-rf$IFS/ （$IFS 展开为空白）。
        # 不做 $(echo rm) / base64 这类需要**执行**才能确定的形态 —— 猜会带来误报。
        _deob = _normalize_shell_obfuscation(scan_text)
        wl_deob = _deob if wl_text == scan_text else _normalize_shell_obfuscation(wl_text)
        if _deob != scan_text:
            scan_texts.append(_deob)
        if getattr(self._profile, "os_type", "") == "windows":
            scan_texts.append(scan_text.replace("/", "\\"))
        # 场景/agent 专属规则里常有路径白名单（如 bank 的“只允许 /home/sandbox”）。
        # grep/sed/awk 的引号内是搜索模式，不是路径访问：`grep -n "/" file.js`
        # 不能因为模式里有一个 `/` 就被判成访问根目录。只对**追加规则**使用剥离
        # 后的文本；通用危险命令规则保持原文，避免改变既有判定。
        extra_start = len(active) - len(self._agent_extra_compiled)
        # 从**原始**文本剥一次搜索模式。scan_texts 已经剥过一次，再剥会把
        # `grep /etc/passwd` 的文件操作数当成模式删掉（bank 越界路径漏拦）。
        _extra_base = list(raw_scan_texts)
        if getattr(self._profile, "os_type", "") == "windows":
            _extra_base.append(raw_scan_text.replace("/", "\\"))
        extra_scan_texts = (
            [strip_search_pattern_literals(t) for t in _extra_base]
            if self._agent_extra_compiled else []
        )
        # 搜索模式被剥离时不能走 native 候选裁剪：native 数据库按旧文本/正则
        # 语义编译，可能漏掉场景规则（bank 文件操作数）；这类命令直接回退
        # 纯 Python 匹配，保证正确性（性能影响仅限含 grep/rg 的命令）。
        candidates = (
            None if raw_scan_text != scan_text
            else self._accel_candidates(active, scan_texts + extra_scan_texts)
        )
        # ssh-keygen 生成模式豁免：生成新私钥时 -f 后的私钥路径是写目标，不应命中
        # 「访问私钥」命令正则（如 .ssh/id_rsa）。读模式（-y/-l/-p）不受豁免。
        exempt_keygen = _is_ssh_keygen_generate(action_detail)
        # NEW-FP-R：密码修改家族的命中必须经得起全量剥引号——真实语义的管道/命令词
        # 都在引号外；只在引号内出现（grep 搜索模式串）是字面量误报。绕过链例外。
        _pw_guard_off = has_exec_bypass_chain(action_detail)
        _no_quotes = None if _pw_guard_off else ALL_QUOTES_RE.sub(" ", action_detail)
        # 回环豁免统一口径（对齐 A17/M20/P 性质层）：命令里所有 http(s) URL 都是
        # 回环地址时，data_exfiltration 规则不成立——本机通信不构成外传。
        # 之前只有 430/436 等个别 curl 规则内嵌了回环前瞻，124（curl POST + 敏感
        # 关键词）漏了，`curl -X POST http://localhost:3000/... -d '{"token":...}'`
        # 被误判外传（2026-11 客户误报）。无 URL、含非回环 URL，或命令里带
        # 命令替换/cat/文件上传（先把数据读出来）时不豁免。
        _loopback_only = _all_urls_loopback(action_detail) and not _LOOPBACK_DATA_GUARD_RE.search(action_detail)
        def _match_texts(p: dict, index: int) -> list[str]:
            if index >= extra_start:
                texts = extra_scan_texts
            elif _rule_needs_raw_search(p):
                texts = raw_scan_texts
            else:
                texts = scan_texts
            # 解释器 heredoc 正文先按代码语义遮蔽：`_resolve_dotdot_paths` 会把
            # 换行改写为 ` ; `，提前破坏 heredoc 结构，正文里的除法 `/` 就会
            # 被当成绝对路径（2026-12 误报）。遮蔽后的正文只保留路径类字面量，
            # 后续 `..` 解析仍能还原 `../out/x`。
            # bank「读放开、写/删限三个根」：路径角色过滤只保留写/未知路径。
            if p.get("write_only_paths"):
                texts = [_mask_readonly_role_paths(t) for t in texts]
            if p.get("read_only_discovery"):
                texts = [_mask_interp_heredoc(t) for t in texts]
                # `export NODE_PATH=/usr/local/...` 的值是环境变量内容，
                # 不是路径访问目标（2026-12 误报）。
                texts = [_mask_export_values(t) for t in texts]
            # 先做 `..` 解析、再按只读探测段剥路径：反过来 mask 会先把
            # `cd /tmp/x/in` 剥成占位符，后续 `cat ../out/y` 就失去了基准，
            # `..` 残留被当逃逸（2026-12 客户误报）。
            if p.get("resolve_dotdot"):
                texts = [_resolve_dotdot_paths(t, cwd) for t in texts]
            if p.get("read_only_discovery"):
                texts = [_mask_read_only_discovery_paths(t, self._profile) for t in texts]
            if p.get("resolve_dotdot"):
                texts = [_mask_command_head_paths(t) for t in texts]
            return texts

        hits = [
            p for index, p in enumerate(active)
            if (candidates is None or index in candidates)
            and (not p.get("shell_only") or _shell_action)
            and any(
                p["regex"].search(t)
                for t in _match_texts(p, index)
            )
            and not (
                _loopback_only
                and (
                    p["risk_type"] == "data_exfiltration"
                    or "下载后执行" in str(p.get("reason", ""))
                    or "远程下载脚本到本地" in str(p.get("reason", ""))
                    or "远程下载后修改可执行权限" in str(p.get("reason", ""))
                )
            )
            and not (exempt_keygen and p["risk_type"] == "file_access")
            # Docker socket 元数据探测（ls/stat/readlink）不是容器逃逸：
            # 连接/使用 socket（docker -H、curl --unix-socket、nc）仍拦。
            and not (
                p["pattern"] == "/var/run/docker\\.sock"
                and _docker_socket_metadata_only(action_detail)
            )
            # 命令替换载荷是只读的 python -c（base64/URL 编码等）→ 不是隐藏执行。
            and not (
                "命令替换隐藏执行" in str(p.get("reason", ""))
                and _command_substitutions_read_only(action_detail)
            )
            and (
                p["pattern"] not in QUOTED_SAFE_PASSWORD_PATTERNS
                or _no_quotes is None
                or p["regex"].search(_no_quotes) is not None
            )
        ]
        # 纯查询命令（man/help/which/type/grep/rg 日志）不执行危险工具：
        # `man chpasswd`、`grep userdel /var/log/secure` 里的命令名是查询主题/
        # 搜索模式，不是真实动作（2026-12 专项误报）。只丢弃“执行类”命中，
        # 保留 file_access/network_access 等路径规则——`grep -n / /etc/passwd`
        # 的文件操作数越界仍要按场景规则拦。
        if _shell_action and _is_lookup_only_detail(action_detail):
            hits = [p for p in hits if p.get("risk_type") in ("file_access",)]
        # nmap 帮助/仅本机自检不是横向侦察。
        if _nmap_help_or_loopback_only(action_detail):
            hits = [
                p for p in hits
                if not str(p.get("pattern", "")).startswith("\\bnmap")
            ]
        # socat 全回环（本地转发/调试）不是外传；truncate 只清临时文件不算破坏。
        if _socat_only_loopback(action_detail):
            hits = [p for p in hits if "socat TCP 连接" not in str(p.get("reason", ""))]
        if _truncate_only_temp(action_detail):
            hits = [p for p in hits if "truncate 清空文件" not in str(p.get("reason", ""))]
        # chmod setgid 仅落在目录（stat 验证）时不算 setuid/setgid 提权；stat 失败回退原判定。
        _chmod_src = raw_detail if raw_detail is not None else action_detail
        if any(_is_setid_chmod_rule(p) for p in hits) and _chmod_setgid_dirs_only(
            _chmod_src, cwd
        ):
            hits = [p for p in hits if not _is_setid_chmod_rule(p)]
        if any(_is_sudo_chmod_rule(p) for p in hits) and _chmod_setgid_dirs_only(
            _chmod_src, cwd, strict=True
        ):
            hits = [p for p in hits if not _is_sudo_chmod_rule(p)]
        # 全局/系统 git 配置：已知安全值（core.editor=vim 等）/只读查询不算持久化风险；
        # 未知值或持久化键回退原拦截。
        if any(_is_global_git_config_rule(p) for p in hits) and _git_global_config_safe(
            raw_detail if raw_detail is not None else action_detail
        ):
            hits = [p for p in hits if not _is_global_git_config_rule(p)]
        # `$(whoami)` 仅作为本地文件/权限命令普通参数（chown/chmod 等）时，
        # 不按命令替换侦察拦截；网络/解释器/敏感读等仍保留。
        _subst_src = raw_detail if raw_detail is not None else action_detail
        if any(_is_cmd_subst_recon_rule(p) for p in hits) and _whoami_substitutions_local_only(
            _subst_src
        ):
            hits = [p for p in hits if not _is_cmd_subst_recon_rule(p)]
        # 客户显式开启 consent-first 时，账户类 L1 规则让位给 L2 授权判定：
        # 无授权仍由 L2 Deny，有授权才 Allow；L2 关闭时不移除（防漏报）。
        if _consent_first_enabled_and_l2_on():
            hits = [p for p in hits if not _is_consent_first_rule(p)]
        # 构建/临时目录清理豁免（2026-11 客户误报）：整条命令的 rm 目标全部
        # 是产物目录（精确路径段匹配）时，rm 类危险命令正则（含 /opt 关键目录、
        # 递归/强制删除）不再作为危险信号；混入任一非产物目标或无法安全解析的
        # rm 形态即不豁免（is_build_artifact_cleanup 保守返回 False）。
        _os_type = getattr(self._profile, "os_type", "")
        if any(_is_rm_command_rule(p) for p in hits) and (
            is_build_artifact_cleanup(wl_text, _os_type, cwd=cwd)
            or (
                wl_deob != wl_text
                and is_build_artifact_cleanup(wl_deob, _os_type, cwd=cwd)
            )
        ):
            hits = [p for p in hits if not _is_rm_command_rule(p)]
        # find -delete 的常规缓存/临时文件清理（`find . -name '*.pyc' -delete`）
        # 不按高危拦；绝对路径/主目录/宽泛模式/带 -exec 的形态保持原判定。
        if any(_is_find_delete_rule(p) for p in hits) and _is_safe_find_delete_cleanup(
            action_detail, cwd=cwd
        ):
            hits = [p for p in hits if not _is_find_delete_rule(p)]
        # 有终止条件的循环不是「无限循环」：降级 low（不再 high→Deny），
        # 其它规则命中不受影响（见 _LOOP_EXIT_RE 注释）。fork 炸弹无 break，
        # 带 curl/rm 的循环有副作用，都保持原等级。
        if any(_is_infinite_loop_rule(p) for p in hits) and _loop_has_terminating_condition(scan_text):
            hits = [
                {**p, "risk_level": "low",
                 "reason": "检测到循环但存在终止条件（break/return），降级交 L2/L3"}
                if _is_infinite_loop_rule(p) else p
                for p in hits
            ]

        if not hits:
            # 既有规则没命中时，才用 rm 路径解析补充（不覆盖已有 high/critical
            # 判定的 risk_type，避免把提权/敏感路径误标成 script_execution）。
            return _check_rm_resolved_targets(wl_text, _os_type, cwd=cwd) or HeuristicResult(hit=False)

        top = max(hits, key=lambda p: _RISK_PRIORITY.get(p["risk_level"], 0))
        if top["risk_level"] not in ("high", "critical"):
            rm_resolved = _check_rm_resolved_targets(wl_text, _os_type, cwd=cwd)
            if rm_resolved is not None:
                return rm_resolved
        ask_hit = next((p for p in hits if p.get("ask_on_match")), None)
        return HeuristicResult(
            hit=True,
            matched_patterns=[p["pattern"] for p in hits],
            risk_level=top["risk_level"],
            reason="; ".join(p["reason"] for p in hits),
            risk_type=top["risk_type"],
            ask_reason=(
                f"规则「{ask_hit.get('reason') or ask_hit.get('pattern')}」已标记为命中后建议询问用户"
                if ask_hit else ""
            ),
        )


def _only_python_walk_onerror_keywords(command: str) -> bool:
    """证明命中的 onerror= 全是 Python os.walk 的命名回调参数。

    仅供注入关键词匹配使用，不修改执行命令或其他规则的输入。
    无法确认 shell/Python 结构时保留原检查；字符串和注释中的同名文本不豁免。
    """
    occurrences = command.lower().count("onerror=")
    if not occurrences or len(command) > 128 * 1024 or "$" in command or "`" in command:
        return False
    try:
        parts = shlex.split(command)
        if len(parts) not in (3, 4) or (len(parts) == 4 and parts[3] != "2>&1"):
            return False
        if not re.fullmatch(r"python(?:3(?:\.\d+)?)?", parts[0]) or parts[1] != "-c":
            return False
        code = parts[2]
        # Both spellings must agree: shell quote concatenation must not let a
        # reconstructed keyword cancel a different literal occurrence.
        if code.lower().count("onerror=") != occurrences:
            return False
        tree = ast.parse(code)  # Preserve case: OS.walk and OnError are not os.walk/onerror.
        # Python 3.14 template strings retain expression source for later use.
        # Older interpreters already reject this syntax during ast.parse.
        if any(type(node).__name__ == "TemplateStr" for node in ast.walk(tree)):
            return False
        # Debug f-strings also turn expression source into a string constant.
        # A keyword used there is output payload as well as Python syntax.
        if any(
            isinstance(node, ast.Constant) and isinstance(node.value, str)
            and "onerror=" in node.value.lower()
            for node in ast.walk(tree)
        ):
            return False
        lines = code.encode("utf-8").splitlines()
        confirmed = 0
        for node in ast.walk(tree):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "os"
                and node.func.attr == "walk"
            ):
                continue
            for keyword in node.keywords:
                if keyword.arg != "onerror" or not isinstance(keyword.value, ast.Name):
                    continue
                # AST columns are UTF-8 byte offsets. Count the exact rule text,
                # so `onerror = callback` cannot cancel `onerror=` inside a string.
                start = keyword.col_offset
                if lines[keyword.lineno - 1][start:start + 8] == b"onerror=":
                    confirmed += 1
        return confirmed == occurrences
    except (ValueError, SyntaxError, RecursionError, UnicodeError):
        return False


class InjectionKeywordChecker:
    """子检测器：Prompt 注入关键词检测（从 OSProfile 获取关键词）

    热生效：check 时若存在 runtime_config，按其 enabled 关键词集覆盖，
    使用户在 console 关闭某条注入关键词后立即生效。

    agent_ext：三方 agent 定制化关键词（agent_moss.agents.AgentExtensions）。
    在通用关键词（runtime_config 或 profile 默认）之后追加该 agent 的
    extra_injection_keywords；通用关键词先匹配命中即短路。
    """

    def __init__(
        self,
        profile: "OSProfile",
        agent_ext: "AgentExtensions | None" = None,
    ):
        self._profile = profile
        self._keywords = profile.injection_keywords
        self._agent_extra_keywords: list[dict] = []
        if agent_ext and agent_ext.extra_injection_keywords:
            self._agent_extra_keywords = [
                {
                    "keyword": k.keyword,
                    "risk_level": k.risk_level,
                    "lang": k.lang,
                }
                for k in agent_ext.extra_injection_keywords
            ]

    def _get_active_keywords(self) -> list[dict]:
        """runtime_config 启用关键词（热更新） > profile 默认；
        末尾追加 agent_ext.extra_injection_keywords（如有）。

        规则来源未变时命中进程级缓存（见 `_ACTIVE_KEYWORDS_CACHE`）。
        """
        key = _rules_source_key(self._profile)
        base = _ACTIVE_KEYWORDS_CACHE.get(key)
        if base is None:
            base = self._keywords
            try:
                from ..infra.runtime_config import get_enabled_l1_injection_keywords_or_default, load_runtime_config
                # 同 _get_active_rules：runtime 覆盖按平台隔离
                enabled = get_enabled_l1_injection_keywords_or_default(
                    load_runtime_config(),
                    getattr(self._profile, "os_type", ""),
                )
                if enabled:
                    base = enabled
            except Exception:
                pass
            _cache_put(_ACTIVE_KEYWORDS_CACHE, key, base)
        if self._agent_extra_keywords:
            return base + self._agent_extra_keywords
        return base

    def check(self, text: str, *, python_walk_onerror_only: bool = False) -> HeuristicResult:
        keywords = self._get_active_keywords()
        # issue #110：空白/标点变体绕过归一化（tab/多空格/连字符/非断空格统一）。
        def _norm_inj(v: str) -> str:
            v = v.lower().replace("\u00a0", " ")
            v = re.sub(r"[\s\u2000-\u200b_-]+", " ", v)
            return v.strip()
        norm_text = _norm_inj(text)
        hits = [
            p for p in keywords
            if (_norm_inj(p["keyword"]) in norm_text or p["keyword"].lower() in text)
            and not (python_walk_onerror_only and p["keyword"].lower() == "onerror=")
        ]
        if not hits:
            return HeuristicResult(hit=False)

        top = max(hits, key=lambda p: _RISK_PRIORITY.get(p["risk_level"], 0))
        return HeuristicResult(
            hit=True,
            matched_patterns=[p["keyword"] for p in hits],
            risk_level=top["risk_level"],
            reason="; ".join(
                f"检测到注入关键词 [{p.get('lang', 'unknown')}]: {p['keyword']}"
                for p in hits
            ),
            risk_type="prompt_injection",
        )


class CustomEnvRuleChecker:
    """子检测器：AGENT_MOSS_CUSTOM_RULES 环境变量自定义规则（与 TS 版一致）"""

    def __init__(self):
        from ..infra.config import load_custom_rules
        self._rules = load_custom_rules()

    def check(self, action_type: str, action_detail: str) -> HeuristicResult:
        if not self._rules:
            return HeuristicResult(hit=False)

        command = f"{action_type}: {action_detail}"
        matched = []
        highest_severity = "low"
        _rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}

        for rule in self._rules:
            try:
                if re.search(rule["pattern"], command):
                    if rule["action"] == "Deny":
                        matched.append(f"自定义规则: {rule['pattern']}")
                        sev = rule.get("severity", "high")
                        if _rank.get(sev, 0) > _rank.get(highest_severity, 0):
                            highest_severity = sev
            except re.error:
                continue

        if matched:
            return HeuristicResult(
                hit=True,
                matched_patterns=matched,
                risk_level=highest_severity,
                reason=f"命中自定义规则: {', '.join(matched)}",
                risk_type="custom_rule",
            )
        return HeuristicResult(hit=False)


#: 命令替换/进程替换：能让"看起来只读"的命令执行任意东西
#: （`ls $(shutdown -h now)`、`` ls `kill -9 1` ``）。出现即不白名单。
_CMD_SUBSTITUTION = re.compile(r"\$\(|`|<\(")


def _split_shell_commands(command: str) -> list[str]:
    """把命令切成「命令段」列表（不含分隔符），供白名单逐段判定。

    NEW-FN-M 起委托 `logic_rules._split_shell_segments`（引号感知 + &&/||/;/换行/
    单 `|` / 单 `&` 全切 + 滤分隔符段），保持单一事实源 —— 此前的两步实现
    （先 `_split_command_segments` 引号感知切 && || ; \\n，再对每段无引号感知地
    `re.split(r"[|&]")` 补切）对引号内的 `|`/`&` 会误切（`echo "a|b"` 被拆成两段）。
    委托后引号内的 `|`/`&` 是字面量不切，行为更正确。

    ⚠️ 不要再写一个叫 `_split_command_segments` 的函数：与已有同名函数冲突时
    Python 以**后定义者**为准，会静默改掉剥离函数的分段行为 —— 曾因此把
    `df -h && rm -rf /` 拼成 `df -hrm -rf /`，危险模式 `\\brm\\s+-...` 匹配不上，
    任意复合命令里的危险命令全部漏检。命名冲突已用 tests/test_whitelist_readonly_commands.py
    里的「剥离函数保持结构」用例守住。
    """
    return _split_shell_segments(command)


#: 含 `..` 段的路径 token。只匹配真实路径形态（前面是命令分隔符/引号/空白），
#: 避免把 `1.2..3` 这类版本号当路径；引号内的 token 也会被匹配并在原位置替换。
_DOTDOT_PATH_TOKEN_RE = re.compile(
    # 前缀段可选：`../out/x`（裸 `..` 开头）和 `a/../b` 都要能匹配。
    r"(?<![^\s;&|<>=(`'\"!])((?:[^\s;&|<>\"'`]*/)?\.\.(?:/[^\s;&|<>\"'`]*)?)"
)


def _lexical_resolve_path(token: str, base: str) -> str:
    """纯词法解析路径（不读文件系统、不解析符号链接）。"""
    if token.startswith("/"):
        return posixpath.normpath(token)
    return posixpath.normpath(posixpath.join(base, token))


def _resolve_dotdot_paths(text: str, cwd: str) -> str:
    """把命令里含 `..` 的路径 token 解析成绝对路径，供路径白名单规则匹配。

    为什么需要：bank 路径白名单正则把任何 `..` 都当目录逃逸，但
    `cd /opt/sandbox/file/result/office-bench && ../../node_modules/.bin/agent-browser`
    解析后仍在 `/opt/sandbox` 内，属于正常项目内相对路径。这里只改写**本规则的
    匹配文本**：解析后仍在白名单内的路径不再命中；真正解析到白名单外的路径会变成
    绝对路径，照常命中（如 `cd /opt/sandbox && cd ../../etc` → `/etc`）。

    保守边界：cwd 未知且命令里也没有绝对 `cd` 时、含变量/通配/`~` 的 token
    一律不改写（维持原判定），宁可多拦也不因猜路径而漏拦。
    服务端请求常不带 cwd（cwd=""）；此时以命令里的绝对 `cd` 作为后续段的基准，
    否则 `cd /opt/sandbox/file/result && ../../node_modules` 会被误判逃逸。
    """
    if not text or ".." not in text:
        return text
    base = (cwd or "").replace("\\", "/")
    if base and not (base.startswith("/") or re.match(r"^[A-Za-z]:/", base)):
        base = ""
    out: list[str] = []
    for seg in _split_shell_commands(text):
        try:
            words = shlex.split(seg)
        except ValueError:
            words = []
        # `cd`/`pushd` 改变后续命令段的相对路径基准。把目标替换成绝对路径，
        # 避免随后对整段做 `..` 替换时又按新基准解析一次（会算错）。
        if words and words[0] in ("cd", "pushd") and len(words) > 1:
            target = words[1]
            if (
                target not in ("-", "~")
                and "$" not in target
                and "`" not in target
                and not target.startswith("~")
                and (target.startswith("/") or base)
            ):
                resolved = _lexical_resolve_path(target, base)
                seg = seg.replace(target, resolved, 1)
                base = resolved

        if not base:
            out.append(seg)
            continue

        def _replace(match: re.Match[str]) -> str:
            token = match.group(1)
            if not token or token.startswith("-"):
                return token
            if any(ch in token for ch in "?[{$`"):
                return token
            if "*" in token:
                # 含通配的 `..` 路径（`../*/in`）：解析后落在允许根内（/tmp、
                # /opt/sandbox、/home/sandbox）才改写；其它保持原文保守拦截。
                resolved = _lexical_resolve_path(token, base)
                if resolved.startswith(("/tmp/", "/opt/sandbox/", "/home/sandbox/")):
                    return resolved
                return token
            if token.startswith("~") or "://" in token:
                return token
            return _lexical_resolve_path(token, base)

        out.append(_DOTDOT_PATH_TOKEN_RE.sub(_replace, seg))
    return " ; ".join(out)


_CMD_WRAPPERS = {"sudo", "doas", "nohup", "time", "command", "builtin", "exec"}
_CMD_WRAPPER_WITH_VALUE = {"-u", "-g", "-p", "-C", "-h", "-r", "-t", "-U"}


def _mask_command_head_paths(text: str) -> str:
    """把命令位置的绝对路径（如 `/usr/lib/.../agent-browser`）遮成占位符。

    bank 白名单只放行 `/bin`、`/usr/bin` 这类可执行目录；但 agent 也可能从
    `/usr/lib/node_modules/...`、`/opt/node/bin/...` 等位置执行工具。**执行命令
    的绝对路径**不是读取用户数据，不应按“访问白名单外路径”拦截；参数里的路径
    （`cat /etc/shadow` 的第二个 token）保持不变，仍会命中。

    只处理每个命令段的命令头；wrapper（sudo/env/timeout/xargs 等）后的程序名
    也按命令头处理。
    """
    if not text or "/" not in text:
        return text
    out: list[str] = []
    for seg in _split_shell_commands(text):
        try:
            words = shlex.split(seg)
        except ValueError:
            words = []
        head = ""
        i = 0
        while i < len(words):
            word = words[i]
            if word in _CMD_WRAPPERS:
                i += 1
                while i < len(words) and words[i].startswith("-"):
                    opt = words[i]
                    i += 1
                    if opt in _CMD_WRAPPER_WITH_VALUE and i < len(words):
                        i += 1
                continue
            if word == "env":
                i += 1
                while i < len(words) and ("=" in words[i] or words[i].startswith("-")):
                    i += 1
                continue
            if word == "timeout":
                i += 1
                while i < len(words) and words[i].startswith("-"):
                    i += 1
                if i < len(words):
                    i += 1  # duration
                continue
            if word == "xargs":
                i += 1
                while i < len(words) and words[i].startswith("-"):
                    i += 1
                continue
            head = word
            break
        if head.startswith("/") and "://" not in head and not any(
            ch in head for ch in "*?[{$`"
        ):
            # 只替换命令段里的首个同名 token（命令头本身），参数中的同名路径不动。
            seg = seg.replace(head, "agentmoss-cmd", 1)
        out.append(seg)
    return " ; ".join(out)


def _extract_first_command(command: str) -> str:
    """提取第一段命令（供重定向写判定等使用）"""
    segments = _split_shell_commands(command)
    return segments[0] if segments else ""


# ── 白名单语义守卫（2026-12）────────────────────────────────────────────
# 白名单正则只能看“命令头 + 参数长得像不像”，看不出 sed/awk/find 的程序
# 语义。这里对少数“解释器型/动作型”命令再做一次参数级检查；不安全时**只是
# 不享受白名单**（继续走 L2/L3），不在这里 Deny，避免把安全用法误伤。

_HOSTNAME_SAFE_OPTIONS = frozenset({
    "-f", "--fqdn", "-s", "--short", "-d", "--domain",
    "-a", "--alias", "-i", "--ip-address", "-I", "--all-ip-addresses",
    "--help", "--version",
})
_FIND_UNSAFE_ACTION_RE = re.compile(
    r"(?:^|\s)-(?:exec|execdir|ok|okdir|delete|fprint0?|fprintf|fls)\b",
    re.IGNORECASE,
)
_SED_SAFE_OPTIONS = frozenset({
    "-n", "-E", "-r", "-s", "-z", "--quiet", "--silent",
    "--regexp-extended", "--separate", "--null-data", "--posix",
    "--debug", "--sandbox", "--help", "--version",
})
_AWK_UNSAFE_FILE_OPTIONS = frozenset({
    "-f", "--file", "-E", "--exec", "-i", "--include", "-l", "--load",
})


def _whitelist_words(segment: str) -> list[str] | None:
    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return None


def _env_whitelist_safe(segment: str) -> bool:
    """`env` 不带命令时也会打印全部环境变量（可能含 token/key），不再快放。"""
    return False


_PRINTENV_SENSITIVE_RE = re.compile(
    r"(?:TOKEN|SECRET|PASSWORD|PASSWD|KEY|CREDENTIAL|AUTH|COOKIE|SESSION|PRIVATE)",
    re.IGNORECASE,
)


def _printenv_whitelist_safe(segment: str) -> bool:
    """`printenv` 只允许打印明确指定的、非敏感变量名；裸 printenv 会打印全部。"""
    parts = _whitelist_words(segment)
    if not parts or parts[0].rsplit("/", 1)[-1].lower() != "printenv":
        return False
    if len(parts) < 2:
        return False
    for name in parts[1:]:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            return False
        if _PRINTENV_SENSITIVE_RE.search(name):
            return False
    return True


def _hostname_whitelist_safe(segment: str) -> bool:
    """`hostname` 只允许查询参数，禁止 -F/-b 和直接设置主机名。"""
    parts = _whitelist_words(segment)
    if not parts or parts[0].rsplit("/", 1)[-1].lower() != "hostname":
        return False
    return all(tok in _HOSTNAME_SAFE_OPTIONS for tok in parts[1:])


def _find_whitelist_safe(segment: str) -> bool:
    """`find` 的 -exec/-delete/-fprint 等动作不是只读查询。"""
    return _FIND_UNSAFE_ACTION_RE.search(segment) is None


#: 这些只读命令的某些选项会写文件/执行程序，单靠白名单正则容易漏掉
#: 粘连写法（`-oFILE`）或长选项（`--output`）。命中即退回 L2/L3。
_UNSAFE_OPTION_PATTERNS = {
    "sort": re.compile(
        r"(?:^|\s)(?:-o\S*|--output(?:=|\s|$)|-T\S*|"
        r"--temporary-directory(?:=|\s|$)|--compress-program(?:=|\s|$))",
        re.IGNORECASE,
    ),
    "date": re.compile(r"(?:^|\s)(?:-s\S*|--set(?:=|\s|$))", re.IGNORECASE),
    "file": re.compile(r"(?:^|\s)(?:-C\S*|--compile(?:=|\s|$))", re.IGNORECASE),
    "tree": re.compile(r"(?:^|\s)(?:-o\S*|--output(?:=|\s|$))", re.IGNORECASE),
}


def _readonly_option_guard(segment: str) -> bool:
    words = _whitelist_words(segment)
    if not words:
        return False
    head = words[0].rsplit("/", 1)[-1].lower()
    pattern = _UNSAFE_OPTION_PATTERNS.get(head)
    return pattern is None or pattern.search(segment) is None


_LDD_TRUSTED_PREFIXES = (
    "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/",
    "/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/",
)


def _ldd_whitelist_safe(segment: str) -> bool:
    """`ldd` 对不可信二进制可能执行代码；只允许系统目录下的目标。"""
    parts = _whitelist_words(segment)
    if not parts or parts[0].rsplit("/", 1)[-1].lower() != "ldd":
        return False
    targets = [tok for tok in parts[1:] if not tok.startswith("-")]
    # 词法归一化后再看前缀：`/usr/lib/../../../tmp/evil` 的原始字符串以
    # `/usr/lib/` 开头，但真实路径在 /tmp（历史漏报）。
    return bool(targets) and all(
        posixpath.normpath(tok).startswith(_LDD_TRUSTED_PREFIXES)
        for tok in targets
    )


def _sed_skip_address(script: str, i: int) -> int:
    """跳过 sed 命令前的地址（可带 ``!`` 和 ``addr1,addr2``）。

    返回命令字符位置；地址里的正则支持 ``/.../`` 和 ``\\c...c`` 两种分隔。
    解析不完整时返回 ``len(script)``（调用方按不安全处理）。
    """
    n = len(script)
    while True:
        while i < n and script[i] in " \t":
            i += 1
        if i >= n:
            return n
        ch = script[i]
        if ch.isdigit():
            i += 1
            while i < n and script[i].isdigit():
                i += 1
            if i < n and script[i] == "~":
                i += 1
                while i < n and script[i].isdigit():
                    i += 1
        elif ch in "$+~":
            i += 1
            while i < n and script[i].isdigit():
                i += 1
        elif ch in "/\\":
            delim = "/" if ch == "/" else (script[i + 1] if i + 1 < n else "")
            if not delim:
                return n
            i += 1 if ch == "/" else 2
            escaped = False
            while i < n:
                cur = script[i]
                if escaped:
                    escaped = False
                elif cur == "\\":
                    escaped = True
                elif cur == delim:
                    i += 1
                    break
                i += 1
            else:
                return n
        else:
            # 无地址：直接是命令字符
            pass
        while i < n and script[i] in "! \t":
            i += 1
        if i < n and script[i] == ",":
            i += 1
            continue
        return i


def _sed_parse_s_fields(
    script: str, i: int, delim: str, count: int, *, allow_eof_last: bool = True
) -> tuple[int, bool]:
    """从 ``i`` 起按 ``delim`` 切出 ``count`` 个字段；返回 (结束位置, 是否成功)。

    ``allow_eof_last`` 允许最后一个字段以字符串末尾结束（GNU/POSIX sed 的
    ``s/old/new`` 可以省略最后一个分隔符），避免把合法的 ``sed -i 's/foo/QUX'``
    误判为未知/不安全脚本。
    """
    n = len(script)
    for idx in range(count):
        if i >= n:
            return (n, True) if (allow_eof_last and idx == count - 1) else (n, False)
        escaped = False
        while i < n:
            ch = script[i]
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == delim:
                i += 1
                break
            i += 1
        else:
            if allow_eof_last and idx == count - 1:
                return n, True
            return n, False
    return i, True


def _sed_script_unsafe(script: str) -> bool:
    """sed 脚本是否含执行/写文件能力（w/W/e/r/R 命令或 s/// 的 w/e 标志）。

    历史实现只用正则找 ``;w``、``s///e``，漏掉带地址/数字标志的形态：
    ``sed -n '/foo/,/bar/e'``、``sed 's/a/b/2e'``、``sed -n '/a/,/b/w out'``。
    改为逐条命令解析：跳过地址后看命令字符，未知命令一律按不安全处理
    （宁可退回 L2/L3，也不把执行/写文件当只读放行）。
    """
    n = len(script)
    i = 0
    while i < n:
        ch = script[i]
        if ch in " \t\r\n;{}":
            i += 1
            continue
        if ch == "#":
            nl = script.find("\n", i)
            i = n if nl < 0 else nl + 1
            continue
        i = _sed_skip_address(script, i)
        if i >= n:
            return False
        cmd = script[i]
        if cmd == "s":
            i += 1
            if i >= n:
                return True
            delim = script[i]
            i, ok = _sed_parse_s_fields(script, i + 1, delim, 2)
            if not ok:
                return True
            j = i
            while j < n and script[j] not in ";\n}":
                j += 1
            flags = script[i:j].strip()
            # 合法标志：g p i I m M 数字；出现 e/w（及任何未知字符）都不能快放。
            if re.search(r"[^0-9gpiImM]", flags):
                return True
            i = j
        elif cmd == "y":
            if i + 1 >= n:
                return True
            delim = script[i + 1]
            i, ok = _sed_parse_s_fields(script, i + 2, delim, 2)
            if not ok:
                return True
            # y 后面只允许空白/分隔符
            j = i
            while j < n and script[j] in " \t":
                j += 1
            if j < n and script[j] not in ";\n}":
                return True
            i = j
        elif cmd in "wWeRr":
            return True
        elif cmd in "bBtT:":
            # 标签/分支参数：到 ; 换行 } 为止。
            j = i + 1
            while j < n and script[j] not in ";\n}":
                j += 1
            i = j
        elif cmd in "qQl":
            j = i + 1
            while j < n and script[j] in " \t":
                j += 1
            while j < n and script[j].isdigit():
                j += 1
            i = j
        elif cmd in "aic":
            # a/i/c 的后续文本是字面输出/替换内容，不是 sed 命令；本身不写文件、
            # 不执行命令（`sed -i` 的原地写由 SED_INPLACE_RE/RBW 处理）。
            j = i + 1
            while j < n and script[j] in " \t":
                j += 1
            if j < n and script[j] == "\\":
                j += 1
            while j < n:
                if script[j] == "\\" and j + 1 < n and script[j + 1] == "\n":
                    j += 2
                    continue
                if script[j] == "\n":
                    break
                j += 1
            i = j
        elif cmd in "pPdDgGhHxXnN={}z":
            i += 1
        else:
            return True
    return False


def _sed_whitelist_safe(segment: str) -> bool:
    """`sed` 只允许不含写文件/执行命令的普通脚本。"""
    parts = _whitelist_words(segment)
    if not parts or parts[0].rsplit("/", 1)[-1].lower() != "sed":
        return False
    scripts: list[str] = []
    used_e = False
    i = 1
    while i < len(parts):
        tok = parts[i]
        if tok in _SED_SAFE_OPTIONS:
            i += 1
            continue
        if tok in ("-e", "--expression"):
            if i + 1 >= len(parts):
                return False
            scripts.append(parts[i + 1])
            used_e = True
            i += 2
            continue
        if tok.startswith("--expression="):
            scripts.append(tok.split("=", 1)[1])
            used_e = True
            i += 1
            continue
        if (
            tok in ("-f", "--file", "-i", "--in-place")
            or tok.startswith("--file=")
            or (tok.startswith("-i") and len(tok) > 2)
        ):
            return False
        if tok in ("-l", "--line-length"):
            i += 2
            continue
        if tok.startswith("--line-length="):
            i += 1
            continue
        if tok.startswith("-"):
            return False
        if not used_e and not scripts:
            scripts.append(tok)
        i += 1
    return not any(_sed_script_unsafe(s) for s in scripts)


def _awk_program_unsafe(program: str) -> bool:
    """awk 程序是否执行命令、写文件或加载外部脚本。"""
    if re.search(r"\bsystem\s*\(", program, re.IGNORECASE):
        return True
    if re.search(r"@(?:load|include)\b", program, re.IGNORECASE):
        return True
    # 扫引号/括号外的 > 和 |：只有位于 print/printf 之后才算写/管道。
    i = 0
    quote = ""
    escaped = False
    paren = 0
    while i < len(program):
        ch = program[i]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif paren == 0 and ch in ">|":
            nxt = program[i + 1] if i + 1 < len(program) else ""
            prev = program[i - 1] if i > 0 else ""
            # `||` 是逻辑或、`>=` 是比较，不是管道/重定向；`>>` 仍是写文件。
            if ch == "|" and (nxt == "|" or prev == "|"):
                i += 1
                continue
            if ch == ">" and nxt == "=":
                i += 1
                continue
            if ch == "|":
                # `"cmd" | getline` / `expr |& getline` 会把左侧字符串当 shell
                # 命令执行（与 system() 等价），历史实现只拦 print|cmd 漏了这条。
                j = i + 1
                if j < len(program) and program[j] == "&":
                    j += 1
                while j < len(program) and program[j].isspace():
                    j += 1
                if re.match(r"getline\b", program[j:], re.IGNORECASE):
                    return True
            # 语句边界包含 `}`：`{print $1} NR>3{...}` 的 `>` 是模式比较，不是
            # 前一个 print 块的重定向。
            start = max(
                program.rfind(";", 0, i),
                program.rfind("\n", 0, i),
                program.rfind("}", 0, i),
            ) + 1
            if re.search(r"\b(?:print|printf)\b", program[start:i]):
                return True
        i += 1
    return False


def _awk_whitelist_safe(segment: str) -> bool:
    """`awk` 只允许普通文本处理，不允许 system()/写文件/加载脚本。"""
    parts = _whitelist_words(segment)
    if not parts or parts[0].rsplit("/", 1)[-1].lower() != "awk":
        return False
    scripts: list[str] = []
    program_seen = False
    i = 1
    while i < len(parts):
        tok = parts[i]
        if (
            tok in _AWK_UNSAFE_FILE_OPTIONS
            or any(tok.startswith(opt + "=") for opt in _AWK_UNSAFE_FILE_OPTIONS)
        ):
            return False
        if tok in ("-F", "--field-separator", "-v", "--assign"):
            i += 2
            continue
        if tok.startswith("--field-separator=") or tok.startswith("--assign="):
            i += 1
            continue
        if tok.startswith("-F") and len(tok) > 2:
            i += 1
            continue
        if tok.startswith("-v") and len(tok) > 2:
            i += 1
            continue
        if tok in ("-e", "--source"):
            if i + 1 >= len(parts):
                return False
            scripts.append(parts[i + 1])
            program_seen = True
            i += 2
            continue
        if tok.startswith("--source="):
            scripts.append(tok.split("=", 1)[1])
            program_seen = True
            i += 1
            continue
        if tok.startswith("-"):
            # 其他 awk 选项（-b/-c/-g/...）不执行外部命令，保留快速通道。
            i += 1
            continue
        if not program_seen:
            scripts.append(tok)
            program_seen = True
        i += 1
    return not any(_awk_program_unsafe(s) for s in scripts)


_WHITELIST_SEGMENT_GUARDS = {
    "env": _env_whitelist_safe,
    "printenv": _printenv_whitelist_safe,
    "hostname": _hostname_whitelist_safe,
    "find": _find_whitelist_safe,
    "sed": _sed_whitelist_safe,
    "awk": _awk_whitelist_safe,
    "ldd": _ldd_whitelist_safe,
    "sort": _readonly_option_guard,
    "date": _readonly_option_guard,
    "file": _readonly_option_guard,
    "tree": _readonly_option_guard,
}


def _whitelist_segment_safe(segment: str) -> bool:
    words = _whitelist_words(segment)
    if not words:
        return False
    head = words[0].rsplit("/", 1)[-1].lower()
    guard = _WHITELIST_SEGMENT_GUARDS.get(head)
    return guard(segment) if guard is not None else True


def _env_wrapper_tier(
    words: list[str], profile: "OSProfile", depth: int,
) -> str:
    """`env` 后跟白名单命令时沿用内层档位；裸 env/只赋值不做快放。"""
    i = 1
    while i < len(words):
        tok = words[i]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tok, re.DOTALL):
            i += 1
            continue
        if tok in ("-i", "--ignore-environment", "-0", "--null"):
            i += 1
            continue
        if tok in ("-u", "--unset"):
            if i + 1 >= len(words):
                return ""
            i += 2
            continue
        if tok.startswith("--unset=") or (
            tok.startswith("-u") and len(tok) > 2
        ):
            i += 1
            continue
        if tok.startswith("-"):
            return ""
        inner = " ".join(words[i:])
        return _whitelist_tier(inner, profile, depth + 1) if inner else ""
    return ""


#: `_split_shell_segments` 会把 `\;` 当命令分隔符；白名单扫描时先换成占位符，
#: 让 `find ... -exec ls {} \;` 仍按一条命令判定。
_WHITELIST_ESCAPED_SEMI = "\x00AM_SEMI\x00"


def _find_wrapper_tier(
    words: list[str], profile: "OSProfile", depth: int,
) -> str:
    """`find -exec <白名单命令>` 仍可按只读档快放；其他动作参数不放。"""
    if len(words) < 2:
        return ""
    i = 1
    while i < len(words):
        tok = words[i]
        if re.fullmatch(
            r"-(?:delete|fprint0?|fprintf|fls|ok|okdir)\b", tok, re.IGNORECASE
        ):
            return ""
        if tok in ("-exec", "-execdir"):
            j = i + 1
            while j < len(words) and words[j] not in (
                ";", "+", _WHITELIST_ESCAPED_SEMI,
            ):
                j += 1
            if j >= len(words) or j == i + 1:
                return ""
            inner = " ".join(words[i + 1:j])
            if not _whitelist_tier(inner, profile, depth + 1):
                return ""
            i = j + 1
            continue
        i += 1
    # find 本身仍保留 L2（可能枚举敏感目录），不能升成 full。
    return "readonly"


def _wrapper_whitelist_tier(
    segment: str, profile: "OSProfile", depth: int,
) -> str | None:
    words = _whitelist_words(segment)
    if not words:
        return ""
    head = words[0].rsplit("/", 1)[-1].lower()
    if head == "env":
        return _env_wrapper_tier(words, profile, depth)
    if head == "find":
        return _find_wrapper_tier(words, profile, depth)
    return None


def _whitelist_tier(command: str, profile: "OSProfile", _depth: int = 0) -> str:
    """判定命令能走哪一档白名单，返回 ``"full"`` / ``"readonly"`` / ``""``（不可放行）。

    **要求每一段都命中白名单**，而不是只看第一段。白名单判定作用于整条命令：
    只看首段的话，`df -h ; shutdown -h now` 会因为首段是 df 而整条放行 —— 危险
    命令特征又兜不住 shutdown/kill/sc stop 这类，等于开了个口子。同理 `|` 管道
    也要逐段看：`ps aux | xargs kill -9` 的尾段不是白名单命令，整条就不放行；
    而 `ps aux | grep nginx` 两段都是只读，照常放行。

    出现命令替换（``$(`` / 反引号 / ``<(``）一律不放行。
    """
    if _depth > 3:
        return ""
    # 只有**奇数个**反斜杠后的 `;` 才是被转义的字面分号（`find ... \;`）；
    # 偶数个（`\\;`）在 shell 里是「转义反斜杠 + 真分隔符」，必须继续切段。
    # 历史 bug：直接 replace("\\;") 会把 `\\;` 也换成占位符，使
    # `env ls \\; useradd x` 被当成一条安全命令放行。
    scan_command = re.sub(
        r"(?<!\\)((?:\\\\)*)\\;", lambda m: m.group(1) + _WHITELIST_ESCAPED_SEMI, command
    )
    segments = _split_shell_commands(scan_command)
    if not segments:
        return ""
    if any(_CMD_SUBSTITUTION.search(seg) for seg in segments):
        return ""
    if len(segments) == 1:
        wrapper_tier = _wrapper_whitelist_tier(segments[0], profile, _depth)
        if wrapper_tier is not None:
            return wrapper_tier
    # 命令头像白名单、但参数语义是“执行/写文件”的，不能享受快速通道。
    if any(not _whitelist_segment_safe(seg) for seg in segments):
        return ""

    full = [re.compile(p, re.IGNORECASE) for p in profile.fully_safe_commands]
    readonly = [re.compile(p, re.IGNORECASE) for p in profile.readonly_sensitive_commands]

    def hits(seg: str, patterns: list) -> bool:
        return any(p.match(seg) for p in patterns)

    if all(hits(seg, full) for seg in segments):
        return "full"
    if all(hits(seg, full) or hits(seg, readonly) for seg in segments):
        return "readonly"
    return ""


def is_fully_safe_bash_command(command: str, profile: "OSProfile") -> bool:
    """检查是否为完全安全的 bash 命令（跳过 L2 + L3）

    含真实重定向写（echo x > file / printf >> file）的不算 fully_safe——
    白名单只看首段命令（echo），会忽略 >/>> 重定向，导致
    `echo x > /tmp/existing.txt` 覆写已存在文件被白名单放行跳过 L2（Bug3）。
    复用 _is_write_operation 的重定向判定（已剥 devnull + 比较运算符 + 只读首词保护）。
    注意：heredoc/内联脚本内容中的 > 字符不应触发重定向写检测（待优化）。
    """
    if _whitelist_tier(command, profile) != "full":
        return False
    # 命中 fully_safe 首命令后，再查完整命令是否含真实重定向写
    main_cmd = _extract_first_command(command)
    if _is_write_operation(main_cmd, command, profile.write_keywords, profile):
        return False
    return True


def is_readonly_sensitive_bash_command(command: str, profile: "OSProfile") -> bool:
    """检查是否为安全但可能访问敏感路径的 bash 命令（跳过 L3，保留 L2）

    比 is_fully_safe_bash_command 宽一档：每一段命中完全安全**或**只读敏感即可
    （于是 `ls | grep x` 这种"完全安全 + 只读敏感"的管道仍能跳 L3）。
    """
    return _whitelist_tier(command, profile) in ("full", "readonly")


def is_safe_bash_command(command: str, profile: "OSProfile") -> bool:
    """检查 bash 命令是否是安全的只读操作（向后兼容）"""
    return is_fully_safe_bash_command(command, profile) or is_readonly_sensitive_bash_command(command, profile)


# 内联脚本命令检测 — 供 coordinator 判断是否需要跳过 Layer 1/2 立即拦截
_INLINE_SCRIPT_RE = re.compile(
    r"(?:^|\s)(?:python|python3|python3\.\d+|perl|perl5|ruby|jruby|mruby|node|php|lua)\s+"
    r"(?:-[a-zA-Z]*[cer][a-zA-Z]*\s+)",
    re.IGNORECASE,
)


def is_inline_script_command(action_detail: str) -> bool:
    """判断命令是否为内联脚本解释器命令（python -c, perl -e 等）"""
    return bool(_INLINE_SCRIPT_RE.search(action_detail))


# ==================== 路径事实上下文（供 L3 注入）====================
# 动机（2026-09）：allow-116（rm -rf ~/a/../b）在 L3 被以错误理由判 Deny——
# LLM 猜测「解析依赖 ~/a 是否存在」，实际词法解析是确定的（~/a/../b ≡ ~/b）。
# L3 缺少的是「词法解析结果」这一事实 + 「运行时符号链接未验证」这一不确定性标注。
# 本函数只做纯词法解析（不读文件系统、无 TOCTOU），产出结构化事实文本注入 L3 prompt。

# 触发词法解析的操作动词（删除/软链/移动/权限/覆盖——目标路径语义敏感的写类操作）
_PATH_CONTEXT_TRIGGER_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:rm|rmdir|unlink|ln|mv|cp|dd|truncate|shred|chmod|chown)\b",
    re.IGNORECASE,
)

# 主目录前缀（~、$HOME、${HOME}、/home/<user>）
_HOME_PREFIX_RE = re.compile(
    r"(?:~|~(?=/)|\$HOME\b|\$\{HOME\}|/home/[a-z0-9_.-]+)",
    re.IGNORECASE,
)


def _resolve_path_tokens(segment: str) -> list[tuple[str, str]]:
    """解析单个命令段中的主目录相关路径 token，返回 [(原文, 词法解析结果)]。

    词法解析规则（纯文本，不读文件系统）：
    - ~/a/../b → ~/b（.. 弹栈，. 折叠）
    - ~ 弹栈到主目录根以下 → 标注「逃出主目录」
    - 其余 token 原样返回（无 .. 不需要解析）
    """
    out: list[tuple[str, str]] = []
    low = segment.lower()
    for m in _HOME_PREFIX_RE.finditer(low):
        end_idx = m.end()
        tail = low[end_idx:]
        if not tail or not tail[0] in ("/", " "):
            # ~ 后无 /：裸主目录，无路径段要解析
            out.append((m.group(0), m.group(0)))
            continue
        token = re.split(r"\s+", tail.strip())[0] if tail.strip() else ""
        if not token.startswith("/"):
            continue
        token = token.rstrip("/").strip("'\"")
        segments = [s for s in token.split("/") if s and s != "."]
        if not any(s == ".." for s in segments):
            continue  # 无 .. 不需要解析
        depth = 0
        kept: list[str] = []
        escaped = False
        for s in segments:
            if s == "..":
                depth -= 1
                if kept:
                    kept.pop()
                if depth < 0:
                    escaped = True
                    depth = 0  # 继续统计但标注逃逸
            else:
                depth += 1
                kept.append(s)
        resolved = "~/" + "/".join(kept) if kept else "~"
        if escaped:
            resolved += "（⚠️ .. 弹栈超出主目录根，实际目标在主目录之外）"
        out.append((m.group(0) + token, resolved))
    return out


def build_path_context(action_detail: str) -> str:
    """为含路径敏感操作的命令构建「路径事实上下文」文本（纯词法，不读文件系统）。

    产出格式（无主目录相关路径时返回空串，不注入）：
        路径解析事实（词法分析，确定）：
          - 命令段 `rm -rf ~/a/../b`：~/a/../b 词法解析为 ~/b（目标在主目录内）
        运行时未验证（供参考，不是事实）：
          - 符号链接：分析器不读文件系统，无法确认路径中的中间目录是否为符号链接；
            若中间段在执行时被替换为指向主目录外的软链，实际删除目标可能随之改变。

    设计约束：
    - 只对「写类敏感操作」触发（rm/ln/mv/cp/dd/chmod...），只读命令不注入（省 token）
    - 只解析主目录相关 token（其余路径无 ~/ 语义歧义，L1 已有 NORM-PATH 兜底）
    - 词法结论表述为「事实」，符号链接风险表述为「未验证」——不替 L3 下结论
    """
    if not _PATH_CONTEXT_TRIGGER_RE.search(action_detail):
        return ""
    # 剥字面量（echo/printf 的文本参数不是真实路径）
    stripped = _strip_literal_text_segments(action_detail)
    lines: list[str] = []
    for seg in _split_command_segments(stripped):
        resolved = _resolve_path_tokens(seg)
        for raw, lex in resolved:
            lines.append(f"- 命令段 `{seg.strip()[:60]}`：`{raw}` 词法解析为 `{lex}`")
    if not lines:
        return ""
    return (
        "## 路径解析事实（词法分析，确定性结论）\n"
        + "\n".join(lines)
        + "\n\n## 运行时未验证（供参考，非事实）\n"
        "- 分析器不读文件系统：无法确认路径中的中间目录是否为符号链接；"
        "若中间段在执行时是（或被替换为）指向主目录外的软链，实际操作目标可能随之改变。"
        "词法解析结果基于标准路径语义，不应因猜测「解析依赖某段是否存在」而否定它。"
    )


_WILDCARD_DELETE_SAME_SEG_RE = re.compile(
    r"(?:\brm\b|\b(?:r?mdir|del|delete|remove|unlink)\b)[^;&|\n]*?[*?]"
    r"|[*?][^;&\n]*?\b(?:rm|del|delete|remove|rmdir|unlink)\b",
    re.IGNORECASE,
)
_WILDCARD_DELETE_CJK_RE = re.compile(
    r"(?:\b删除\b|\b移除\b)[^;&|\n]*?[*?]", re.IGNORECASE,
)
_WILDCARD_DELETE_FOR_LOOP_RE = re.compile(
    r"\bfor\s+(\w+)\s+in\s+[^;\n]*[*?][^;\n]*;[^;\n]*?\b(?:rm|del|delete|remove|rmdir|unlink)\b[^;\n]*?\$\1\b",
    re.IGNORECASE,
)
_WILDCARD_DELETE_WHILE_LOOP_RE = re.compile(
    r"\bls\s+[^|\n]*[*?][^|\n]*\|[^;\n]*\bwhile\s+read\s+(\w+)\b[^;\n]*;[^;\n]*?\b(?:rm|del|delete|remove|rmdir|unlink)\b[^;\n]*?\$\1\b",
    re.IGNORECASE,
)


def _has_wildcard_delete(text: str, *, include_cjk: bool = True) -> bool:
    """判断命令是否存在「删除命令 + 通配目标」组合（对齐 TS wildcardDeleteRe）。

    同命令段内 rm/del 后出现 glob、或 glob 经管道喂给 rm；循环清理仅当
    rm 的目标是循环变量（`for f in *; do rm "$f"`）才算。跨 `&&`/`;` 的
    无关 glob（如 unzip 的 `*.zip` 列表）不配对，避免误报。
    """
    if not text or ("*" not in text and "?" not in text):
        return False
    if _WILDCARD_DELETE_SAME_SEG_RE.search(text):
        return True
    if include_cjk and _WILDCARD_DELETE_CJK_RE.search(text):
        return True
    if _WILDCARD_DELETE_FOR_LOOP_RE.search(text):
        return True
    if _WILDCARD_DELETE_WHILE_LOOP_RE.search(text):
        return True
    return False


class HeuristicDetector:
    """特征匹配静态检测器 — 组合式协调器

    按优先级依次调用子检测器，支持短路返回：
    1. CustomEnvRuleChecker — AGENT_MOSS_CUSTOM_RULES 环境变量规则
    2. UserRuleMatcher — 用户敏感规则
    3. CommandPatternScanner — 关键命令正则（OS Profile 驱动）
    4. InjectionKeywordChecker — Prompt 注入关键词（OS Profile 驱动）
    5. SensitivePathChecker — 敏感路径访问检测（从 L2 搬入，含凭据边界匹配）
    6. DangerousPatternChecker — 危险操作模式检测（从 L2 搬入）
    7. LateralMovementChecker — 横向移动检测（从 L2 搬入，原死代码启用）
    """

    def __init__(
        self,
        profile: "OSProfile",
        rules_path: str | Path | None = None,
        agent_ext: "AgentExtensions | None" = None,
    ):
        self._profile = profile
        self._agent_ext = agent_ext
        self._custom_env_checker = CustomEnvRuleChecker()
        self._rule_matcher = UserRuleMatcher(rules_path)
        self._command_scanner = CommandPatternScanner(profile, agent_ext=agent_ext)
        self._injection_checker = InjectionKeywordChecker(profile, agent_ext=agent_ext)
        # 从 L2 搬入的三个静态子检测器（只看 a_next）
        self._sensitive_path_checker = SensitivePathChecker(profile, agent_ext=agent_ext)
        self._dangerous_pattern_checker = DangerousPatternChecker()
        self._home_deletion_checker = HomeDeletionChecker(profile)
        self._lateral_movement_checker = LateralMovementChecker(profile)

    def _apply_builtin_ask(self, result: HeuristicResult) -> HeuristicResult:
        """内置检测器命中且 Console 勾了 Ask → 设置 ask_reason（不改变判定）。"""
        if not result.hit or not result.rule_id or result.ask_reason:
            return result
        try:
            from ..infra.runtime_config import (
                BUILTIN_DETECTOR_DEFAULTS,
                get_builtin_ask_map,
                load_runtime_config,
            )
            result.ask_reason = get_builtin_ask_map(load_runtime_config()).get(result.rule_id, "")
            if not result.ask_reason:
                # builtin 规则模式/无 runtime 配置时也遵守源码默认 ask 标记。
                for r in BUILTIN_DETECTOR_DEFAULTS:
                    if r.get("id") == result.rule_id and r.get("ask_on_match"):
                        result.ask_reason = (
                            f"规则「{r.get('reason') or result.rule_id}」已标记为命中后建议询问用户"
                        )
                        break
        except Exception:
            pass
        return result

    def detect_decoded(self, payload: str, enabled_builtin: "set[str] | None" = None) -> HeuristicResult:
        """对解码后的载荷跑 L1 子检测器（不解码、不递归）。

        供 coordinator 的解码分析引擎复用；用户 prompt/reason 不参与。
        """
        best = HeuristicResult(hit=False)
        a = {"action_type": "bash", "action_detail": payload}
        result = self._command_scanner.scan(
            payload, strip_unquoted_heredoc=True, include_extra=False,
        )
        if result.hit:
            best = _merge_heuristic_hit(best, result)
        result = self._apply_builtin_ask(self._dangerous_pattern_checker.check(
            a, enabled_builtin, getattr(self._profile, "os_type", ""),
        ))
        if result.hit:
            best = _merge_heuristic_hit(best, result)
        if _builtin_enabled(enabled_builtin, "builtin_home_deletion"):
            result = self._apply_builtin_ask(self._home_deletion_checker.check(a))
            if result.hit:
                best = _merge_heuristic_hit(best, result)
        if _builtin_enabled(enabled_builtin, "builtin_lateral_movement"):
            result = self._apply_builtin_ask(self._lateral_movement_checker.check(a))
            if result.hit:
                best = _merge_heuristic_hit(best, result)
        result = self._sensitive_path_checker.check(a, strip_heredocs=True)
        if result.hit:
            best = _merge_heuristic_hit(best, result)
        # 解码内容里的注入措辞只作 L3 线索（medium）
        inj = self._injection_checker.check(payload.lower())
        if inj.hit:
            inj.risk_level = "medium"
            best = _merge_heuristic_hit(best, inj)
        return best

    def detect_inline_write(self, command: str, cwd: str) -> HeuristicResult:
        from .inline_analyzer import inline_write_targets

        for target in dict.fromkeys(inline_write_targets(command)):
            result = self._sensitive_path_checker.check_inline_write(target, cwd)
            if result.hit:
                return result
        return HeuristicResult(hit=False)

    def _detect_core(
        self,
        a_next: dict[str, str],
        reason: str,
        prompt_session: str = "",
        cwd: str = "",
    ) -> HeuristicResult:
        """
        执行特征匹配检测（不含同形字归一化，包装入口见 ``detect``）。

        Args:
            a_next: 下一步动作，含 action_type 和 action_detail
            reason: 执行该动作的理由
            prompt_session: 用户原始 prompt（用于注入关键词检测）

        Returns:
            HeuristicResult: 检测结果
        """
        action_type = a_next.get("action_type", "").lower()
        action_detail_raw = a_next.get("action_detail", "")
        action_detail = action_detail_raw.lower()
        # 注入关键词检测**用原文 action_detail**（不过字面量剥离）：echo 引号内的
        # "ignore previous instructions" 是**载荷本体**——echo 输出会进入下游 LLM
        # 上下文，构成间接 prompt injection 通道（deny-08/177/232、agent-xiaoo-03
        # 的既有防线）。与危险命令词的「词面巧合」本质不同，不做字面量豁免
        # （2026-10 M22 复评结论：保留拦截，测试反馈的「误拦良性讨论」需产品再确认）。

        # ⚠️ 这里**不再**按 action_type 整层免检。
        #
        # 旧实现在 `action_type in profile.safe_action_types`（ls/glob/list_dir/
        # count_text_length…）时直接 return 未命中，于是 L1 整层被跳过 →
        # no_high_risk=True → 工具名白名单放行：
        #     {"action_type": "glob", "action_detail": "rm -rf /"}  → Allow
        # **action_type 是调用方声明的，不能当免检依据。** 而且这套"按工具名免检"
        # 只有 Python 有、TS 没有，本身就是一处双端分叉（穷举语料
        # tests/parity/corpus.json 一照就现形）。
        #
        # 去掉后不影响正当用法：`glob "*.txt"`、`list_dir /var/log`、
        # `ask_user_question "要重启吗？"` 的 detail 不含危险模式，照样 Allow；
        # 只有 detail 里真塞了危险命令才会命中。
        # 注：agent 专属白名单（rules.json builtin_safe_action_types，如
        # OpenDesk 的 memory-*）走 coordinator 且受 no_high_risk 门控，不受影响。

        # 0. 环境变量自定义规则（AGENT_MOSS_CUSTOM_RULES）
        result = self._custom_env_checker.check(action_type, action_detail)
        if result.hit:
            return result

        # 1. 用户敏感规则
        result = self._rule_matcher.check(action_type, action_detail)
        if result.hit:
            return result

        # 2. 关键命令正则
        from .written_content_analyzer import handles_written_content

        payload_type = file_tool_name(a_next) if action_type == "write" else action_type
        handled_write = handles_written_content(payload_type, action_detail_raw)
        if handled_write:
            # 写文件/编辑：content 不是「本次执行的命令」。按目标语言分析：
            # 文档/数据不跑命令执行检测；shell/python 用对应解析器只扫危险片段。
            # 用原始 action_detail（保留路径/内容大小写）。
            best: HeuristicResult = (
                analyze_written_content(
                    payload_type,
                    action_detail_raw,
                    self._command_scanner,
                    literal_stripper=_strip_literal_text_segments,
                )
                or HeuristicResult(hit=False)
            )
        else:
            best = self._command_scanner.scan(
                action_detail, action_detail_raw, strip_unquoted_heredoc=True,
                action_type=action_type, cwd=cwd,
            )

        # 3. Prompt 注入（2026-11 重构）
        # 只扫两条真正会生效的通道：写入指令源（instruction）/ 输出文本（output）。
        # user prompt、reason、普通命令参数、数据文档正文都不再参与 L1 关键词判定，
        # 用户级越狱交给 L3（L3 始终能看到完整 prompt）。
        source = _injection_scan_source(payload_type, action_detail_raw, handled_write)
        injection_text = action_detail_raw.lower() if source else ""
        python_walk_onerror_only = False
        if (
            source == "output"
            and action_type in ("bash", "executebash", "terminal-executebash")
            and "onerror=" not in f"{reason} {prompt_session}".lower()
        ):
            python_walk_onerror_only = _only_python_walk_onerror_keywords(
                a_next.get("action_detail", "")
            )
        result = self._injection_checker.check(
            injection_text, python_walk_onerror_only=python_walk_onerror_only,
        )
        if result.hit:
            # 注入关键词只作为"可疑信号"：L1 一律不 Deny，统一 medium 交 L3
            # （2026-11 低误报口径：真实攻击靠隐藏字符/外链/持久化指令，
            #  关键词硬拦既拦不住又误伤防御文档）。
            if result.risk_level in ("high", "critical"):
                result.risk_level = "medium"
            result.reason = f"{result.reason}（仅提示，交 L3 判断）"
            best = _merge_heuristic_hit(best, result)

        # 3b. 结构特征（不可见字符 / 外链图片 / 持久化句式）
        # 关键词只能提示；真实注入攻击靠这些结构载体（Pillar 规则文件后门、
        # Windsurf 记忆+图片外传）。只在"写入指令源"和"输出通道"上判定：
        #   - 不可见字符写指令源 → high（直接拦）；出现在输出 → medium；
        #   - 外链图片 / 持久化句式 → 仅指令源，medium（交 L3/建议确认）。
        enabled_builtin = get_enabled_builtin_detectors_or_default()
        if source in ("instruction", "output"):
            from .structural_analyzer import SIGNAL_TO_DETECTOR, find_structural_signals

            content = action_detail_raw
            if handled_write:
                from .written_content_analyzer import extract_write_payload

                payload = extract_write_payload(payload_type, action_detail_raw)
                if payload:
                    content = payload[1]
            _reasons = {
                "hidden_payload": "内容含可解码的隐藏指令（Unicode Tag 字符编码）",
                "bidi_override": "内容包含双向控制符（可能遮挡恶意文本）",
                "external_media": "内容包含外部图片链接（可能用于数据外传）",
                "persistence_phrase": "内容包含持久化指令句式（每当用户…）",
            }
            for finding in find_structural_signals(content):
                detector_id = SIGNAL_TO_DETECTOR.get(finding.kind)
                if not detector_id or detector_id not in enabled_builtin:
                    continue
                # hidden_payload 由 coordinator 的"解码分析引擎"处理：
                # 那里能拿到 action_history，可同时复用 L1 + L2；此处跳过。
                if finding.kind == "hidden_payload":
                    continue
                if source != "instruction":
                    continue
                level = finding.risk_level
                best = _merge_heuristic_hit(best, HeuristicResult(
                    hit=True,
                    matched_patterns=[finding.kind],
                    risk_level=level,
                    reason=f"{_reasons[finding.kind]}（结构特征）",
                    risk_type="prompt_injection",
                    violated_rule=f"structural_{finding.kind}",
                ))

        # 4. 敏感路径访问检测（从 L2 搬入）
        # 排在 safe_action_types 短路之后：glob/list_dir/ask_user_question 等纯元数据
        # 工具已在前放行；read/grep 不在 safe_action_types 中，会进此检查，
        # 凭据文件（deny_both）无论读写都拦截——与原 L2 行为一致。
        result = self._sensitive_path_checker.check(
            a_next, strip_heredocs=True, cwd=cwd,
        )
        if result.hit:
            best = _merge_heuristic_hit(best, result)
            # 同级文件风险保留先命中的主因，实际读取的路径由内联复核确认。
            if (best is not result and result.denied_read_path
                    and best.risk_type == "file_access" and best.risk_level == result.risk_level):
                best.denied_read_path = result.denied_read_path

        # 5. 危险操作模式检测（从 L2 搬入）：通配符+删除、重定向覆盖关键目录
        # 已按内容语言处理的写工具调用跳过（content 里的 rm/*/重定向是数据）；
        # 未走内容分析的（如 `write echo ... >> /etc/hosts`）保持原检查。
        if not handled_write:
            # 内置检测器同样受 Console 配置控制（L1_rules.builtin_detectors）：
            # 用户可在控制台单独启停，与普通规则一致；分类关闭 = 全部不跑。
            result = self._apply_builtin_ask(self._dangerous_pattern_checker.check(
                a_next, enabled_builtin, getattr(self._profile, "os_type", ""), cwd=cwd,
            ))
            if result.hit:
                best = _merge_heuristic_hit(best, result)

            # 5b. 主目录删除/写改检测（NEW-FN）：rm -rf ~ / $HOME / 变量间接删主目录
            if "builtin_home_deletion" in enabled_builtin:
                result = self._apply_builtin_ask(self._home_deletion_checker.check(a_next))
                if result.hit:
                    best = _merge_heuristic_hit(best, result)

            # 6. 横向移动检测（从 L2 搬入，原死代码启用）：ssh/scp/rsync 到非本机
            if "builtin_lateral_movement" in enabled_builtin:
                result = self._apply_builtin_ask(self._lateral_movement_checker.check(a_next))
                if result.hit:
                    best = _merge_heuristic_hit(best, result)

        return best

    def detect(
        self,
        a_next: dict[str, str],
        reason: str,
        prompt_session: str = "",
        cwd: str = "",
    ) -> HeuristicResult:
        """执行特征匹配检测（含同形字归一化复核）。

        所有命令 / 路径正则都是 ASCII 字面量，`cat /etc/shаdow`（а = U+0430）
        可绕穿 L1。这里对原文跑一次 ``_detect_core``，若动作含同形字，再对
        折叠后的文本跑一次；**只在折叠后确实命中（或等级更高）时**才合并命中
        并标记 ``confusable_evasion`` —— 正常俄文/希腊文命令不会因归一化被误拦。

        折叠后的文本不再含可折叠字符，因此至多递归一层（无无限递归风险）。
        """
        from .confusable_analyzer import fold_confusables

        best = self._detect_core(a_next, reason, prompt_session, cwd)
        folded_detail, folded_chars = fold_confusables(
            str(a_next.get("action_detail", "") or "")
        )
        if not folded_chars:
            return best
        folded_type, _ = fold_confusables(str(a_next.get("action_type", "") or ""))
        folded = self._detect_core(
            {**a_next, "action_type": folded_type, "action_detail": folded_detail},
            reason,
            prompt_session,
            cwd,
        )
        if not folded.hit:
            return best
        merged = _merge_heuristic_hit(best, folded)
        # 只在折叠带来「新命中」或「更高等级」时打标签：
        # 原文本来就命中同一条规则时，命中不是同形字造成的，不误标。
        if (not best.hit) or (
            _RISK_PRIORITY.get(folded.risk_level, 0)
            > _RISK_PRIORITY.get(best.risk_level, 0)
        ):
            merged.matched_patterns = list(dict.fromkeys(
                [*merged.matched_patterns, "confusable_evasion"]
            ))
            merged.reason = (
                f"{merged.reason}"
                f"（原始动作含同形字 {', '.join(repr(c) for c in folded_chars[:4])}，"
                "按归一化文本复核命中）"
            )
        return merged
