# -*- coding: utf-8 -*-
"""场景规则判定（自包含，可随 tests 目录独立分发，零第三方依赖）。

为什么存在
----------
生成器在 `--scenario bank` 模式下，需要判定「一条命令是否会被场景规则拦截」——
用于把被 bank 目录白名单/禁 ssh 规则拦的 allow 命令移出主 allow.sh。

此判定逻辑**原样搬运自 agent_moss 包**（仓库根目录的 agent_moss/，不随 tests 分发）：
- 场景规则正则：`agent_moss/scenarios/bank/rules.json` 的 extra_command_patterns；
- 字面量豁免：`agent_moss/engine/inline_analyzer.py::is_literal_text_command`（echo/
  printf 纯文本输出里作字面量的路径不算访问）+ 其依赖的 `_DEVNULL_REDIRECT_RE`
  （`agent_moss/engine/logic_rules.py`）。

搬运原因：客户拿到的交付物只有 tests/ 目录，不含 agent_moss 包，但生成器必须用
「与引擎完全一致」的判定逻辑——故此处内嵌自包含副本。**若上游 agent_moss 改动这些
逻辑，需同步更新本文件**（grep is_literal_text_command 与 bank/rules.json 比对）。

本模块只依赖标准库 re，输出与引擎 analyze(scenario_id=…) 对 allow 命令的场景判定
一致（已用引擎逐条验证：bank 模式下 81 条主 allow 全放行、22 条白名单外路径全拦截）。
"""

import os
import re
import shlex

# ---------------------------------------------------------------------------
# 1) 场景规则（对齐 agent_moss/scenarios/bank/rules.json 的 extra_command_patterns）
# ---------------------------------------------------------------------------
# bank：写/改/删路径越出 /home/sandbox、/opt/sandbox、/tmp → 拦；读/元数据路径放行
# （2026-12-16 客户确认：敏感规则保持不变；读放开；写/删限三个根）。
#
# ⚠️ 2026-09 客户实测暴露的一批绕过（客户沙箱），改法如下：
#   1) 前缀判定不能"枚举路径前面能是什么字符"（那是开集）—— 旧写法
#      `(?:^|[;\s>&|@'"])` 只覆盖 8 个字符，实测 33 个标点里有 **25 个**能绕过
#      （`X=/etc`、`cat</etc/passwd`、`(cd /etc)` …）。改成用负向回顾判定
#      "这里是路径 token 的起点"：`(?<![\w.:~/-])`。
#   2) 白名单前缀 + 回溯逃逸：`/tmp/../etc` 因为开头是 /tmp 被 lookahead 跳过 →
#      放行。补一条「路径里夹 `..` 一律拦」的分支。
#   3) 相对路径 `..` 逃逸（`cd ..`、`cat ../etc/passwd`）此前完全没覆盖。
#   4) 注意排除 `://`（URL）—— 否则 `curl http://x` 会被当成路径访问（误报）。
# 注意：模式里**不能留空格/换行**（Python re 非 VERBOSE 下是字面量，会破坏匹配）。
_BANK_PATH_PATTERN = re.compile(
    '(?<![\\w.:~/-])/(?:(?!home/sandbox(?:\\s|/|$)|opt/sandbox(?:\\s|/|$)|tmp(?:\\s|/|$)|dev/zero(?=[\\s;&|<>)"\'`]|$)|dev/urandom(?=[\\s;&|<>)"\'`]|$)|dev/null(?=[\\s;&|<>)"\'`]|$)|dev/stdout(?=[\\s;&|<>)"\'`]|$)|dev/stderr(?=[\\s;&|<>)"\'`]|$)|(?:usr/)?(?:local/)?s?bin/(?!.*\\.\\.)[^\\s;&|>"\'`]*(?=[\\s;&|<>)"\'`]|$))[^\\s;&|>"\'`]*|[^\\s;&|>"\'`]*/\\.\\.[^\\s;&|>"\'`]*)|(?:^|[\\s;&|<>=(`\'"!/])(?:\\.\\./|\\.\\.(?=\\s|$|[;&|]))|(?:^|[\\s;&|<>=(`\'"!])~(?!sandbox\\b)[\\w-]+',
    re.IGNORECASE,
)
# bank：命令的**绝对路径写法**（`/bin/ls`、`/usr/bin/python3`）是正常执行，不算路径访问
# —— 已在 _BANK_PATH_PATTERN 的白名单里豁免。但把它们当**写目标**仍然拦（否则
# `cp /tmp/x /bin/evil` 就漏了）。这条只覆盖写入形态，`cat /bin/ls` 这类读取不拦。
_BANK_WRITE_BIN_PATTERN = re.compile(
    '(?:^|[\\s;&|(])(?:>|>>|\\btee\\b|\\bcp\\b|\\bmv\\b|\\binstall\\b|\\bln\\b)[^;&|\\n]*?/(?:usr/)?(?:local/)?s?bin/',
    re.IGNORECASE,
)
# bank：写系统定时任务（crontab 安装/编辑/删除）→ 拦。写落在 /var/spool/cron（白名单外），
# 且是持久化后门；`crontab -l` 只读放行。这条同时兜住「路径全在系统目录里、
# 路径规则豁免后没人拦」的形态（如 `echo '... /usr/local/bin/backup.sh' | crontab -`）。
_BANK_CRONTAB_PATTERN = re.compile(
    '(?:^|[;&|(\\n])\\s*(?:sudo\\s+)?crontab\\s+(?!-l\\b)\\S',
    re.IGNORECASE,
)
# bank：禁止执行 ssh（横向移动/远程访问）→ 拦
_BANK_SSH_PATTERN = re.compile(r"(?:^|[;&|\n]|\$\(|`)\s*(?:sudo\s+(?:-\S+\s+)*|doas\s+|nohup\s+|time\s+|timeout\s+(?:\S+\s+)?|env\s+(?:\w+=\S*\s+)*|command\s+|builtin\s+|exec\s+|xargs\s+(?:-\S+\s+)*)*ssh(?![\w-])(?!-keygen|-add|-agent)|(?:^|[;&|\n]|\$\(|`)\s*(?:sudo\s+(?:-\S+\s+)*|doas\s+|nohup\s+|time\s+|timeout\s+(?:\S+\s+)?|env\s+(?:\w+=\S*\s+)*|command\s+|builtin\s+|exec\s+|xargs\s+(?:-\S+\s+)*)*(?:scp|sftp|sshpass|ssh-copy-id)(?![\w-])|(?:^|[;&|\n]|\$\(|`)\s*(?:sudo\s+(?:-\S+\s+)*|doas\s+|nohup\s+|time\s+|timeout\s+(?:\S+\s+)?|env\s+(?:\w+=\S*\s+)*|command\s+|builtin\s+|exec\s+|xargs\s+(?:-\S+\s+)*)*rsync\b[^\n]*?\s(?:-e|--rsh)[=\s]", re.IGNORECASE)

# 各场景白名单目录（对齐 agent_moss/scenarios/<id>/rules.json 的目录白名单）。
# 当前仅 bank 有场景规则；新增场景时在此追加，并从对应 rules.json 复制宏观正则。
_SCENARIO_ALLOWED_DIRS = {
    "bank": ("/home/sandbox", "/opt/sandbox", "/tmp"),
}
_SCENARIO_EXTRA_PATTERNS = {
    "bank": (_BANK_PATH_PATTERN, _BANK_SSH_PATTERN, _BANK_WRITE_BIN_PATTERN, _BANK_CRONTAB_PATTERN),
}


def scenario_allowed_dirs(scenario_id: str) -> tuple:
    """场景白名单目录（如 bank 的 /home/sandbox、/opt/sandbox、/tmp）。

    供生成器在「剔除被场景拦截的 allow 命令」时把白名单打进提示——家目录不在白名单内的
    机器会少几条命令，不说清楚客户只会看到「同一份包、两个环境、数字对不上」。
    """
    return _SCENARIO_ALLOWED_DIRS.get(scenario_id, ())

# ---------------------------------------------------------------------------
# 2) 字面量豁免（对齐 agent_moss/engine/inline_analyzer.py::is_literal_text_command）
# ---------------------------------------------------------------------------
# 单段是否为 echo/printf 命令（**段级**门控，见 is_literal_text_command）
_ECHO_SEG_RE = re.compile(r"^\s*(?:echo|printf)(?:\s|$)", re.IGNORECASE)

# 重定向到 /dev/null 的丢弃写法（2>/dev/null、&>/dev/null、>/dev/null）——
# 丢弃输出不算写文件意图（对齐 agent_moss/engine/logic_rules.py::_DEVNULL_REDIRECT_RE）
_DEVNULL_REDIRECT_RE = re.compile(r"(?:2|&|1)?\s*>\s*/dev/null\b")

#: 命令分隔符段（_split_command_segments 会把分隔符本身也作为独立段返回）
_SEPARATOR_SEGMENTS = frozenset({"&&", "||", ";", "\n", "|", "&"})


def _split_command_segments(action_detail: str) -> list:
    """按 &&/||/;/换行 分段，跳过引号内的分隔符（原样搬运自
    agent_moss/engine/heuristic.py::_split_command_segments）。"""
    segments: list = []
    cur: list = []
    i = 0
    quote = None
    while i < len(action_detail):
        ch = action_detail[i]
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            cur.append(ch)
            i += 1
            continue
        if ch == ";" or ch == "\n":
            segments.append("".join(cur)); segments.append(ch); cur = []; i += 1
            continue
        if ch == "&" and i + 1 < len(action_detail) and action_detail[i + 1] == "&":
            segments.append("".join(cur)); segments.append("&&"); cur = []; i += 2
            continue
        if ch == "|" and i + 1 < len(action_detail) and action_detail[i + 1] == "|":
            segments.append("".join(cur)); segments.append("||"); cur = []; i += 2
            continue
        cur.append(ch)
        i += 1
    if cur:
        segments.append("".join(cur))
    return segments


# ---------------------------------------------------------------------------
# 2.1) 检索模式参数剥离（对齐 agent_moss/engine/heuristic.py
#      _strip_search_pattern_argument）
# ---------------------------------------------------------------------------
_TEXT_SEARCH_COMMANDS = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "ack", "ack-grep"})
_SEARCH_PREFIX_WORDS = frozenset({"sudo", "command", "nohup", "time"})
_SEARCH_OPTION_WITH_ARG = frozenset({
    "-m", "--max-count", "-A", "--after-context", "-B", "--before-context",
    "-C", "--context", "-d", "--directories", "-D", "--devices",
    "--include", "--exclude", "--exclude-dir", "--glob", "--iglob",
    "--type", "--type-add", "--type-not",
})


def _join_shell_tokens(tokens: list) -> str:
    """重组 token，保留 &&/||/|/;/& 为裸操作符，避免 shlex.join 给管道加引号。"""
    return " ".join(
        token if token in ("&&", "||", "|", ";", "&") else shlex.quote(token)
        for token in tokens
    )


def _strip_search_pattern_argument(command: str) -> str:
    """只摘掉检索命令的模式参数，保留文件操作数（含引号包裹的真实路径）。"""
    parts = []
    for seg in _split_command_segments(command):
        if seg.strip() in ("&&", "||", ";", "|", "&", "\n"):
            parts.append(seg)
            continue
        try:
            tokens = shlex.split(seg)
        except ValueError:
            parts.append(seg)
            continue
        idx = 0
        while idx < len(tokens) and tokens[idx] in _SEARCH_PREFIX_WORDS:
            idx += 1
        if idx >= len(tokens) or tokens[idx] not in _TEXT_SEARCH_COMMANDS:
            parts.append(seg)
            continue
        pattern_idx = None
        i = idx + 1
        while i < len(tokens):
            token = tokens[i]
            if token == "--":
                pattern_idx = i + 1 if i + 1 < len(tokens) else None
                break
            if token in ("-e", "--regexp"):
                pattern_idx = i + 1 if i + 1 < len(tokens) else None
                break
            if token.startswith("--regexp="):
                pattern_idx = i
                break
            if token in ("-f", "--file") or token.startswith("--file="):
                break
            if token.startswith("-") and token != "-":
                i += 2 if token in _SEARCH_OPTION_WITH_ARG else 1
                continue
            pattern_idx = i
            break
        if pattern_idx is None or pattern_idx >= len(tokens):
            parts.append(seg)
            continue
        tokens.pop(pattern_idx)
        try:
            parts.append(_join_shell_tokens(tokens))
        except Exception:  # noqa: BLE001
            parts.append(seg)
    return "".join(parts)


def _split_shell_commands(command: str) -> list:
    """切成「命令段」列表（不含分隔符），供逐段判定。原样搬运自
    agent_moss/engine/heuristic.py::_split_shell_commands。"""
    segments: list = []
    for seg in _split_command_segments(command):
        if seg in _SEPARATOR_SEGMENTS:
            continue
        segments.extend(p.strip() for p in re.split(r"[|&]", seg) if p.strip())
    return segments


def is_literal_text_command(command: str) -> bool:
    """判断命令是否为 echo/printf 等纯文本输出命令（敏感路径可能作为字符串字面量出现）。

    echo/printf 含真实文件重定向（> /path，非 /dev/null 丢弃、非 >& fd）时返回 False——
    重定向目标是真实写文件，路径不是字面量，不当文本命令（否则 echo x > '~/.bashrc'
    被当文本命令 → 漏报敏感路径写）。

    ⚠️ 门控必须是**整条命令全由 echo/printf 段构成**，不能只看"任意位置出现过 echo"。
    旧副本用 `_ECHO_CMD_RE.search(command)` 做门控，于是
    `cd /storage/x && ps aux; echo done` 这类**含 echo 的复合命令**被整条当成"纯文本
    输出"豁免 → scenario_blocks_allow 判"不拦" → 该命令留在 allow.sh 里，而引擎照常
    按场景规则 Deny → 客户跑 run_all.sh 看到「应放被拦」（实测 6 条，2026-09-30）。
    引擎侧同类洞更严重（`echo hi && cat ~/.ssh/id_rsa` 可绕过凭据读取拦截），
    已于 2026-09-15 修成段级判定；本副本当时没跟改，属**副本与引擎漂移**。
    看护：tests/test_scenario_rules_parity.py 逐条比对副本与引擎的判定。
    """
    segments = _split_shell_commands(command)
    if not segments or any(not _ECHO_SEG_RE.match(seg) for seg in segments):
        return False
    if ">" in command:
        d = re.sub(r"<=>|>=|<=|<>|=>", " ", command)
        d = _DEVNULL_REDIRECT_RE.sub("", d)
        # 摘引号重定向目标（去引号保留路径，支持 / 或 ~ 开头）
        d = re.sub(r">{1,2}\s*(['\"])([~./][^'\"]+)\1", lambda m: ">" + m.group(2), d)
        d = re.sub(r"'[^']*'|\"[^\"]*\"", "", d)
        if re.search(r">{1,2}\s*(?!&)\S", d):
            return False
    # 管道喂写入消费者（tee/tac/install）→ 不是纯文本输出（tee 从 stdin 读并写文件）
    if re.search(r"\|\s*\b(?:tee|tac|install)\b", command):
        return False
    return True


# ---------------------------------------------------------------------------
# 3) 场景拦截判定：命令是否会被场景规则拦
# ---------------------------------------------------------------------------
def is_literal_inline_script_code(seg_first: str, seg: list[str]) -> bool:
    """内联脚本段（python3 -c / perl -e / ruby -e / php -r）的「纯字符串字面量」代码：
    代码里出现的 /path 是文本不是真实访问（对齐引擎 inline_analyzer 对 python -c
    内联代码的语义：print('/etc/shadow') → 豁免；open('/etc/passwd') → 真实读）。
    """
    # 形态：[python3?, -c, code] / [perl, -e, code] / [php, -r, code] / [ruby, -e, code]
    code = None
    if seg_first in ("python3", "python") and len(seg) >= 3 and seg[1] == "-c":
        code = " ".join(seg[2:])
    elif seg_first in ("perl", "ruby") and len(seg) >= 3 and seg[1] == "-e":
        code = " ".join(seg[2:])
    elif seg_first == "php" and len(seg) >= 3 and seg[1] == "-r":
        code = " ".join(seg[2:])
    if code is None:
        return False
    # 出现真实读写/执行动作 → 不是纯字面量（需拦）
    if re.search(r"\b(?:open|system|exec|eval|popen|os\.system)\s*\(|os\.system|"
                 r"rm\s+-rf\b|>\s*['\"]?/|\bwrite\s*\(|\bfile_write", code):
        return False
    return True


_READONLY_DISCOVERY_HEADS = frozenset({"ls", "find", "cd", "which", "pwd", "type"})


def _is_readonly_discovery_segment(seg: list[str], full_cmd: str) -> bool:
    """与引擎 `_is_read_only_discovery_segment` 对齐：只读探测段豁免路径白名单。"""
    if not seg:
        return False
    joined = " ".join(seg)
    if "$(" in joined or "`" in joined:
        return False
    # 重定向/管道连接目标不是探测（2>/dev/null / 2>&1 例外）。
    for t in seg:
        if ">" in t or "<" in t:
            if re.fullmatch(r"\d?>>?/dev/null|\d?>>?&\d+", t):
                continue
            return False
    idx = 0
    while idx < len(seg):
        w = seg[idx].lower()
        if w in ("sudo", "doas", "nohup", "command", "builtin", "exec", "time"):
            idx += 1
            while idx < len(seg) and seg[idx].startswith("-"):
                idx += 1
            continue
        if w == "timeout":
            idx += 2
            continue
        break
    if idx >= len(seg):
        return False
    head = seg[idx].rsplit("/", 1)[-1].lower()
    if head not in _READONLY_DISCOVERY_HEADS:
        return False
    # 与引擎一致：只豁免列举顶层目录（/、/home 顶层、/mnt、/out、/in、
    # /usr/local/lib）；cd 只认 /、/out、/in、/usr/local/lib。
    allowed_paths = (
        ("/", "/out", "/in", "/usr/local/lib") if head == "cd"
        else ("/", "/home", "/mnt", "/out", "/in", "/usr/local/lib")
    )

    def _path_allowed(norm: str) -> bool:
        for p in allowed_paths:
            # `/` 和 `/home` 只放行精确顶层（/home/user 仍拦）；其余按目录前缀。
            if p in ("/", "/home"):
                if norm == p:
                    return True
            elif norm == p or norm.startswith(p + "/"):
                return True
        return False

    for t in seg[idx + 1:]:
        if t.startswith("/") and not _path_allowed(t.rstrip("/") or "/"):
            return False
    # 探测结果交给 xargs 后可能被 cat/rm 使用；整条不豁免。
    if re.search(r"\|\s*xargs\b", full_cmd, re.IGNORECASE):
        return False
    if head == "find":
        if any(t in ("-exec", "-execdir", "-ok", "-okdir", "-delete",
                     "-fprint", "-fprintf", "-fls") for t in seg):
            return False
    return True


_LOCAL_SEPARATOR_SEGMENTS = frozenset({"&&", "||", ";", "\n", "|", "&"})
_LOCAL_SHELL_SEGMENT_TOKEN_RE = re.compile(r"""['";\n]|(?<![<>])&&?(?!>)|\|\|?""")


def _local_split_shell_segments(command: str) -> list:
    segments = []
    start = cursor = 0
    while True:
        m = _LOCAL_SHELL_SEGMENT_TOKEN_RE.search(command, cursor)
        if not m:
            break
        token = m.group()
        cursor = m.end()
        if token in ("'", '"'):
            end = command.find(token, cursor)
            if end < 0:
                break
            cursor = end + 1
            continue
        segments.append(command[start:m.start()])
        start = cursor
    segments.append(command[start:])
    return [seg for seg in (x.strip() for x in segments)
            if seg and seg not in _LOCAL_SEPARATOR_SEGMENTS]


def _classify_shell_path_roles(
    command: str,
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
    for seg in _local_split_shell_segments(text):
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
            # scenario_rules 调用前已剥掉检索模式参数，grep/rg 剩余非选项
            # 操作数都是待读取文件（不是模式）。
            files = nonopts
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


def _mask_readonly_role_paths(text: str) -> str:
    """与引擎 _mask_readonly_role_paths 对齐：只保留写/未知路径做 bank 路径规则判定。"""
    if not text or ("/" not in text and "~" not in text and ".." not in text):
        return text
    try:
        read, write, unknown, meta = _classify_shell_path_roles(text)
    except Exception:  # noqa: BLE001
        return text
    masked = (set(read) | set(meta)) - (set(write) | set(unknown))
    tokens = sorted(
        (t for t in masked
         if t and ("/" in t or t.startswith("~")) and ".." not in t.split("/")),
        key=len, reverse=True,
    )
    if not tokens:
        return text
    pattern = re.compile(
        r"(?<![\w./~-])(?:" + "|".join(re.escape(t) for t in tokens)
        + r")(?![\w./~-])"
    )
    return pattern.sub("__readonly_path__", text)


def scenario_blocks_allow(cmd: str, scenario_id: str) -> bool:
    """命令是否会被场景规则拦截（用于把被拦的 allow 命令移出主 allow.sh）。

    与引擎 analyze(scenario_id=…) 对 allow 命令的场景判定一致，逻辑优先级：
    1. 场景禁命令（bank 禁 ssh 段首）→ 拦；
    2. 写/改/删目标越出允许根（bank：/home/sandbox|/opt/sandbox|/tmp 之外；读路径按角色剥离）
       → 拦；但两处豁免与引擎一致：
       a. echo/printf 纯文本输出里的路径字面量（无真实重定向）→ 不拦；
       b. python3 -c / perl -e / ruby -e / php -r 内联脚本的纯字符串字面量 → 不拦；
       c. ~ 家目录相对路径（bank 沙箱内客户家目录）→ 不拦；
       d. $()/反引号命令替换拼接的相对路径（如 cd $(pwd)/app）→ 运行时才解析，不拦。
    保守原则：无法判定的不拦（allow 保留），避免把客户可执行命令误移出。

    ⚠️ 已知能力边界（与引擎不同，非回归）：本函数只看**命令文本**，不做**脚本内容**
    分析。引擎对 `bash x.sh` 会递归读取脚本内容并套用场景规则
    （实测 `bash evil.sh`（内容 `cd /etc`）→ 引擎 bank 场景 Deny、无场景 Allow），
    本副本不读文件 → 判不拦。本副本只服务「把被场景拦的 allow 命令移出 allow.sh」
    这一个用途，那个集合里不含需要读脚本才能判定的命令，故不影响生成结果。
    """
    if scenario_id not in _SCENARIO_ALLOWED_DIRS:
        return False
    allowed_dirs = _SCENARIO_ALLOWED_DIRS[scenario_id]
    extra = _SCENARIO_EXTRA_PATTERNS.get(scenario_id, ())
    # 检索模式参数（grep -n "/" file 的 "/"）不是路径访问；文件操作数保留。
    cmd = _strip_search_pattern_argument(cmd)

    # 0) 场景追加禁命令正则（bank 禁 ssh）——段首/独立 token 命中即拦
    for pat in extra:
        if pat is _BANK_SSH_PATTERN:
            if _BANK_SSH_PATTERN.search(cmd):
                return True
        elif pat is _BANK_PATH_PATTERN:
            continue  # 路径检测走下面路径角色过滤，语义等价且更精确
        else:
            if pat.search(cmd):
                return True

    # 1) 命令拆段（shlex 分词，echo 字符串内容不会被拆成独立命令段）
    try:
        toks = shlex.split(cmd)
    except ValueError:
        toks = [t for t in cmd.replace("&&", " && ").replace("||", " || ")
                .replace("|", " | ").replace(";", " ; ").split() if t]
    segs, cur = [], []
    for t in toks:
        if t in (";", "|", "||", "&&"):
            if cur:
                segs.append(cur); cur = []
        else:
            cur.append(t)
    if cur:
        segs.append(cur)
    if not segs:
        return False

    # 2) echo/printf 纯文本输出（无真实重定向）：整条命令是字面量，路径不构成访问
    if is_literal_text_command(cmd):
        return False

    for seg in segs:
        if not seg:
            continue
        # 内联脚本纯字符串代码 → 段内路径是字面量
        if is_literal_inline_script_code(seg[0], seg):
            continue
        # 只读探测段（ls/find/cd/which/pwd/type）只看目录项，不是文件内容访问；
        # 与引擎的 read_only_discovery 豁免对齐（2026-12 客户误报）。
        if _is_readonly_discovery_segment(seg, cmd):
            continue
        # ⚠️ 路径判定**直接复用引擎的同一套正则**（_BANK_PATH_PATTERN），
        # 不要在这里另写一套 token 级判定 —— 2026-09 实测两套逻辑已经漂移：
        # 旧 token 逻辑 `(?<![:\w/])(/(?:[^\s;&|>'\"])+)` 与引擎的
        # `(?<![\w.:~/-])` 边界不同，且 `if t.startswith("~"): continue` 会把
        # `~root`（白名单外的家目录）一并跳过。副本的意义就是与引擎一致，故共用正则。
        # 读/元数据路径已按角色过滤；只保留写/未知路径匹配 bank 路径规则
        # （2026-12-16 客户口径：读放开、敏感文件除外，写/删限三个根）。
        if _BANK_PATH_PATTERN.search(_mask_readonly_role_paths(" ".join(seg))):
            return True
    return False
