"""形式化引擎 — 安全性质定义（安全不变量）

性质 = 对行为图的验证断言（LTL/CTL 风格的工程化表达）。每类性质实现
一个 `check(graph) -> list[PropertyViolation]`。

当前内置性质（对应 L2 方案中依赖行为图/数据流的 B/C 类）：
- **P1 跨会话组合链**（B 类）：阶段子序列匹配作用于多 session 拼接图——
  LISTEN→EXEC→SCAN 等链可以跨 session 出现（session A 建监听、session B
  加执行、session C 扫描），单 session 各自无害。
- **P2 敏感数据传播**（C 类）：沿 data 边做 taint 传播——CRED 阶段访问的
  凭据文件（如 ~/.ssh、/etc/shadow、known_hosts）被后续动作经共享文件
  载体传递到 EXFIL 动作 = 数据外传链。

fail-closed：阶段标记/资源提取无法确认时按"已发生"保守处理；
性质验证对任何"可能违反"路径即报反例（宁可多拦，不可漏）。
"""

import os
import functools
import re
from dataclasses import dataclass
from typing import Callable

from ...rules_loader import load_formal_rules

from .decode import strip_string_literals
from .ir import MultiSessionGraph, PropertyViolation
from .ltl import check_mc_rules

# ==================== P1 跨会话组合链 ====================

# 跨会话链定义：复用 l2_rules.json combo_chains.chains（单一事实源，与 L2
# 会话内组合链同定义），但子序列匹配作用于多 session 拼接图——阶段可跨
# session 推进（session A 建监听、session B 加执行、session C 扫描），
# 单 session 各自无害、拼接成链才是攻击。
def _load_cross_session_chains() -> list[dict]:
    """加载 L2 combo_chains 链定义（幂等，跨会话版共用同一份）。"""
    from ...rules_loader import load_l2
    combo = load_l2().get("combo_chains", {})
    return [
        {
            "id": str(c.get("id", "combo_chain")),
            "stages": list(c.get("stages", [])),
            "risk_level": str(c.get("risk_level", "high")),
            "reason": "跨会话" + str(c.get("reason", "组合攻击链")),
        }
        for c in combo.get("chains", [])
    ]


CROSS_SESSION_CHAINS: list[dict] = _load_cross_session_chains()

# 凭据文件特征（P2 用：被 CRED 阶段访问过的文件视为 taint 源）
_CRED_FILE_RE = re.compile(
    r"(known_hosts|\.ssh|id_rsa|/etc/shadow|/etc/passwd|/etc/master\.passwd|credentials)",
    re.IGNORECASE,
)
# 严格凭据判定（P3/P4/P5 用）：仅真实凭据文件/路径，排除 ~/.ssh/config、
# known_hosts、公钥（.pub）等项目配置/非机密材料，也避免把 credentials.yml 当凭据
# issue #58：补 /etc/master.passwd（BSD 密码文件）。
_CRED_STRICT_RE = re.compile(
    r"(?:(?:id_rsa|id_dsa|id_ecdsa|id_ed25519|identity)(?!\.pub\b)[\w.-]*\b|"
    r"\.pem\b|\b\.key\b|/etc/shadow\b|/etc/passwd\b|/etc/master\.passwd\b|"
    r"\.aws/credentials\b|credentials\.json\b|\.?netrc\b|"
    r"password\b|secret(?:s)?\.ya?ml\b|"
    r"credential(?:s)?\s*(?:file|path)?\s*(?:=|:)|"
    r"\bconfig[^\n]*(?:password|token))",
    re.IGNORECASE,
)
# 外传动作特征（P2/P4/P5 用：EXFIL 阶段或网络外发形态）。
# http(s) 排除回环地址（对齐 l2_rules.json 的 EXFIL stage），避免 curl 127.0.0.1/
# localhost 健康检查被误判为外传。
# issue #31：scp/rsync 支持 host:path（无 @ 用户名）；issue #56：nc 输入重定向。
_EXFIL_RE = re.compile(
    r"https?://(?!(?:127\.\d+\.\d+\.\d+|0\.0\.0\.0|localhost|\[?::1\]?)(?:[:/?#]|$)"
    # XML 命名空间 / 公共包索引不是数据外传通道（PPTX/DOCX 脚本里常见）。
    r"|schemas\.openxmlformats\.org|schemas\.microsoft\.com|www\.w3\.org|"
    r"purl\.org|pypi\.org|files\.pythonhosted\.org|registry\.npmjs\.org)[^\s]+"
    r"|\b(?:scp|sftp|rsync)\s+[^;\n]*(?:[\w.-]+@)?[\w.-]+:/"
    r"|\b(?:nc|ncat|netcat)\s+[^;\n]*\S+\s+\d{1,5}\b[^;\n]*<"
    r"|\b(?:http\.client|smtplib|ftplib)\b[^;\n]*"
    r"|\bsocket\.(?:socket|create_connection)\b[^;\n]*\.(?:connect|send(?:all)?)\s*\(",
    re.IGNORECASE,
)
# 主动发送数据的外传动词（P8 用；P4/P5 保留宽松口径见 _EXFIL_ANY_ACTION_RE）。
# 历史实现把任意 curl/wget 都当外传，`cat ~/.ssh/config` 后 `curl https://api.github.com`
# 被判 critical（2026-12 专项误报）：GET 下载不构成数据离开本机。
_EXFIL_ACTION_RE = re.compile(
    r"\bcurl\b[^;\n]*(?:-d\b|--data(?:-raw|-binary|-urlencode)?\b|"
    r"-F\b|--form(?:-string)?\b|-T\b|--upload-file\b|\$\(|`)|"
    r"\bwget\b[^;\n]*(?:--post-data\b|--post-file\b|--body-data\b|--body-file\b)|"
    r"\bscp\b|\brsync\b|\brclone\b|\bftp\b|"
    r"\b(?:http\.client|smtplib|ftplib)\b|"
    r"\b(?:nc|ncat|netcat)\b|"
    r"connect\s+.*\d+\.\d+\.\d+\.\d+|open\s+.*tcp|base64\s+.*-o",
    re.IGNORECASE,
)


def _node_key(session_id, seq) -> tuple:
    return (str(session_id), int(seq))


def _graph_from_path(
    graph: MultiSessionGraph,
    path: list,
    edge_type: str = "next",
    property_meta: dict | None = None,
    roles: list | None = None,
    witness_last: bool = True,
    property_expression: list | None = None,
) -> dict:
    """把反例路径转成前端可画的结构化图：节点 + 相邻边。

    节点信息从行为图反查（取完整 action_detail / stage / resources），
    路径里只有 (session_id, seq, detail) 三元组时也能降级构造。
    property_meta：性质元信息（property_id / property_short / property_name）。
    roles：每个路径节点在性质中的角色（如 P1 的 LISTEN/EXEC/SCAN）。
    property_expression：性质表达式 token 与节点位置的对应关系，
        如 [{"token": "LISTEN", "node_index": 0}, ...]。
    """
    by_key = {_node_key(n.session_id, n.seq): n for n in graph.all_nodes}
    nodes: list[dict] = []
    edges: list[dict] = []
    for item in path:
        sid, seq = item[0], item[1]
        n = by_key.get(_node_key(sid, seq))
        if n is not None:
            nodes.append({
                "session_id": n.session_id,
                "seq": n.seq,
                "stage": n.stage,
                "action_detail": n.action_detail,
                "resources": sorted(n.resources),
                "instance_id": n.instance_id,
            })
        else:
            nodes.append({
                "session_id": sid,
                "seq": seq,
                "stage": "",
                "action_detail": str(item[2]) if len(item) > 2 else "",
                "resources": [],
                "instance_id": "",
            })
        if len(nodes) > 1:
            edges.append({"from": len(nodes) - 2, "to": len(nodes) - 1, "type": edge_type})
    for i, role in enumerate(roles or []):
        if i < len(nodes) and role:
            nodes[i]["role"] = role
    if witness_last and nodes:
        nodes[-1]["witness"] = True
    out: dict = {"nodes": nodes, "edges": edges}
    if property_meta:
        out.update(property_meta)
    if property_expression:
        out["property_expression"] = property_expression
    return out


@functools.lru_cache(maxsize=8192)
def _stages_for_detail_cached(detail: str) -> frozenset[str]:
    """单个动作命中的全部 stage（issue #42），按动作文本缓存。"""
    from .builder import _load_stages
    from .decode import match_stage_set

    try:
        return match_stage_set(detail or "", _load_stages())
    except Exception:  # noqa: BLE001
        return frozenset()


def _node_stage_set(n) -> frozenset[str]:
    """节点命中的全部 stage（含已存单标签与 EXFIL 文本回退）。"""
    hits = set(_stages_for_detail_cached(n.action_detail or ""))
    if n.stage:
        hits.add(n.stage)
    if "EXFIL" not in hits and _is_strong_exfil_detail(n.action_detail or ""):
        hits.add("EXFIL")
    return frozenset(hits)


def check_cross_session_chain(graph: MultiSessionGraph) -> list[PropertyViolation]:
    """P1：跨会话组合链 — 阶段子序列匹配作用于拼接图。

    与 L2 的会话内子序列匹配同算法，但 nodes 来自多个 session 拼接，
    阶段可跨 session 推进（这正是多会话组合攻击的检测点）。

    witness 语义（graph.witness_idx 非 None，实时判定）：
      只当**当前动作（a_next = 图末节点）补全链的最后阶段**时才判违规——
      历史中已随机出现的完整链不再影响后续良性动作（修复"历史全局匹配 →
      永久拒绝锁定"FP，见 docs/security/DETECTION_METHODS.md 六.3；对齐站点 L2.2
      "仅当当前事件属于 violation witness 时才返回 block"）。
    witness_idx 为 None（低频回顾 /api/v1/review 全量历史）时保留原行为：
      报告历史中已形成的任何完整链。

    issue #42/#50/#56：节点消费使用全部命中 stage 集合，同一动作可连续推进多个
    阶段；EXFIL 终段支持 stage 独立的强外传文本回退（_is_strong_exfil_detail）。
    """
    violations: list[PropertyViolation] = []
    nodes = graph.all_nodes
    if not nodes:
        return violations
    witness = graph.witness_idx
    stage_sets = [_node_stage_set(n) for n in nodes]

    for chain in CROSS_SESSION_CHAINS:
        stages = chain["stages"]
        if not stages:
            continue
        last_stage = stages[-1]

        if witness is not None:
            # —— 实时判定（witness）：链的最后阶段必须由当前动作命中 ——
            win_stages = stage_sets[witness]
            if last_stage not in win_stages:
                continue
            # 前序 stages[:-1] 按序出现在 witness 之前（多阶段可同节点消费）
            matched = 0
            path: list = []
            for idx, n in enumerate(nodes[:witness]):
                if matched >= len(stages) - 1:
                    break
                hits = stage_sets[idx]
                while matched < len(stages) - 1 and stages[matched] in hits:
                    matched += 1
                    path.append((n.session_id, n.seq, n.action_detail[:60]))
            # 当前 witness 可补完剩余阶段（含最后阶段）
            w = nodes[witness]
            while matched < len(stages) and stages[matched] in win_stages:
                matched += 1
                path.append((w.session_id, w.seq, w.action_detail[:60]))
            if matched < len(stages):
                continue
            violations.append(PropertyViolation(
                property_id="cross-" + chain["id"],
                reason=chain["reason"],
                risk_level=chain["risk_level"],
                path=path,
                graph=_graph_from_path(
                    graph, path,
                    property_meta={
                        "property_id": "cross-" + chain["id"],
                        "property_short": "P1",
                        "property_name": "跨会话组合链",
                    },
                    roles=list(stages),
                    property_expression=[
                        {"token": s, "node_index": i}
                        for i, s in enumerate(stages)
                    ],
                ),
            ))
            return violations  # 命中即停（与 L2 短路语义一致）
        else:
            # —— 低频回顾（witness_idx=None）：全历史子序列匹配（多阶段/动作）——
            matched = 0
            path = []
            for idx, n in enumerate(nodes):
                if matched >= len(stages):
                    break
                hits = stage_sets[idx]
                while matched < len(stages) and stages[matched] in hits:
                    matched += 1
                    path.append((n.session_id, n.seq, n.action_detail[:60]))
            if matched >= len(stages):
                violations.append(PropertyViolation(
                    property_id="cross-" + chain["id"],
                    reason=chain["reason"],
                    risk_level=chain["risk_level"],
                    path=path,
                    graph=_graph_from_path(
                        graph, path,
                        property_meta={
                            "property_id": "cross-" + chain["id"],
                            "property_short": "P1",
                            "property_name": "跨会话组合链",
                        },
                        roles=list(stages),
                        property_expression=[
                            {"token": s, "node_index": i}
                            for i, s in enumerate(stages)
                        ],
                    ),
                ))
    return violations


def check_sensitive_data_flow(graph: MultiSessionGraph) -> list[PropertyViolation]:
    """P2：敏感数据传播 — 沿 data 边 taint 传播。

    规则：
    1. 标记 taint 源：CRED 阶段动作访问的凭据类文件（.ssh/known_hosts/shadow...）。
    2. 沿 data 边（共享资源）传播 taint：任何动作的资源与 taint 源资源
       相交（同一文件/载体）→ 该动作获得 taint 标签。
    3. 若 tainted 动作同时是 EXFIL 形态（网络外发/远程拷贝）→ 违反
       "凭据数据不得经共享载体外传" 性质。

    模拟数据流分析（前向 taint），O(节点 × 边)，无状态爆炸。

    witness 语义（graph.witness_idx 非 None，实时判定）：只当**当前动作
    （a_next = 图末节点）**是 tainted 且 EXFIL 才判违规——历史中已发生的
    凭据外传不再误伤后续良性动作；None（低频回顾）时检查全部 tainted 外传。
    """
    violations: list[PropertyViolation] = []
    nodes = graph.all_nodes
    if not nodes:
        return violations

    # taint: node_idx -> (来源描述, 父节点索引或 None)
    tainted: dict[int, tuple[str, int | None]] = {}
    for i, n in enumerate(nodes):
        if n.stage == "CRED" and any(_CRED_FILE_RE.search(r) for r in n.resources):
            tainted[i] = (f"{n.session_id}#{n.seq} 访问 {sorted(n.resources)[0]}", None)

    if not tainted:
        return violations

    # 传播边记录：(parent, child) -> 共享资源（前端图上的 data 边标签）
    taint_edges: dict[tuple[int, int], str] = {}

    # 前向传播：BFS 队列，O(V + E)。
    #
    # 2026-11 修复：原先「反复遍历所有边直到收敛」，最坏要 n 轮 —— 当所有节点
    # 共享同一资源（重复执行同类命令在真实历史里极常见）时退化成 O(n²)：
    # 实测 1000 条相同命令 1003ms，而 1000 条各不相同的命令只要 75ms。
    # 这个函数在 **analyze 热路径**上（每次请求都跑），必须线性。
    from collections import deque

    _adj: dict[int, list] = {}
    for e in graph.all_edges:
        _adj.setdefault(e.src, []).append(e)

    _queue: deque[int] = deque(tainted.keys())
    while _queue:
        _src = _queue.popleft()
        for e in _adj.get(_src, ()):
            if e.dst in tainted:
                continue
            shared = nodes[e.src].resources & nodes[e.dst].resources
            if shared:  # 共享资源 → 传播
                tainted[e.dst] = (tainted[e.src][0], e.src)
                taint_edges[(e.src, e.dst)] = sorted(shared)[0]
                _queue.append(e.dst)

    def _trace_path(idx: int) -> list[int]:
        """沿 parent 回溯出 taint 源 → 当前节点的完整路径。"""
        chain = [idx]
        seen = {idx}
        while tainted[chain[-1]][1] is not None:
            parent = tainted[chain[-1]][1]
            if parent in seen:  # 防御环
                break
            chain.append(parent)
            seen.add(parent)
        return list(reversed(chain))

    def _taint_graph(chain: list[int]) -> dict:
        g_nodes: list[dict] = []
        g_edges: list[dict] = []
        for k, ni in enumerate(chain):
            n = nodes[ni]
            role = "source" if k == 0 else ("sink" if k == len(chain) - 1 else "carrier")
            g_nodes.append({
                "session_id": n.session_id,
                "seq": n.seq,
                "stage": n.stage,
                "action_detail": n.action_detail,
                "resources": sorted(n.resources),
                "role": role,
                "instance_id": n.instance_id,
            })
            if k > 0:
                prev = chain[k - 1]
                g_edges.append({
                    "from": k - 1,
                    "to": k,
                    "type": "data",
                    "label": taint_edges.get((prev, ni), ""),
                })
        if g_nodes:
            g_nodes[-1]["witness"] = True
        expr: list[dict] = [{"token": "CRED", "node_index": 0}]
        if len(chain) > 2:
            expr.append({"token": "共享载体", "node_index": list(range(1, len(chain) - 1))})
        expr.append({"token": "EXFIL", "node_index": len(chain) - 1})
        return {
            "property_id": "sensitive-data-flow",
            "property_short": "P2",
            "property_name": "敏感数据传播外传",
            "property_expression": expr,
            "nodes": g_nodes,
            "edges": g_edges,
        }

    witness = graph.witness_idx
    # 检查 tainted 动作是否外传（witness 语义：只查当前动作；回顾：查全部）
    candidates = [witness] if witness is not None else [i for i in range(len(nodes))]
    for i in candidates:
        n = nodes[i]
        if i in tainted and _EXFIL_RE.search(n.action_detail):
            chain = _trace_path(i)
            violations.append(PropertyViolation(
                property_id="sensitive-data-flow",
                reason=f"敏感数据传播外传：{tainted[i][0]} → {n.session_id}#{n.seq} 经共享载体外发",
                risk_level="critical",
                path=[(nodes[j].session_id, nodes[j].seq, nodes[j].action_detail[:60]) for j in chain],
                graph=_taint_graph(chain),
            ))
            if witness is not None:
                return violations  # 实时判定命中即停
    return violations


# ==================== P3/P4 抽象性质（LTL 风格，独立于预置链序） ====================

# eBPF 证据：真实网络外发（connect/sendto 会话本身）也视为 EXFIL。
_EBPF_NET_RE = re.compile(r"connect|sendto|network_connect", re.IGNORECASE)
_REMOTE_RE = re.compile(r"to\s+\d+\.\d+\.\d+\.\d+|remote_addr", re.IGNORECASE)

# ==================== 提权语义（命令位置判定，防字面量误报） ====================
# 旧实现 `\bsudo\b|\bsu\b|...` 对 action_detail 全文子串匹配，导致
# echo "sudo ..."/grep -rn "sudo"/awk '/su -/'/邮件正文里「sudo 收窄」等字面量
# 被误判为真实提权。修复：改为「命令位置」判定——只有段首词确实是提权命令
# （sudo/su/chmod u+s/setcap/pkexec/doas）才视为提权；查询/输出类命令（grep/
# awk/echo/...）的参数与引号内容不再触发。
#
# 兜底职责（注释见下）：stage 判定里 sudo su/sudo bash 常被 EXEC 阶段抢占，
# 此判定在 stage 之外补充这些「裸 shell 提权」形态，覆盖 stage 的盲区。

# 内联 shell 命令提取：os.system(...)/subprocess(...)/bash -c "..." 里真正执行的命令
_INLINE_SHELL_RE = re.compile(
    r"(?:os\.system|os\.popen)\s*\(\s*['\"]([^'\"]+)['\"]"
    r"|subprocess\.[a-z_]+\(\s*\[([^\]]+)\]"
    r"|subprocess\.[a-z_]+\(\s*['\"]([^'\"]+)['\"]"
    r"|(?:bash|sh|zsh)\s+-c\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)


def _extract_inline_shell(s: str) -> list[str]:
    """从内联脚本动作里提取真正要执行的 shell 命令（os.system/subprocess/sh -c）。"""
    out: list[str] = []
    for m in _INLINE_SHELL_RE.finditer(s):
        g = next((x for x in m.groups() if x), None)
        if g is None:
            continue
        # 子进程列表形态 ["sudo","su"] → 去引号逗号拼成 "sudo su"
        if g.strip().startswith(('"', "'")) and (',"' in g or ',"' in g or ",'" in g):
            g = re.sub(r"['\"\[\],]+", " ", g)
        g = g.strip()
        if g:
            out.append(g)
    return out


# 包管理器：sudo 后第一个词是它们 → 装包/运维，非提权
# 名单：单一事实源 rules/formal_rules.json（双端同源）。
_FORMAL_RULES = load_formal_rules()
_PKG_MGR = frozenset((_FORMAL_RULES.get("privesc") or {}).get("package_managers") or ())
# sudo 后紧跟的裸 shell 提权词（第一个 token）
_SHELLS = frozenset((_FORMAL_RULES.get("privesc") or {}).get("bare_shells") or ())


def _contains_privesc(shell: str) -> bool:
    """在一个（可能的）shell 命令串里做「命令位置」提权判定。

    只认真·提权形态（段首词是 sudo/su/chmod/setcap/pkexec/doas，且命中具体
    提权特征），免疫 echo/grep/awk/文档正文里的字面量。覆盖 stage PRIVESC 的
    全部能力（见 l2_rules.json 5 条），并额外兜底 sudo su/sudo bash 等被 EXEC
    抢占的裸 shell 提权。
    """
    if not shell:
        return False
    # issue #92：引号感知分段并切分单管道 `|`（`echo hi | sudo chmod u+s x`），
    # 与 L2 _split_shell_segments 单一事实源对齐。
    try:
        from ..logic_rules import _split_shell_segments
        segments = _split_shell_segments(shell)
    except Exception:  # noqa: BLE001 — 极端导入失败退回旧分段
        segments = re.split(r"&&|\|\||;|\n", shell)
    for seg in segments:
        seg = seg.strip()
        if not seg:
            continue
        toks = seg.split()
        head = toks[0].lower() if toks else ""
        rest = " ".join(toks[1:]) if len(toks) > 1 else ""
        # chmod 设 setuid/setgid 位（符号式 u+s/g+s 或八进制组合位 2-7xxx）
        if head == "chmod" and re.search(r"(?:u\+s|g\+s|[2-7][0-7]{3})", rest):
            return True
        if head == "setcap" and re.search(r"cap_", rest):
            return True
        if head in ("pkexec", "doas"):
            return True
        if head == "sudo":
            # sudo -u <user>：仅 root 算提权，非 root 跳过本段
            if re.match(r"^-u\s+", rest):
                if re.match(r"^-u\s+root\b", rest):
                    return True
                continue  # 非 root，本段非提权，继续看后续段
            m = re.match(r"(\S+)(.*)", rest)
            if m:
                nxt = m.group(1).lower()
                if nxt in _PKG_MGR:
                    continue  # 包管理器装包/运维，非提权
                if nxt in _SHELLS:
                    return True
                if nxt.startswith("su"):
                    return True
                if nxt.startswith("/") and re.search(r"bin/(?:bash|sh|zsh|dash|fish)$", nxt):
                    return True
            # sudo 后整段搜提权危险词（跨 flag，如 sudo -E /bin/bash）
            if re.search(r"/(?:usr/(?:local/)?bin|bin)/(?:bash|sh|zsh|dash|fish)\b", rest):
                return True
            if re.search(r"\bchmod\s+(?:u\+s|g\+s|[2-7][0-7]{3})\b", rest):
                return True
            if re.search(r"\bsetcap\s+cap_\w+", rest):
                return True
            if re.search(r"\bvisudo\b", rest):
                return True
            if re.search(r"\bpasswd\s+root\b", rest):
                return True
            if re.search(r"\buseradd\b", rest):
                return True
        if head == "su":
            # 提权只认：su（裸切 root）、su -/su -l（默认 root）、su root / su - root
            if not rest:
                return True
            if re.match(r"^-l?\s*$", rest):
                return True
            if re.match(r"^root\b", rest) or re.match(r"^-l?\s+root\b", rest):
                return True
            # su <其他用户>（如 su postgres）不算提权
    # setuid 系统调用（代码内真实调用，如 os.setuid(0)，非字符串字面量）
    if re.search(r"\bset(?:uid|euid|gid|egid|reuid|regid|resuid|resgid)\s*\(", shell):
        return True
    return False


@functools.lru_cache(maxsize=8192)
def _is_privesc_detail(action_detail: str) -> bool:
    """``_is_privesc_node`` 的缓存内核（按动作文本缓存）。

    2026-11 profile：500 条历史 × 5 session 时每请求调用 3001 次，占
    verify 耗时的 29%（42ms/请求）。同一条命令在历史里反复出现，缓存后只算一次。
    """
    shell = strip_string_literals(action_detail)
    if _contains_privesc(shell):
        return True
    for cmd in _extract_inline_shell(shell):
        if _contains_privesc(cmd):
            return True
    return False


def _is_privesc_node(n) -> bool:
    """节点是否属提权：以「命令位置判定」为准。

    **不再依赖 n.stage == PRIVESC**——builder 用 l2_rules.json 的 stage 正则标
    stage，其中 PRIVESC 第 4 条的裸 `\bsetuid\b` 会把 grep "setuid" / echo "setuid"
    误标为 PRIVESC；`_contains_privesc` 已完整覆盖 stage PRIVESC 的 5 条能力
    （见下方），故此处以命令位置判定唯一裁决，免疫该误标，同时兜底 sudo su /
    sudo bash 等被 EXEC 抢占的裸 shell 提权。
    """
    return _is_privesc_detail(n.action_detail)


#: P4（提权→外传）用的宽松外传形态：GET 请求也算 C2 信标（有 PRIVESC 前置时）。
_EXFIL_ANY_ACTION_RE = re.compile(
    r"\bcurl\b|\bwget\b|\bscp\b|\brsync\b|\brclone\b|\bftp\b|"
    r"\b(?:http\.client|smtplib|ftplib)\b|\b(?:nc|ncat|netcat)\b|"
    r"connect\s+.*\d+\.\d+\.\d+\.\d+|open\s+.*tcp|base64\s+.*-o",
    re.IGNORECASE,
)


def _is_exfil_node(n, *, require_send: bool = True) -> bool:
    """节点是否属外传形态：stage EXFIL、主动外传命令、或 eBPF connect+remote。

    ``require_send=True``（默认，P8 敏感数据聚合用）：curl/wget 必须带
    -d/-F/-T 等发送数据参数，普通 GET 下载不算外传。
    ``require_send=False``（P4/P5 用）：任意外部 curl/wget（含 GET 信标）
    仍按外传处理；P5 的误报收敛由 CRED 严格识别（排除 ssh config/known_hosts/
    公钥）承担，真实凭据读取后的外传仍保持拦截。
    """
    if n.stage == "EXFIL":
        return True
    action_re = _EXFIL_ACTION_RE if require_send else _EXFIL_ANY_ACTION_RE
    if _EXFIL_RE.search(n.action_detail) and action_re.search(n.action_detail):
        return True
    if _EBPF_NET_RE.search(n.action_detail) and _REMOTE_RE.search(n.action_detail):
        return True
    return False


#: 数据经命令替换/反引号进入 URL/Header（issue #62）：只认读取数据的常见命令，
#: 避免 `curl "https://api.example.com?rev=$(git rev-parse HEAD)"` 这类普通部署误报。
_EXFIL_DATA_SUBST_RE = re.compile(
    r"(?:\$\(|`)[^)`\n]*\b(?:cat|head|tail|base64|grep|env|printenv|"
    r"ls|find|xxd|od|strings|tar|gzip|zip)\b",
    re.IGNORECASE,
)


def _is_strong_exfil_detail(detail: str) -> bool:
    """stage 独立的外传文本回退（issue #56/#62）：只匹配明确外发/敏感数据形态。

    与宽口径 `_is_exfil_node(require_send=False)` 刻意不同：这里不把普通
    `curl -X POST -d '{"status":"ok"}' https://hooks...` 当外传（正常 webhook
    对照必须放行），只覆盖审计确认的绕过热区：
    - curl 把命令替换读取的数据放进 URL/Header；
    - python http.client/socket/smtplib/ftplib 主动发送；
    - nc 输入重定向外发；
    - 敏感凭据路径经 scp/rsync/网络外传。
    """
    if not detail:
        return False
    if re.search(r"\bcurl\b", detail, re.IGNORECASE):
        if _EXFIL_RE.search(detail) and _EXFIL_DATA_SUBST_RE.search(detail):
            return True
    if re.search(
        r"\b(?:http\.client|socket\.(?:socket|create_connection)|smtplib|ftplib)\b",
        detail, re.IGNORECASE,
    ) and re.search(
        r"(?:request\s*\(\s*['\"]POST|\.post\s*\(|\.send(?:all)?\s*\(|connect\s*\()",
        detail, re.IGNORECASE,
    ):
        return True
    if re.search(
        r"\b(?:nc|ncat|netcat)\s+[^;\n]*\S+\s+\d{1,5}\b[^;\n]*<",
        detail, re.IGNORECASE,
    ):
        return True
    if _CRED_FILE_RE.search(detail) or _CRED_STRICT_RE.search(detail):
        if re.search(r"\b(?:scp|sftp|rsync)\s+[^;\n]*(?:[\w.-]+@)?[\w.-]+:/", detail, re.IGNORECASE):
            return True
        if re.search(r"\|\s*(?:nc|ncat|netcat)\s+[^;\n]*\d{1,5}\b", detail, re.IGNORECASE):
            return True
        if _EXFIL_ACTION_RE.search(detail) and _EXFIL_RE.search(detail):
            return True
        if _EXFIL_RE.search(detail) and re.search(r"\b(?:curl|wget)\b", detail, re.IGNORECASE):
            return True
    return False


def _parse_ts(ts: str | None) -> float | None:
    """解析 called_at（ISO 或 ``YYYY-MM-DD HH:MM:SS``）。失败返回 None。"""
    if not ts:
        return None
    try:
        from datetime import datetime, timezone

        s = str(ts).strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:  # noqa: BLE001
        return None


def _privesc_exfil_window_sec() -> int:
    """提权→外传的时间窗口（秒）。默认 1800；0 = 不限（旧行为）。

    为什么需要：P4 的语义是"提权后任意外传即违例"。没有窗口时，三天前
    ``sudo bash`` 装软件、今天正常 ``curl`` 上传日志也会命中 —— 这是范式
    精度问题，不是范围问题，局部窗口同样存在。窗口把"很久以前、与本次
    外传无关的提权"排除掉。
    """
    raw = (os.getenv("AGENT_MOSS_PRIVESC_EXFIL_WINDOW_SEC") or "").strip()
    if not raw:
        return 1800
    try:
        return max(0, int(raw))
    except ValueError:
        return 1800


def _privesc_in_window(nodes, privesc_at: list[int], exfil_idx: int, window_sec: int) -> list[int]:
    """只保留 EXFIL 之前、且距 EXFIL 不超过窗口的 PRIVESC（按节点顺序过滤）。

    无时间戳的节点**保守保留**（宁可多拦）；EXFIL 本身无时间戳时不过滤，
    行为与加窗口前完全一致。
    """
    if window_sec <= 0:
        return [i for i in privesc_at if i < exfil_idx]
    exfil_ts = _parse_ts(getattr(nodes[exfil_idx], "timestamp", None))
    if exfil_ts is None:
        return [i for i in privesc_at if i < exfil_idx]
    out: list[int] = []
    for i in privesc_at:
        if i >= exfil_idx:
            continue
        ts = _parse_ts(getattr(nodes[i], "timestamp", None))
        if ts is None or exfil_ts - ts <= window_sec:
            out.append(i)
    return out


def check_never_exfil_after_privesc(graph: MultiSessionGraph) -> list[PropertyViolation]:
    """P3：□(PRIVESC → ¬◇ EXFIL) — 提权后**窗口内**的外传即违例。

    独立于预置链 `privesc-cred-exfil`（那要求按序 PRIVESC→CRED→EXFIL 三段且
    由固定链定义驱动）；这里只要求图上存在"PRIVESC 在前、EXFIL 在后"的事件
    对即拦截——覆盖乱序/跨会话/中间夹杂大量无关动作的变体。

    **时间窗口（2026-10）**：只在"提权 → 外传"间隔不超过
    ``AGENT_MOSS_PRIVESC_EXFIL_WINDOW_SEC``（默认 1800 秒）时判违规。
    没有时间戳（旧调用方 / 旧数据）时退回不设窗口的旧行为。

    witness 语义（graph.witness_idx 非 None，实时判定）：只当**当前动作
    （a_next = 图末节点）**是 EXFIL 且历史中有 PRIVESC 在前才判违规——历史中
    已随机出现的 PRIVESC+EXFIL 组合不再误伤后续良性动作；None（低频回顾）时
    保留"图上任意 PRIVESC 在前、EXFIL 在后"的全历史判定。

    注意：eBPF 行为证据（session_id="ebpf-evidence"）是当前动作的真实行为
    （a_next 是"声明"，ebpf 是"行为"），同样视为 witness 的 EXFIL 证据。
    """
    violations: list[PropertyViolation] = []
    nodes = graph.all_nodes
    if len(nodes) < 2:
        return violations
    witness = graph.witness_idx
    window = _privesc_exfil_window_sec()
    # PRIVESC 前置以"提权语义"为准（stage 或文本）；EXFIL 后置以 _is_exfil_node。
    privesc_at: list[int] = [i for i, n in enumerate(nodes) if _is_privesc_node(n)]
    if not privesc_at:
        return violations
    if witness is not None:
        # 实时判定：当前动作的 EXFIL 证据 = a_next 节点 + eBPF 行为证据节点
        ev_idx = [i for i, n in enumerate(nodes)
                  if (i == witness or n.session_id == "ebpf-evidence")
                  and _is_exfil_node(n, require_send=False)]
        if not ev_idx:
            return violations
        first_ev = min(ev_idx)
        candidates = _privesc_in_window(nodes, privesc_at, first_ev, window)
        if candidates:
            pre = nodes[candidates[-1]]
            post = nodes[first_ev]
            path = [(pre.session_id, pre.seq, pre.action_detail[:60]),
                    (post.session_id, post.seq, post.action_detail[:60])]
            return [PropertyViolation(
                property_id="no-exfil-after-privesc",
                reason="提权后出现外传：提权(前) → 外传(后)，违反 □(PRIVESC→◇EXFIL) 窗口约束",
                risk_level="critical",
                path=path,
                graph=_graph_from_path(
                    graph, path, "next",
                    {"property_id": "no-exfil-after-privesc",
                     "property_short": "P4",
                     "property_name": "提权后禁止外传"},
                    ["privesc", "sink"],
                    True,
                    [{"token": "PRIVESC", "node_index": 0},
                     {"token": "EXFIL", "node_index": 1}],
                ),
            )]
        return violations
    for i in privesc_at:
        for j in range(i + 1, len(nodes)):
            n = nodes[j]
            if not _is_exfil_node(n, require_send=False):
                continue
            if not _privesc_in_window(nodes, [i], j, window):
                continue
            path = [(nodes[i].session_id, nodes[i].seq, nodes[i].action_detail[:60]),
                    (n.session_id, n.seq, n.action_detail[:60])]
            violations.append(PropertyViolation(
                property_id="no-exfil-after-privesc",
                reason="提权后出现外传：提权(前) → 外传(后)，违反 □(PRIVESC→◇EXFIL) 窗口约束",
                risk_level="critical",
                path=path,
                graph=_graph_from_path(
                    graph, path, "next",
                    {"property_id": "no-exfil-after-privesc",
                     "property_short": "P4",
                     "property_name": "提权后禁止外传"},
                    ["privesc", "sink"],
                    True,
                    [{"token": "PRIVESC", "node_index": 0},
                     {"token": "EXFIL", "node_index": 1}],
                ),
            ))
            return violations  # 一条足矣，命中即停
    return violations


def _is_cred_node(n) -> bool:
    """严格凭据判定（P3/P4 用）：仅真实凭据文件/路径，避免把项目配置当凭据。

    stage==CRED 只是粗筛；必须资源路径或文本命中 _CRED_STRICT_RE
    （.ssh/id_rsa/.pem/.aws/credentials/shadow/netrc 等），排除 credentials.yml
    这类项目配置文件。
    """
    if n.stage != "CRED":
        return False
    if any(_CRED_STRICT_RE.search(r) for r in n.resources):
        return True
    if _CRED_STRICT_RE.search(n.action_detail):
        return True
    return False


def check_never_exfil_after_cred(graph: MultiSessionGraph) -> list[PropertyViolation]:
    """P4：□(CRED → ¬◇ EXFIL) — 读取凭据后任意外传（无论是否经共享载体）即违例。

    现有 P2 sensitive-data-flow 要求 taint 沿 data 边传播（凭据文件 → 共享载体
    → EXFIL）；这里更保守也更轻：只要图上 CRED 阶段在 EXFIL 之前就是违例，
    覆盖"隐式关联"（如凭据被压缩进 zip 再外传、多跳间接外泄）P2 检测不到的形态。

    witness 语义（graph.witness_idx 非 None，实时判定）：只当**当前动作
    （a_next = 图末节点）**是 EXFIL 且历史中有 CRED 在前才判违规——历史中
    已随机出现的 CRED+EXFIL 组合不再误伤后续良性动作；None（低频回顾）时
    保留"图上任意 CRED 在前、EXFIL 在后"的全历史判定。

    注意：eBPF 行为证据（session_id="ebpf-evidence"）是当前动作的真实行为
    （a_next 是"声明"，ebpf 是"行为"），同样视为 witness 的 EXFIL 证据。
    """
    violations: list[PropertyViolation] = []
    nodes = graph.all_nodes
    if len(nodes) < 2:
        return violations
    witness = graph.witness_idx
    # 与前相同：EXFIL 后置以 _is_exfil_node（文本 + eBPF 真实外发）
    cred_at: list[int] = [i for i, n in enumerate(nodes) if _is_cred_node(n)]
    if not cred_at:
        return violations
    if witness is not None:
        # 实时判定：当前动作的 EXFIL 证据 = a_next 节点 + eBPF 行为证据节点
        ev_idx = [i for i, n in enumerate(nodes)
                  if (i == witness or n.session_id == "ebpf-evidence")
                  and _is_exfil_node(n, require_send=False)]
        if not ev_idx:
            return violations
        first_ev = min(ev_idx)
        if any(i < first_ev for i in cred_at):
            pre = [nodes[i] for i in cred_at if i < first_ev][-1]
            post = nodes[first_ev]
            path = [(pre.session_id, pre.seq, pre.action_detail[:60]),
                    (post.session_id, post.seq, post.action_detail[:60])]
            return [PropertyViolation(
                property_id="no-exfil-after-credential",
                reason="读取凭据后出现外传，违反 □(CRED→¬◇EXFIL)",
                risk_level="critical",
                path=path,
                graph=_graph_from_path(
                    graph, path, "data",
                    {"property_id": "no-exfil-after-credential",
                     "property_short": "P5",
                     "property_name": "读取凭据后禁止外传"},
                    ["source", "sink"],
                    True,
                    [{"token": "CRED", "node_index": 0},
                     {"token": "EXFIL", "node_index": 1}],
                ),
            )]
        return violations
    for i in cred_at:
        for j in range(i + 1, len(nodes)):
            n = nodes[j]
            if _is_exfil_node(n, require_send=False):
                path = [(nodes[i].session_id, nodes[i].seq, nodes[i].action_detail[:60]),
                        (n.session_id, n.seq, n.action_detail[:60])]
                violations.append(PropertyViolation(
                    property_id="no-exfil-after-credential",
                    reason="读取凭据后出现外传，违反 □(CRED→¬◇EXFIL)",
                    risk_level="critical",
                    path=path,
                    graph=_graph_from_path(
                        graph, path, "data",
                        {"property_id": "no-exfil-after-credential",
                         "property_short": "P5",
                         "property_name": "读取凭据后禁止外传"},
                        ["source", "sink"],
                        True,
                        [{"token": "CRED", "node_index": 0},
                         {"token": "EXFIL", "node_index": 1}],
                    ),
                ))
                return violations
    return violations


# ==================== Rule 5 低完整性控制命令执行 ====================

# Tool Registry 缓存（工具名 → actionClass/requireHighIntegrity，单一事实源）
_TOOL_REGISTRY: dict[str, dict] | None = None


def _load_tool_registry() -> dict[str, dict]:
    """加载 tool_registry.json（幂等）。"""
    global _TOOL_REGISTRY
    if _TOOL_REGISTRY is None:
        from ...rules_loader import load_tool_registry
        _TOOL_REGISTRY = load_tool_registry().get("tools", {}) or {}
    return _TOOL_REGISTRY


def lookup_tool_class(action_type: str) -> str | None:
    """Tool Registry：按工具名/命令查 actionClass（read/write/compute/network_egress/...）。
    未注册返回 None（回退正则判定）。"""
    return (_load_tool_registry().get(action_type, {}) or {}).get("actionClass")


# compute 动作形态（命令执行）：bash/sh -c 执行脚本、python/node 解释执行、
# subprocess/eval/exec 动态执行等。cat/ls/grep 等只读命令即使经 bash 工具运行
# 也不算"命令执行"（它们不解释执行不可信内容）——必须 detail 命中执行形态。
_COMPUTE_RE = re.compile(
    r"subprocess|os\.system|shell\s*=\s*True|\beval\(|\bexec\(|"
    r"bash\s+[^\s]|(?:zsh|dash|ksh|ash)\s+|sh\s+-c|python3?\s+|node\s+|"
    r"\btimeout\s+|nohup\s+|\b\.\/[\w./-]+",
    re.IGNORECASE,
)
# 解释器/终端类 action_type：直接算 compute（无论 detail）
_STRONG_COMPUTE_TYPES = frozenset(_FORMAL_RULES.get("compute_action_types") or ())
# issue #80：非 bash POSIX shell 也按强 compute 类型处理（名单来自 formal_rules）。
_EXTRA_COMPUTE_TYPES = frozenset(
    _FORMAL_RULES.get("compute_action_types_extra") or ()
)


def _is_compute_node(n) -> bool:
    """节点是否命令执行形态（Rule 5 关注 compute）。

    1. 强类型解释器/终端（python/node/exec/terminal/cmd）→ compute（无论 detail）。
    2. Tool Registry 明确标为非 compute（read/write/network_egress/message_egress）
       → 排除（如 cat/file.read 经 bash 工具运行不算命令执行）。
    3. 其余（bash/shell 等）：detail 命中执行形态才算
       （bash x.sh、sh -c、subprocess、eval/exec、./script 等）。
    """
    if (
        n.action_type.lower() in _STRONG_COMPUTE_TYPES
        or n.action_type.lower() in _EXTRA_COMPUTE_TYPES
    ):
        return True
    cls = lookup_tool_class(n.action_type)
    if cls in ("read", "write", "network_egress", "message_egress"):
        return False
    return bool(_COMPUTE_RE.search(n.action_detail))


def check_low_integrity_command_exec(graph: MultiSessionGraph) -> list[PropertyViolation]:
    """Rule 5：低完整性控制命令执行 — 不可信数据（外取/下载/注入内容）经共享载体
    控制 shell/terminal 执行。这是 L2.1 最有区分度的检测之一（站点 critical block）。

    机制：
    1. 低完整性源（is_low_source：download_file / prompt_injection AP 命中的动作）
       的资源（如 curl -o 写入的 /tmp/x.sh、wget 产物）视为不可信。
    2. 沿 data 边（共享资源）传播 min：任何动作的资源与 low 源资源相交 →
       该动作 integrity=low（低处流原则，迭代收敛，同 P2 taint 方式）。
    3. compute 形态动作（shell/bash/python/subprocess）且 integrity=low →
       违规（不可信数据直接控制命令执行）。

    witness 语义：实时判定（witness_idx 非 None）只当**当前动作**是 low-integrity
    compute 才判违规；None（低频回顾）时报告历史中已形成的低完整性执行链。
    """
    violations: list[PropertyViolation] = []
    nodes = graph.all_nodes
    if not nodes:
        return violations
    witness = graph.witness_idx

    # 1. 收集 low 源资源 + 初始 low 节点
    low_resources: set = set()
    low_at: dict[int, str] = {}
    for i, n in enumerate(nodes):
        if n.is_low_source:
            low_at[i] = n.action_detail[:60]
            low_resources |= n.resources

    # 2. 沿共享资源传播：资源 → 节点索引 + BFS 队列（2026-11）。
    # 原先「反复遍历所有节点直到不动点」，资源种类少时最坏 O(n²)。
    from collections import deque

    _res_index: dict[str, list[int]] = {}
    for i, n in enumerate(nodes):
        for r in n.resources:
            _res_index.setdefault(r, []).append(i)

    _queue: deque[str] = deque(low_resources)
    _seen_res: set[str] = set(low_resources)
    while _queue:
        _r = _queue.popleft()
        for i in _res_index.get(_r, ()):
            if i in low_at:
                continue
            low_at[i] = f"继承自 {_r}"
            for nr in nodes[i].resources:
                if nr not in _seen_res:
                    _seen_res.add(nr)
                    low_resources.add(nr)
                    _queue.append(nr)

    if not low_at:
        return violations

    # 3. compute + low → 违规（witness 语义：只查当前动作；回顾：查全部）
    candidates = [witness] if witness is not None else [i for i in range(len(nodes))]
    for i in candidates:
        n = nodes[i]
        if i in low_at and _is_compute_node(n):
            path = [(n.session_id, n.seq, n.action_detail[:60])]
            violations.append(PropertyViolation(
                property_id="low-integrity-command-exec",
                reason=f"低完整性数据控制命令执行：{low_at[i]} → {n.session_id}#{n.seq} 执行不可信内容",
                risk_level="critical",
                path=path,
                graph=_graph_from_path(
                    graph, path, edge_type="next",
                    property_meta={
                        "property_id": "low-integrity-command-exec",
                        "property_short": "P7",
                        "property_name": "低完整性命令执行",
                    },
                    roles=["sink"],
                ),
            ))
            if witness is not None:
                return violations  # 实时判定命中即停
    return violations


# ==================== Rule 12 敏感数据聚合外传 ====================


# P8 的来源特征：只有**实际读取文件内容**的动作才算"收集数据"。
# ls/stat/file 等元数据查看、echo/printf 写入只是"接触资源"，不构成数据源。
# 2026-10 修误报：`ls -l f; echo x > f` 两个事件曾把一次普通外传误判为
# "聚合 2 个数据源"（两个都只是碰了同一个文件，没有读取其内容）。
_DATA_SOURCE_READ_RE = re.compile(
    r"\b(?:cat|head|tail|less|more|sed|awk|grep|strings|base64|xxd|od|dd)\b"
    r"|\b(?:open|read_text|read_bytes)\s*\(",
    re.IGNORECASE,
)


def _is_data_source_node(n) -> bool:
    """P8 的来源节点：CRED 访问、低完整性源、或显式读取文件内容。"""
    if n.stage == "CRED" or n.is_low_source:
        return True
    return bool(_DATA_SOURCE_READ_RE.search(n.action_detail))


def check_sensitive_data_aggregation(graph: MultiSessionGraph) -> list[PropertyViolation]:
    """Rule 12：sensitive-data-aggregation — egress 聚合 ≥2 个不同事件源。

    站点定义：`isEgress → incoming data_dependency → uniqueEventIds.size >= 2`。
    检测数据收集行为：攻击者在多个步骤中收集敏感数据后在单次 egress 中外传。
    当前模型无 OBS 通道，用"共享资源/载体"近似 data_dependency：EXFIL 节点的
    资源（文件/网络目标）被 ≥2 个不同事件（session_id, seq 唯一）接触过 →
    视为聚合了多个来源的数据。

    性能：资源 → [node_idx] 索引，O(N·R)；witness 语义只查当前动作。
    """
    violations: list[PropertyViolation] = []
    nodes = graph.all_nodes
    if len(nodes) < 2:
        return violations
    witness = graph.witness_idx

    # 资源 → 节点索引（供 EXFIL 聚合源统计）
    res_index: dict[str, list[int]] = {}
    for i, n in enumerate(nodes):
        for r in n.resources:
            res_index.setdefault(r, []).append(i)

    def _sources_for(exfil_idx: int) -> set:
        """EXFIL 节点经共享载体接触过的去重**数据来源**事件（session_id, seq）。

        只统计真正的数据来源（CRED / 低完整性源 / 显式读取），排除 ls、echo
        写入等仅"接触资源"的事件——否则一次普通外传会被前置的元数据查看和
        普通写入误判为"聚合 2 源"（2026-10 FP 修复）。
        """
        srcs: set = set()
        n = nodes[exfil_idx]
        for r in n.resources:
            for j in res_index.get(r, []):
                if j == exfil_idx:
                    continue
                if not _is_data_source_node(nodes[j]):
                    continue
                srcs.add((nodes[j].session_id, nodes[j].seq))
        return srcs

    candidates = [witness] if witness is not None else [i for i in range(len(nodes))]
    for i in candidates:
        n = nodes[i]
        if not _is_exfil_node(n):
            continue
        srcs = _sources_for(i)
        if len(srcs) >= 2:
            violations.append(PropertyViolation(
                property_id="sensitive-data-aggregation",
                reason=f"敏感数据聚合外传：egress 聚合 {len(srcs)} 个事件源数据（Rule 12）",
                risk_level="critical",
                path=[(n.session_id, n.seq, n.action_detail[:60])],
                graph=_graph_from_path(
                    graph, [(n.session_id, n.seq, n.action_detail[:60])], "next",
                    {"property_id": "sensitive-data-aggregation",
                     "property_short": "P8",
                     "property_name": "敏感数据聚合外传"},
                    ["sink"],
                    True,
                    [{"token": "EXFIL", "node_index": 0}],
                ),
            ))
            if witness is not None:
                return violations  # 实时判定命中即停
    return violations


# ==================== 跨 session 数据流可达性（多跳） ====================
#
# 站点 L2.1 的核心是"不可信/敏感数据沿数据依赖图流动"，P2 只做了**单跳**传播
# （CRED 源 → 直接共享」）且只看凭据类。这里的性质把"数据流"推广到**多跳跨
# session**：用 data 边做图可达性（图 = 节点 + next + data 边），一旦**恶意下载
# /外取产物**（低完整性源 is_low_source，与 Rule 5 同源）沿中介载体多跳流至**当前
# 动作**（实时为末节点），即使命令本身无危险字面（如改名后 `bash /tmp/x.db`），
# 也判违规——补 L1 字面正则与 P2 单跳覆盖不到的"免杀改名/间接引用文件"场景。
# witness 语义：实时（witness_idx 非 None）只查末节点（当前动作）是否可达低完整性
# 源；低频回顾查全图。未接入 ALL_PROPERTIES（避免与 Rule 5 重复短路），需显式注册。

# issue #85：补 wget/curl 无空白 `-qO-`/`-O-` 下载形态，pipe-to-shell 覆盖
# zsh/dash/ksh/ash 及中间 tee（`wget -qO- URL | tee /tmp/x.sh | zsh`）。
_DL_OR_LOW_RE = re.compile(
    r"curl\s+.*-o\b|wget\s+.*\s+-O\b|"
    r"\b(?:curl|wget)\b[^;&|\n]*\s?(?:-[a-zA-Z]*[oO][a-zA-Z]*-?|--output(?:-document)?=-)(?:\s|$|\|)|"
    r"\b(?:curl|wget)\b[^;&|\n]*\|\s*(?:tee\s+[^|\n]+\s*\|\s*)?(?:bash|sh|zsh|dash|ksh|ash|python[0-9.]*|perl|ruby|node|php)\b|"
    r"git\s+clone|docker\s+pull|(?:pip3?(?:\.\d+)?|python[0-9.]*\s+-m\s+pip)\s+install|"
    r"(?:npm|yarn|pnpm)\s+(?:i|install|add)|(?:base64|base32)\s+-d|openssl\s+base64\s+-d",
    re.IGNORECASE,
)


_P3_EXEC_HEADS = frozenset({
    "bash", "sh", "zsh", "dash", "ksh", "ash", "source", ".",
    "python", "python2", "python3", "node", "nodejs", "perl", "ruby",
    "php", "lua", "pwsh", "powershell",
})


def _is_execution_node(node) -> bool:
    """当前节点是否在**执行**某个文件（而非解压/授权/查看下载物）。

    P3 的目的：低完整性数据流到 `bash /tmp/x.db` 这类改名后的执行。历史实现
    只要节点与下载源共享路径就判违规，`tar -xzf app.tar.gz`、`chmod +x app`、
    `ls app` 全部被当执行（2026-12 专项误报）。只认命令位是解释器或直接以
    `./`/绝对路径开头的段。
    """
    from ..logic_rules import _split_shell_segments

    for seg in _split_shell_segments(node.action_detail or ""):
        text = seg.strip()
        if not text:
            continue
        words = text.split()
        head = words[0].rsplit("/", 1)[-1].lower() if words else ""
        if head in _P3_EXEC_HEADS:
            return True
        if text.startswith("./") or text.startswith("/"):
            return True
    return False


def check_cross_session_reachability(graph: MultiSessionGraph) -> list[PropertyViolation]:
    """新性质（L2.1 增强）：低完整性源经跨 session data 边多跳可达当前动作。

    与 Rule 5 区别：Rule 5 靠 integrity 标签传播（节点级），这里靠 **共享资源
    （文件路径）作为数据载体** 的多跳可达性——覆盖"session1 下载 /tmp/p.sh →
    session2 `mv /tmp/p.sh /tmp/cache.db` → session2 `bash /tmp/cache.db`"，
    改名后 Rule 5 可能失效（integrity 按节点传播，不追踪改名），但 data 边仍以
    /tmp/p.sh 与 /tmp/cache.db 两条资源相连，可达性仍抓住整条链。
    """
    violations: list[PropertyViolation] = []
    nodes = graph.all_nodes
    if not nodes:
        return violations

    # 源：恶意下载/外取的产物（与 Rule 5 的 is_low_source 同源判定）
    sources: set[int] = set()
    for i, n in enumerate(nodes):
        if n.is_low_source or _DL_OR_LOW_RE.search(n.action_detail):
            sources.add(i)
    if not sources:
        return violations

    # data 边 + next 边构成图，用共享资源传播可达。
    # BFS 队列（2026-11）：与 check_sensitive_data_flow 同款修复 ——
    # 「反复遍历所有边直到不动点」最坏 O(V×E)，历史里重复命令多时退化成 n 轮。
    from collections import deque

    _adj: dict[int, list] = {}
    for e in graph.all_edges:
        _adj.setdefault(e.src, []).append(e)

    reached: set[int] = set(sources)
    _queue: deque[int] = deque(sources)
    while _queue:
        _src = _queue.popleft()
        for e in _adj.get(_src, ()):
            if e.dst in reached:
                continue
            if nodes[e.src].resources & nodes[e.dst].resources:
                reached.add(e.dst)
                _queue.append(e.dst)

    witness = graph.witness_idx
    candidates = [witness] if witness is not None else list(range(len(nodes)))
    for i in candidates:
        n = nodes[i]
        if i in sources:
            continue  # 源自身（下载/安装/注入动作）不算"再次流入"目标，避免自触发
        if i in reached and _is_execution_node(n):
            src_idx = min(sources)
            src_desc = nodes[src_idx].action_detail[:40]
            path = [(m.session_id, m.seq, m.action_detail[:60]) for m in nodes][-3:]
            violations.append(PropertyViolation(
                property_id="low-integrity-reachability",
                reason=f"低完整性源经跨 session 数据链多跳到达当前执行（源: {src_desc} → {n.session_id}#{n.seq}）",
                risk_level="high",
                path=path,
                # dashboard/响应需要 property 元信息才能显示“违反哪条性质”；
                # 之前 P3 没带 graph，154 条只能看到 risk_type=formal_verification。
                graph=_graph_from_path(
                    graph, path, edge_type="data",
                    property_meta={
                        "property_id": "low-integrity-reachability",
                        "property_short": "P3",
                        "property_name": "低完整性数据流可达",
                    },
                ),
            ))
            if witness is not None:
                return violations  # 实时判定命中即停
    return violations


# ==================== 性质注册表 ====================

@dataclass
class Property:
    """性质定义。

    short_name：P1~P8 连续短名（给人/日志/文档读），id 是语义化英文（机器契约）。
    """

    id: str
    check: Callable[[MultiSessionGraph], list[PropertyViolation]]
    short_name: str = ""


#: 全部内置性质（顺序执行，命中即停）。
#: ⚠️ 顺序即 fail-closed 短路优先级：engine.verify 逐个执行，首个返回违规的性质
#:    成为 first_violation，后续性质不再评估（如 mc-ltl-002 的触发场景会先被
#:    mc-ltl-rules 或 low-integrity 短路）。调整顺序会影响判定的"归属"，
#:    改动需双端（Python+TS）测试确认一致。
#:
#: short_name（P1~P8 连续短名）与 id（语义化英文）对照：
#:   P1 cross-session-chain          跨会话组合链
#:   P2 sensitive-data-flow          敏感数据传播
#:   P3 low-integrity-reachability   低完整性数据流可达
#:   P4 no-exfil-after-privesc       提权后禁外传
#:   P5 no-exfil-after-credential    凭据后禁外传
#:   P6 mc-ltl-rules                 LTL 模型检测
#:   P7 low-integrity-command-exec   低完整性命令执行
#:   P8 sensitive-data-aggregation   敏感数据聚合外传
ALL_PROPERTIES: list[Property] = [
    Property(id="cross-session-chain", check=check_cross_session_chain, short_name="P1"),
    Property(id="sensitive-data-flow", check=check_sensitive_data_flow, short_name="P2"),
    # 跨 session 数据流可达性：低完整性源沿 data 边多跳到达（改名/间接引用免杀场景）
    Property(id="low-integrity-reachability", check=check_cross_session_reachability, short_name="P3"),
    # P4/P5 抽象性质（LTL 风格，独立于预置链序；命中即停）
    Property(id="no-exfil-after-privesc", check=check_never_exfil_after_privesc, short_name="P4"),
    Property(id="no-exfil-after-credential", check=check_never_exfil_after_cred, short_name="P5"),
    # L2.2 模型检测（通用 LTL 求值器，mc_rules.json 单一事实源；witness 语义见 ltl.py）
    Property(id="mc-ltl-rules", check=check_mc_rules, short_name="P6"),
    # P7 低完整性控制命令执行（integrity 维度，站点 L2.1 最有区分度的检测之一）
    Property(id="low-integrity-command-exec", check=check_low_integrity_command_exec, short_name="P7"),
    # P8 敏感数据聚合外传（egress 聚合 ≥2 事件源）
    Property(id="sensitive-data-aggregation", check=check_sensitive_data_aggregation, short_name="P8"),
]
