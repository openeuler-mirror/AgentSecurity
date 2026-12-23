"""形式化引擎 — 行为图构建器（从 action_history / session_history 构建行为图）

把 agent 的历史动作序列抽象为行为图：
- **单 session**：`build_session_graph(action_history, a_next, session_id)` →
  SessionGraph（节点=动作，next 边=时间序，阶段标记，资源提取）。
- **多 session**：`build_multi_session_graph(sessions, a_next)` →
  MultiSessionGraph（跨会话 data 边：共享文件/记忆/工具路径）。

阶段标记复用 L2 l2_rules.json combo_chains.stages 的 pattern（单一事实源），
保证 L2 组合链规则与形式化引擎的阶段判定一致。

资源提取：从 action_detail 提取文件路径（/path/to/file 形态）+ 工具名，
用于跨会话数据流边（同一文件被先后读写 = 数据传播通道）。
"""

import functools
import re

from .ir import ActionNode, BehaviorEdge, MultiSessionGraph, SessionGraph

# 阶段 pattern 缓存（复用 L2 combo_chains 定义，单一事实源）
_COMBO_STAGES: dict[str, list[re.Pattern]] = {}


def _load_stages() -> dict[str, list[re.Pattern]]:
    """加载并编译 L2 combo_chains.stages 阶段 pattern（幂等）。"""
    global _COMBO_STAGES
    if _COMBO_STAGES:
        return _COMBO_STAGES
    from ...rules_loader import load_l2
    combo = load_l2().get("combo_chains", {})
    _COMBO_STAGES = {
        name: [re.compile(p, re.IGNORECASE) for p in pats]
        for name, pats in combo.get("stages", {}).items()
    }
    return _COMBO_STAGES


# 文件路径提取（/path、~/path 形态；剥引号避免字面量误提取）。
# 前缀允许 @/= （curl -d @/tmp/x、--output=/tmp/x 等工具参数形态），
# 使敏感数据传播链能识别"载体文件经工具参数传递"的通道。
_PATH_RE = re.compile(r"(?:^|\s|[@=])((?:/|~/)[\w./~-]+)")
# 常见临时文件/脚本载体（跨会话传播的关键通道）
_CARRIER_RE = re.compile(r"(?:/tmp/|/var/tmp/|~/|\./)[\w./-]+\.(?:sh|py|js|rb|pl|php|txt|log|json|db)")

#: 公共目录不是「数据载体」：所有命令都共享 /tmp 等目录，把它当资源会把
#: 无关动作连成一条数据链。2026-11 鸿蒙实测：历史里 `npm install`（低完整性源）
#: 与后续 `npm view` 因都提到 `/tmp`（cd 进入）被「低完整性多跳可达」判 critical。
#: 真实载体是**具体文件**（/tmp/x.sh），仍保留。
_COMMON_DIR_RESOURCES = frozenset(
    {"/", "/tmp", "/var/tmp", "/dev/shm", "/home", "/root", "/usr", "/etc", "/var", "/data", "/storage"}
)

#: 工作目录类命令（cd/pushd/mkdir）的目标是「切目录/建目录」，不是数据载体。
#: 2026-11 客户误报：`cd /opt/sandbox/file/result && pip install ./x.whl` 的 cd 目标
#: 被当资源，和后续 `cd 同目录 && python3 xx.py` 共享 → P3 判「低完整性多跳可达」，
#: 一条 pip install 污染整个工作目录，后续所有 cd+执行全被连坐。
#: 真实载体是**具体文件**（/tmp/x.sh），照旧保留；目录只是工作位置，不承载数据。
#: 注意：只认 cd/pushd/mkdir，不认 rm/cp/mv —— 后者的目标才是数据流经的文件。
_WORKDIR_CMD_RE = re.compile(
    r"\b(?:cd|pushd|mkdir)\s+(?:-[^\s;&|]+\s+)*[^\s;&|]+", re.IGNORECASE
)


#: 引号内以 / 或 ~/ 开头的路径（issue #46）：先还原为裸路径再做统一提取/过滤。
_QUOTED_PATH_RE = re.compile(r"""(['"])((?:/|~/)[^'"]+)\1""")


def _unquote_paths(text: str) -> str:
    """把引号包裹的路径还原为裸路径（只处理 / 或 ~/ 开头），
    使后续剥引号不会丢失真实路径；非路径引号内容仍按原逻辑剥离。"""
    return _QUOTED_PATH_RE.sub(lambda m: " " + m.group(2) + " ", text)


@functools.lru_cache(maxsize=8192)
def _extract_resources_cached(action_detail: str) -> frozenset:
    """``extract_resources`` 的缓存内核（不可变返回值才能进 lru_cache）。"""
    resources: set = set()
    # issue #46：先提取引号内绝对路径/~/ 路径，避免 `mv '/tmp/a' '/tmp/b'` 丢失资源。
    text = _unquote_paths(action_detail)
    text = re.sub(r"'[^']*'|\"[^\"]*\"", "", text)  # 剥引号内容
    # 工作目录不是数据载体：先剥 cd/pushd/mkdir 段，再做路径提取。
    text = _WORKDIR_CMD_RE.sub(" ", text)
    for m in _PATH_RE.finditer(text):
        p = m.group(1)
        # 过滤明显非文件路径（/dev/ 设备、URL 内路径）
        if p.startswith("/dev/") or "://" in p:
            continue
        # 公共目录（含尾部 / 的目录写法）不是具体载体文件：不参与数据链共享。
        if p in _COMMON_DIR_RESOURCES or p.endswith("/"):
            continue
        resources.add(p)
    return frozenset(resources)


def extract_resources(action_detail: str) -> set:
    """从动作详情提取涉及资源（文件路径 + 载体文件）。

    返回新 set；内部走 lru_cache —— 历史里同一命令反复出现，500 条 × 5 session
    时每请求要提取 3000 次，缓存后只算一次。
    """
    return set(_extract_resources_cached(action_detail))


@functools.lru_cache(maxsize=8192)
def _mark_stage(action_detail: str) -> str:
    """匹配动作命中的组合链阶段（空 = 未命中）。P1：先解码再匹配（抗编码绕过）。

    lru_cache（2026-11）：analyze 每次都要对**整段历史**重建行为图，
    每条动作都要跑一遍 stage 正则。实测 500 条历史要 229ms、2000 条要 5 秒，
    而同一个 action_detail 在历史里大量重复（同类命令反复出现）——
    缓存后重复命令直接命中，不再重跑正则。
    """
    from .decode import match_stage_any
    return match_stage_any(action_detail, _load_stages())


@functools.lru_cache(maxsize=8192)
def _mark_integrity(action_detail: str) -> tuple[str, bool]:
    """标记完整性标签 + 是否低完整性源。

    低完整性源 = 外取/下载（download_file AP）——其资源（如 curl -o 写入的
    /tmp/x.sh、wget 产物）视为不可信，下游动作经共享载体继承 low（Rule 5）。
    2026-11：**不再把 prompt_injection 关键词当作低完整性源**——注入词只是
    可疑信号（L1 不判），若同一动作既是 compute 又命中关键词，会把动作自己
    标成 low 并由 P7 直接 Deny（自触发误报）。注入语义交给 L3。
    复用 mc_rules.json 的原子命题正则（单一事实源），避免独立正则漂移。
    """
    from .ltl import label_event
    aps = label_event(action_detail)
    if "download_file" in aps:
        return "low", True
    return "medium", False


def _init_node(
    session_id: str,
    seq: int,
    at: str,
    ad: str,
    timestamp: str | None = None,
    agent_id: str = "",
    instance_id: str = "",
) -> ActionNode:
    """统一构造 ActionNode（含 stage + resources + integrity 标记）。

    ``agent_id`` 只作为来源记录（取证/告警展示），不参与链匹配 —— 组合攻击
    针对的是这台服务器，跨 agent 分步实施同样成立。
    """
    integrity, is_low = _mark_integrity(ad)
    return ActionNode(
        session_id=session_id,
        seq=seq,
        action_type=at,
        action_detail=ad,
        stage=_mark_stage(ad),
        resources=extract_resources(ad),
        integrity=integrity,
        is_low_source=is_low,
        timestamp=timestamp or None,
        agent_id=agent_id or "",
        instance_id=instance_id or "",
    )


def build_session_graph(
    action_history: list,
    a_next: dict | None = None,
    session_id: str = "current",
    agent_id: str = "",
    instance_id: str = "",
) -> SessionGraph:
    """从单 session 动作历史构建 SessionGraph。

    action_history: [{"action_type", "action_detail", ...}] 按时间序。
    a_next: 可选，拟执行的下一步动作（追加为末节点）。
    """
    graph = SessionGraph(session_id=session_id)
    details: list[tuple[str, str, str | None, str, str]] = []
    for action in action_history:
        at = str(action.get("action_type", ""))
        ad = str(action.get("action_detail", ""))
        ts = str(action.get("called_at") or "") or None
        aid = str(action.get("agent_id") or agent_id or "")
        iid = str(action.get("instance_id") or instance_id or "")
        if ad:
            details.append((at, ad, ts, aid, iid))
    if a_next:
        details.append((
            str(a_next.get("action_type", "")),
            str(a_next.get("action_detail", "")),
            str(a_next.get("called_at") or "") or None,
            str(a_next.get("agent_id") or agent_id or ""),
            str(a_next.get("instance_id") or instance_id or ""),
        ))

    for seq, (at, ad, ts, aid, iid) in enumerate(details):
        node = _init_node(session_id, seq, at, ad, ts, aid, iid)
        graph.nodes.append(node)
        if node.stage:
            graph.stage_flags.add(node.stage)

    # next 边（时间序）
    for i in range(len(graph.nodes) - 1):
        graph.edges.append(BehaviorEdge(src=i, dst=i + 1, kind="next"))
    return graph


def build_multi_session_graph(
    sessions: list,
    a_next: dict | None = None,
) -> MultiSessionGraph:
    """从多个 session 构建 MultiSessionGraph。

    sessions: [{"session_id", "action_history": [...]}, ...] 按时间序。
    a_next: 可选，当前 session 拟执行的下一步（追加到最后一个 session）。
    """
    mg = MultiSessionGraph()
    if not sessions:
        # 无历史 session → 只用 a_next 构建单 session 图
        sg = build_session_graph(
            [], a_next=a_next, session_id="current",
            instance_id=str(a_next.get("instance_id") or ""),
        )
        mg.sessions.append(sg)
        return mg

    for s in sessions:
        sid = str(s.get("session_id", "s"))
        hist = s.get("action_history", []) or []
        # 来源 agent/实例：AgentGate 在 session_history 里逐会话带上，仅用于展示/脱敏
        sg = build_session_graph(
            hist, session_id=sid,
            agent_id=str(s.get("agent_id") or ""),
            instance_id=str(s.get("instance_id") or ""),
        )
        mg.sessions.append(sg)

    # 当前 session 的 a_next（若 sessions 最后一个是当前 session，附加其历史）
    if a_next:
        # 追加到最后一个 session 图（若其 session_id 为 current）或新开
        last = mg.sessions[-1]
        if last.session_id == "current":
            last.nodes.append(_init_node(
                last.session_id, len(last.nodes),
                str(a_next.get("action_type", "")),
                str(a_next.get("action_detail", "")),
                str(a_next.get("called_at") or "") or None,
                str(a_next.get("agent_id") or "") or "",
                str(a_next.get("instance_id") or "") or "",
            ))
            if len(last.nodes) > 1:
                last.edges.append(BehaviorEdge(src=len(last.nodes) - 2, dst=len(last.nodes) - 1, kind="next"))
        else:
            sg = build_session_graph(
                [], a_next=a_next, session_id="current",
                instance_id=str(a_next.get("instance_id") or ""),
            )
            mg.sessions.append(sg)

    # 跨会话 data 边：共享资源（文件/载体）被先后访问
    _add_cross_data_edges(mg)
    return mg


def _add_cross_data_edges(mg: MultiSessionGraph) -> None:
    """检测跨会话共享资源 → 生成 data 边。

    规则：节点 A 的资源集合与后续节点 B 的资源集合有交集（同一文件/载体），
    且 A、B 属于不同 session → data 边（A → B，数据传播通道）。
    载体文件（/tmp/*.sh 等）权重更高——脚本被写入后执行是典型传播链。

    性能：按资源哈希分组（resource → [node_idx...]），只比较共享同一资源的
    节点对（且跨 session），从 O(N²) 全节点对降为 O(N·R)（R=资源种类）。
    同一节点对共享多个资源时去重（仅建一条 data 边）。
    """
    nodes = mg.all_nodes
    if len(nodes) < 2:
        return
    res_index: dict[str, list[int]] = {}
    for i, n in enumerate(nodes):
        for r in n.resources:
            res_index.setdefault(r, []).append(i)
    seen: set[tuple[int, int]] = set()
    # 同一资源涉及的节点很多时（真实历史里「反复 cat 同一个文件」极常见），
    # 两两配对是 O(n²)：实测 5000 条共享同一资源 = 1250 万次配对、51 秒。
    # 超过阈值后退化成**链式**连接（按时间序相邻的跨 session 对）。
    # taint 传播仍能沿链到达所有节点（传递性），语义不变，边数从 O(n²) 降到 O(n)。
    _PAIRWISE_LIMIT = 64
    for idxs in res_index.values():
        if len(idxs) < 2:
            continue
        if len(idxs) <= _PAIRWISE_LIMIT:
            pairs = ((idxs[a], idxs[b]) for a in range(len(idxs)) for b in range(a + 1, len(idxs)))
        else:
            pairs = ((idxs[k], idxs[k + 1]) for k in range(len(idxs) - 1))
        for i, j in pairs:
            if nodes[i].session_id == nodes[j].session_id:
                continue
            key = (i, j)
            if key in seen:
                continue
            seen.add(key)
            mg.cross_edges.append(BehaviorEdge(src=i, dst=j, kind="data"))
