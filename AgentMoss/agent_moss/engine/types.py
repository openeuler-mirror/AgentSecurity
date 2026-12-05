"""安全检测相关类型定义"""

from dataclasses import dataclass, field


RISK_PRIORITY = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class SecurityJudgment:
    """AgentMoss 安全判断结果"""

    allowed: bool
    reason: str
    risk_level: str = "low"  # "low" | "medium" | "high" | "critical"
    risk_type: str = ""  # 风险类别（如 "file_access", "script_execution" 等）
    confidence: int = 100  # 0-100
    source: str = ""  # 判断来源："heuristic" | "logic_rule" | "llm"
    action_desc: str = ""  # 动作描述
    violated_layers: list[str] = field(default_factory=list)  # 违反的具体层号，如 ["L1.1"], ["L2.1", "L3.1"]
    # 组合式拦截的结构化攻击链（前端可视化用）：
    # {"nodes": [{session_id, seq, stage, action_detail, resources}],
    #  "edges": [{from, to, type, label?}]}
    violation_graph: dict | None = None
    # 兼容旧调用方：反例路径数组 [[session_id, seq, detail, timestamp?, agent?], ...]
    violation_chain: list = field(default_factory=list)
    #: 本次判定的能力降级说明（空 = 全层完整跑过）；由 analyze()/HTTP 层透传。
    degraded: list[str] = field(default_factory=list)
    #: Deny 但建议向用户确认（如 L3 fail_closed：拒绝原因是“分析不可用”，不是确认有风险）。
    ask_recommended: bool = False
    ask_reason: str = ""
    #: 结构化证据（当前 L1 内容扫描产出）：字段/行/列/片段/规则/精度。
    evidence: list[dict] = field(default_factory=list)


#: L3（LLM 语义分析）本次的实际结局。对客户暴露的稳定枚举 ——
#: 内部 ``source`` 有十几种取值且会随实现演进，不适合直接给调用方判断。
L3_OUTCOMES = (
    "ok",                   # L3 正常返回并被采纳
    "reasoning_fallback",   # content 为空、判定取自 reasoning 类字段（判定仍有效）
    "not_reached",          # L1/L2 已给出结论（拦截或白名单放行），未调用 L3
    "skipped",              # L3 未启用或主动跳过（如 prompt 硬预算不够）
    "fail_open",            # L3 调用失败，按 fail_open 放行（**能力降级**）
    "fail_closed",          # L3 调用失败，按 fail_closed 拒绝（**能力降级**）
    "failed_but_blocked",   # L3 调用失败，最终由其他分析层拒绝
    "circuit_open",         # LLM 熔断器打开，未发起请求（**能力降级**）
)


def derive_l3_outcome(judgment: "SecurityJudgment") -> str:
    """由 ``source`` / ``allowed`` 推导本次 L3 结局（供响应与指标使用）。

    放在引擎侧而不是 server 侧：TS 与 Python 各自实现同一映射，两端口径一致
    （对拍见 ``tests/parity`` 与 `dual-parity` 测试）。
    """
    src = (judgment.source or "").lower()
    if src in ("llm", "llm_extracted"):
        return "ok"
    if src == "llm_reasoning_fallback":
        return "reasoning_fallback"
    if src == "llm_failure_fallback":
        return "fail_open" if judgment.allowed else "fail_closed"
    if src == "llm_circuit_open":
        return "circuit_open"
    if src == "llm_failure_with_violation":
        return "failed_but_blocked"
    if src in ("heuristic_and_logic_only", "disabled", "llm_budget_skipped"):
        return "skipped"
    # whitelist_bypass / heuristic* / logic_rule* / formal_engine / brain_rule …
    # 都是「前两层已给出结论，没轮到 L3」。
    return "not_reached"


@dataclass
class HeuristicResult:
    """特征匹配检测结果"""

    hit: bool = False
    matched_patterns: list[str] = field(default_factory=list)
    risk_level: str = "low"
    reason: str = ""
    risk_type: str = ""
    confidence: int = 100  # 0-100，置信度；<80 时不立即 Deny，转交 Layer 2/3 分析
    # 凭据文件规则禁止读写；命中规则名供 coordinator 日志/Brain/LLM prompt 用。
    is_credential: bool = False
    violated_rule: str = ""
    denied_read_path: str = ""  # 原命中的路径规则明确禁止读取时赋值
    #: 命中规则被 Console 标记为「Ask」时的说明（空=不需要询问）。
    #: 当前仍返回 Deny，由 coordinator 转成 SecurityJudgment.ask_recommended / ask_reason。
    ask_reason: str = ""
    #: 命中的内置检测器 id（builtin_* / structural_*），供 detect 补 ask 标签。
    rule_id: str = ""
    #: 结构化证据（L1 内容扫描）：field/line/column/snippet/rule_id/pattern/
    #: precision/scanned_bytes/truncated。只记录实际命中，不影响判定。
    evidence: list[dict] = field(default_factory=list)


@dataclass
class LogicRuleResult:
    """逻辑规则检测结果"""

    hit: bool = False
    violated_rule: str = ""
    risk_level: str = "low"
    reason: str = ""
    risk_type: str = ""
    is_credential: bool = False  # 是否命中凭据文件（凭据文件无论读写都拦截，不进 inline 跳过）
    #: L2 不确定但值得 L3 关注的结构化提示（不拦截，只注入 L3）。
    l3_hint: str = ""
    #: 命中规则被 Console 标记为「Ask」时的说明（空=不需要询问）。
    ask_reason: str = ""


@dataclass
class SkillMatch:
    """匹配到的 Skill"""

    skill_name: str = ""
    relevance: float = 0.0  # 0-1 相关度
    skill_content: str = ""  # Skill 文件内容


@dataclass
class ScriptNode:
    """递归追踪链中的单个脚本节点"""

    script_path: str = ""                          # 脚本绝对路径（resolve 后）
    raw_content: str = ""                          # 原始脚本内容（完整读取）
    preprocessed_content: str = ""                 # 预处理后内容（去注释+去echo+变量展开）
    line_count: int = 0                            # 原始行数
    file_size: int = 0                             # 文件大小（bytes）
    depth: int = 0                                 # 递归深度（0=入口脚本）
    child_paths: list[str] = field(default_factory=list)  # 提取到的子脚本路径
    error: str = ""                                # 读取错误信息
    #: 内容来源：""=磁盘文件，history_write=本会话 write_file 正文（沙箱外部署兜底）。
    content_source: str = ""
    # 「文件存在但内容读不了」（过大 / 权限）—— 与「脚本不存在」本质不同：
    # 前者是**无法分析**（不能当安全放行），后者是"跑也跑不起来"（无所谓）。
    unanalyzable: bool = False

    # L1 扫描结果（CommandPatternScanner 对 preprocessed_content 的扫描结果）
    l1_hit: bool = False
    l1_risk_level: str = ""
    l1_risk_type: str = ""
    l1_reason: str = ""
    l1_matched_patterns: list[str] = field(default_factory=list)
    #: 命中的脚本内规则被标记 Ask 时的说明（空=不需要询问）
    l1_ask_reason: str = ""

    # L2 扫描结果（LogicRulesChecker 对 preprocessed_content 的扫描结果）
    l2_hit: bool = False
    l2_violated_rule: str = ""
    l2_risk_level: str = ""
    l2_risk_type: str = ""
    l2_reason: str = ""

    # 关键词扫描结果（兼容现有 L3 SUSPICIOUS_PATTERNS 流程）
    matched_keywords: list[str] = field(default_factory=list)
    is_suspicious: bool = False
    keyword_risk_level: str = ""
    keyword_risk_reason: str = ""


@dataclass
class ScriptChainAnalysisResult:
    """脚本调用链完整分析结果"""

    nodes: list[ScriptNode] = field(default_factory=list)
    entry_path: str = ""                           # 入口脚本路径
    max_depth_reached: bool = False                # 是否触达递归深度上限
    max_size_reached: bool = False                # 是否触达总大小上限
    max_nodes_reached: bool = False               # 是否触达节点数上限（防链巨大化）
    total_nodes: int = 0                           # 已追踪节点数
    total_size: int = 0                            # 所有文件累计大小（bytes）
    total_lines: int = 0                           # 所有文件累计行数
    has_critical: bool = False                    # 调用链中是否有 critical 级别风险
    has_high: bool = False                        # 调用链中是否有 high 级别风险
    first_hit_node: ScriptNode | None = None      # 第一个命中的节点（用于快速 Deny）
    error: str = ""                               # 全局错误信息