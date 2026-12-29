"""API route definitions for AgentMoss (v2: with OS auto-detection and adapter)."""

import asyncio
import os
import time
import logging
import uuid

from fastapi import APIRouter, HTTPException, Query, Request, Response
from pydantic import BaseModel
from ..__version__ import __version__
from ..engine.skill_engine import default_skills_dir
from ..engine.types import RISK_PRIORITY
from ..infra import security_policy as sp
from ..infra.script_diagnostics import ScriptDiagnostics
from .models import (
    AnalyzeRequest,
    AnalyzeResponse,
    GateAnalyzeResponse,
    HealthResponse,
    ReviewRequest,
    ReviewResponse,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1")


def _internal_error(exc: Exception) -> HTTPException:
    """500 错误归一化：默认只回一个 ref，完整堆栈留在服务端日志。

    ``str(e)`` 会把内部路径、配置值、解析片段带进响应体。调用方**本身就是被
    检测对象**，拿到这些可以据此规避（设计说明书 14.4.1 / SEC-10）。
    需要旧行为排查问题时设 ``AGENT_MOSS_ERROR_DETAIL=full``。
    """
    if sp.error_detail_mode() == "full":
        return HTTPException(status_code=500, detail=str(exc))
    ref = uuid.uuid4().hex[:8]
    logger.exception("内部错误（ref=%s）", ref)
    return HTTPException(status_code=500, detail=f"Internal server error (ref: {ref})")


# ==================== Stateful incremental (L2.2 有状态) ====================

def _stateful_finding_disabled_by_policy(finding: dict) -> bool:
    """stateful 增量命中是否被客户场景 policy 的 disabled_formal_properties 放行。

    analyze() 内部的形式化性质已按该列表过滤；stateful 在路由层合并，必须走同一
    放行口径，否则客户明确禁用的属性（如 bank 的 sensitive-data-flow）仍会 Deny。
    """
    property_id = str(finding.get("property_id") or "")
    if not property_id:
        return False
    try:
        from ..infra.runtime_config import is_layer_enabled
        if not is_layer_enabled("scenario_rules_enabled"):
            return False
        from ..scenarios import get_scenario_extensions_multi
        spec = os.getenv("AGENT_MOSS_SCENARIO", "")
        if not spec:
            return False
        ext = get_scenario_extensions_multi(spec)
        policy = getattr(ext, "policy", None) if ext is not None else None
        if policy is None:
            return False
        return property_id in set(getattr(policy, "disabled_formal_properties", []) or [])
    except Exception:  # noqa: BLE001
        return False


def _merge_stateful_denial(result: dict, finding: dict) -> tuple[dict, bool]:
    """归并已确认的增量风险，同时返回该风险是否成为主因。"""
    level = finding.get("risk_level", "high")
    outcome = result.get("l3_outcome")
    stateful_wins = (
        result["decision"] != "Deny"
        or result.get("source") in (
            "llm_failure_fallback", "llm_circuit_open", "llm_failure_with_violation", "llm_budget_skipped",
        )
        or RISK_PRIORITY.get(level, 0) > RISK_PRIORITY.get(result.get("risk_level"), -1)
    )
    merged = dict(result)
    if stateful_wins:
        reason = finding.get("reason") or "有状态增量链判定：组合攻击链命中"
        merged.update(
            decision="Deny",
            reason=reason,
            risk_level=level,
            risk_type="formal_verification",
            source="formal_engine",
            confidence=90,
            policy="",
            violated_policy=f"[formal_verification] {reason}",
        )
        try:
            from ..engine.logic_rules import is_ask_formal_property
            if is_ask_formal_property(str(finding.get("property_id") or "")):
                merged["ask_recommended"] = True
                merged["ask_reason"] = f"性质「{reason}」已标记为命中后建议询问用户"
        except Exception:
            pass
    layers = result.get("violated_layers", [])
    merged["violated_layers"] = list(dict.fromkeys([*layers, "L2.2-stateful"]))
    if outcome in ("fail_open", "fail_closed"):
        merged["l3_outcome"] = "failed_but_blocked"
    logger.info(
        "stateful 增量拦截: property=%s risk=%s final_risk=%s",
        finding.get("property_id", "?"), level, merged.get("risk_level"),
    )
    return merged, stateful_wins


def _stateful_unconfirmed(result: dict, degraded: list[str]) -> dict:
    """Gate 调用无法确认是否已入链：只在这种情况下拒绝，避免重复记账。"""
    reason = "AgentMoss 无法确认本次 Gate 调用是否已入链"
    degraded.append(f"【已降级】{reason}；本次按拒绝处理，避免重复入链。")
    if result["decision"] == "Deny":
        return result
    result = {**result, "policy": ""}
    result.update(
        decision="Deny", reason=reason, risk_type="service_unavailable", risk_level="high",
        ask_recommended=True,
        ask_reason=(
            "无法确认本次 Gate 调用是否已入链；"
            "这是“没查完”而非“确认有风险”，建议向用户确认是否继续。"
        ),
    )
    if result.get("l3_outcome") == "fail_open":
        result["l3_outcome"] = "failed_but_blocked"
    return result


def _stateful_degraded(result: dict, degraded: list[str], detail: str) -> dict:
    """状态层不可用是能力降级，不改变 L1/L2/L3 的判定。"""
    degraded.append(
        f"【已降级】有状态分析不可用（{detail}）："
        "本次动作未参与 L2.2 组合链检测；L1/L2.1/L3 判定不受影响。"
    )
    return result


def _public_formal_result(result: dict, finding: dict | None, instance_id: str, session_id: str,
                          session_history: list[dict]) -> dict:
    """主因与反例可来自不同规则。先选定它们，再为响应和审计生成可见证据。"""
    graph = result.get("violation_graph")
    chain = result.get("violation_chain")
    property_id = (graph or {}).get("property_id")
    static_evidence = bool(chain or graph)
    if not finding and not static_evidence:
        return result
    if finding:
        result, stateful_wins = _merge_stateful_denial(result, finding)
        if stateful_wins:
            property_id = finding.get("property_id")
        incremental_graph = finding.get("graph") or {}
        # 同级命中可用增量反例补全缺失的图；链和图必须共同选取并按同一来源脱敏。
        fills_missing_graph = (
            not graph and finding.get("risk_level", "high") == result.get("risk_level")
            and finding.get("path") and incremental_graph.get("nodes")
        )
        if stateful_wins or not static_evidence or fills_missing_graph:
            chain, graph = finding.get("path"), incremental_graph
            static_evidence = False

    # 静态引擎用 current 指代本次会话；持久化节点总是使用真实会话 ID。
    # 历史会话同名时无法区分，继续按真实会话/实例判定。
    alias = ""
    if static_evidence:
        if not any(s.get("session_id") == "current" for s in session_history):
            alias = "current"
        elif session_id == "current":
            session_id = ""
    public_graph = sp.redact_graph(graph, instance_id, session_id, session_alias=alias)
    result = dict(result)
    result["violation_chain"] = sp.redact_chain(chain, instance_id, session_id, graph=graph, session_alias=alias)
    result["violation_graph"] = public_graph
    if property_id == "sensitive-data-flow" and sp.chain_detail_mode() != "full":
        # 旧快照的 reason 可能引用反例以外的来源，仅使用本次可见的节点。
        nodes = (public_graph or {}).get("nodes", [])
        reason = "敏感数据传播外传：检测到经共享载体外发"
        if len(nodes) >= 2:
            src, dst = nodes[0], nodes[-1]
            reason = (f"敏感数据传播外传：{src['session_id']}#{src['seq']} → "
                      f"{dst['session_id']}#{dst['seq']} 经共享载体外发")
        result["reason"] = reason
        result["violated_policy"] = f"[formal_verification] {reason}"
        if result.get("ask_recommended") and str(result.get("ask_reason") or "").startswith("性质「"):
            # ask_reason 含性质原因，必须与 reason 一起按可见节点重建，避免泄露原始会话/路径。
            result["ask_reason"] = f"性质「{reason}」已标记为命中后建议询问用户"
    return result


def _chain_state_for_agent(agent_id: str):
    """拿到链状态仓储。

    分桶由 ``AGENT_MOSS_CHAIN_SCOPE`` 决定：默认 ``system`` —— 所有 agent 共用
    一个桶（组合攻击针对的是这台服务器，换 agent 分步实施也不能漏）；只有多租户
    部署才切到 ``agent`` 模式。
    """
    from ..engine.formal_engine.chain_state import get_chain_state_store
    from ..infra import security_policy as sp

    store = get_chain_state_store()
    return _AgentState(store, sp.chain_bucket(agent_id))


class _AgentState:
    """轻封装：某 agent 的 chain_state 读写。"""

    def __init__(self, store, agent_id: str):
        self.store = store
        self.agent_id = agent_id

    def apply_incremental(
        self,
        a_next: dict,
        session_id: str,
        is_error: bool = False,
        source_agent: str = "",
        instance_id: str = "",
        trusted_source: bool = True,
    ) -> dict:
        r = self.store.apply_action(
            self.agent_id,
            a_next=a_next,
            session_id=session_id,
            is_error=is_error,
            source_agent=source_agent,
            instance_id=instance_id,
            trusted_source=trusted_source,
        )
        # 容量使用率用于预警，本次是否因容量跳过由增量结果报告。
        _at_capacity = False
        _node_count = 0
        _usage_pct = 0.0
        _max_nodes = 0
        try:
            from ..engine.formal_engine.stateful import _MAX_NODES

            _max_nodes = _MAX_NODES
            _tracker = self.store.load(self.agent_id)
            if _tracker is not None:
                _node_count = len(_tracker.nodes)
                _at_capacity = _node_count >= _MAX_NODES
                _usage_pct = round(_node_count / _MAX_NODES * 100, 1) if _MAX_NODES > 0 else 0.0
        except Exception:  # noqa: BLE001
            pass
        return {
            "matched": r.matched.to_judgment() if r.matched else None,
            "exfil": r.exfil,
            "pending_prefixes": [
                {
                    "chain_id": p.chain_id,
                    "matched": p.matched,
                    "next_stage": p.next_stage,
                    "risk_level": p.risk_level,
                }
                for p in r.pending_prefixes
            ],
            "should_block": r.should_block,
            "skipped_for_capacity": r.skipped_for_capacity,
            "at_capacity": _at_capacity,
            "node_count": _node_count,
            "usage_pct": _usage_pct,
            "capacity": _max_nodes,
        }


# ==================== Brain API ====================

def _get_brain_store():
    from ..brain.rule_store import BrainRuleStore
    return BrainRuleStore()

def _get_brain_skill_manager():
    from ..brain.skill_manager import BrainSkillManager
    skills_dir = default_skills_dir()
    return BrainSkillManager(skills_dir=skills_dir)


class BrainRuleResponse(BaseModel):
    id: str
    layer: int
    rule_type: str
    pattern: str
    scope: str
    confidence: float
    status: str
    explanation: str
    trigger_count: int
    disputed_count: int


class BrainStatsResponse(BaseModel):
    draft: int = 0
    approved: int = 0
    active: int = 0
    disputed: int = 0
    stale: int = 0
    archived: int = 0
    total: int = 0
    by_layer: dict = {}
    pattern_candidates: int = 0


@router.get("/brain/rules")
async def get_brain_rules(
    layer: int | None = Query(None, description="按 layer 过滤 (1 或 2)"),
    status: str = Query("active", description="按状态过滤"),
):
    """获取 Brain 规则（AgentGate 拉取用）"""
    store = _get_brain_store()
    try:
        rules = store.get_active_rules(layer=layer)
        return {
            "rules": [
                {
                    "id": r.id,
                    "layer": r.layer,
                    "rule_type": r.rule_type,
                    "pattern": r.pattern,
                    "scope": r.scope,
                    "confidence": r.confidence,
                    "explanation": r.explanation,
                }
                for r in rules
            ]
        }
    finally:
        store.close()


@router.get("/brain/rules/drafts")
async def get_brain_drafts():
    """获取待审核的 Brain 规则"""
    store = _get_brain_store()
    try:
        drafts = store.get_draft_rules()
        return {
            "drafts": [
                {
                    "id": r.id,
                    "layer": r.layer,
                    "rule_type": r.rule_type,
                    "pattern": r.pattern,
                    "scope": r.scope,
                    "confidence": r.confidence,
                    "explanation": r.explanation,
                    "source_event_ids": r.source_event_ids,
                }
                for r in drafts
            ]
        }
    finally:
        store.close()


@router.post("/brain/rules/{rule_id}/approve")
async def approve_brain_rule(rule_id: str):
    """审核通过 Brain 规则"""
    store = _get_brain_store()
    try:
        store.approve_rule(rule_id)
        return {"status": "approved"}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    finally:
        store.close()


@router.post("/brain/rules/{rule_id}/reject")
async def reject_brain_rule(rule_id: str, reason: str = ""):
    """拒绝 Brain 规则"""
    store = _get_brain_store()
    try:
        store.reject_rule(rule_id, reason)
        return {"status": "rejected"}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    finally:
        store.close()


@router.get("/brain/stats")
async def get_brain_stats():
    """获取 Brain 统计信息"""
    store = _get_brain_store()
    try:
        return store.get_stats()
    finally:
        store.close()


@router.get("/brain/skills")
async def get_brain_skills():
    """获取 Brain Skills"""
    mgr = _get_brain_skill_manager()
    try:
        skills = mgr.get_active_skills()
        return {"skills": skills}
    finally:
        mgr.close()


@router.get("/brain/rules/export")
async def export_brain_rules():
    """导出本地 Brain 规则（预留中心化）"""
    store = _get_brain_store()
    try:
        rules = store.get_rules_for_export()
        return {
            "rules": [
                {
                    "id": r.id,
                    "layer": r.layer,
                    "rule_type": r.rule_type,
                    "pattern": r.pattern,
                    "scope": r.scope,
                    "confidence": r.confidence,
                    "explanation": r.explanation,
                    "origin_node": r.origin_node,
                }
                for r in rules
            ]
        }
    finally:
        store.close()


@router.post("/brain/rules/import")
async def import_brain_rules(rules: list[dict]):
    """导入中心下发规则（预留中心化）"""
    from ..brain.rule_store import BrainRule
    store = _get_brain_store()
    try:
        imported = []
        for r in rules:
            imported.append(BrainRule(
                layer=r.get("layer", 1),
                rule_type=r.get("rule_type", ""),
                pattern=r.get("pattern", ""),
                scope=r.get("scope", "all"),
                confidence=r.get("confidence", 0.9),
                explanation=r.get("explanation", ""),
            ))
        store.import_rules(imported)
        return {"imported": len(imported)}
    finally:
        store.close()


# ==================== 原有 API ====================


@router.get("/l3-async/{task_id}")
async def l3_async_result(task_id: str):
    """L3 异步审计结果（默认关闭；仅开启时会有任务）。

    结果只包含判定/原因/风险等级，不含原始 prompt/历史；接口走常规鉴权。
    """
    from ..engine.l3_async import get_result

    data = get_result(task_id)
    if data is None:
        raise HTTPException(status_code=404, detail="L3 异步任务不存在")
    return data


@router.get("/health", response_model=HealthResponse)
async def health(request: Request):
    """健康检查 + 运行态指标（2026-11 增强）。

    原有字段保持不变（调用方按 status/version/instance 判断）；新增 ``metrics``
    **只在有数据时**出现，且属于附加信息 —— 老客户端解析不受影响（Pydantic 模型
    里给了默认空 dict）。

    指标的意义：
    - ``loop_lag_ms`` / ``loop_lag_max_ms``：事件循环延迟。正常 <10ms；
      持续几百毫秒说明有同步代码在阻塞（2026-11 客户 console 打不开就是这个）。
    - ``pools``：各并发池当前占用。``pool:biz`` 打满 = 新 analyze 会被 503。
    - ``rejected``：进程启动以来的拒绝次数（``busy``=并发池满，``rate_limited``=限流）。
      服务"没崩"不等于"没拒绝"，这两个计数是现场判断的关键（进程重启归零）。
    - ``chain_nodes`` / ``chain_db_bytes``：链状态规模，用于提前发现膨胀。
    """
    metrics: dict = {}
    try:
        from ..infra.loop_monitor import get_loop_monitor

        metrics.update(get_loop_monitor().snapshot())
    except Exception:  # noqa: BLE001
        pass
    try:
        pools = getattr(request.app.state, "pools", None)
        if pools is not None:
            metrics["pools"] = await pools.snapshot()
    except Exception:  # noqa: BLE001
        pass
    try:
        from ..infra.circuit_breaker import get_breaker

        metrics["llm_circuit"] = get_breaker().snapshot()
    except Exception:  # noqa: BLE001
        pass
    # 拒绝计数（2026-12）：现场最常见的误判是「服务没崩 = 并发扛住了」——
    # 实际可能是大量请求在准入层被 503。计数固定输出，方便 perf_doctor 对比。
    try:
        from ..infra import metrics as _m

        rejected = _m.REJECTED_TOTAL.snapshot()
        metrics["rejected"] = {
            reason: int(rejected.get((reason,), 0))
            for reason in ("busy", "rate_limited")
        }
    except Exception:  # noqa: BLE001
        pass
    # L3 并发上限/观测快照（2026-12）：当前上限、在途、建议值。
    try:
        from ..engine.llm_analyzer import get_l3_limiter_snapshot

        metrics["l3_concurrency"] = get_l3_limiter_snapshot()
    except Exception:  # noqa: BLE001
        pass
    # L3 异步审计队列快照（默认关闭，仅开启时出现）。
    try:
        from ..engine.l3_async import snapshot as l3_async_snapshot

        metrics["l3_async"] = l3_async_snapshot()
    except Exception:  # noqa: BLE001
        pass
    # 线程池队列深度（2026-11）：TPS 低时区分「算得慢」还是「排不上队」。
    # 持续 > 0 说明现有线程数不够；持续为 0 但 TPS 低说明单请求太慢。
    try:
        from .app import _executor_queue_depth

        _q = _executor_queue_depth()
        if _q is not None:
            metrics["executor_queue"] = _q
    except Exception:  # noqa: BLE001
        pass
    try:
        from ..engine.formal_engine.chain_state import get_chain_state_store

        store = get_chain_state_store()
        db_path = getattr(store, "db_path", "")
        metrics["chain_db_bytes"] = os.path.getsize(db_path) if db_path and os.path.exists(db_path) else 0
        with store._lock:  # noqa: SLF001 —— 同包内只读快照
            metrics["chain_agents"] = len(store._trackers)  # noqa: SLF001
            metrics["chain_nodes"] = sum(
                len(t.nodes) for t in store._trackers.values()  # noqa: SLF001
            )
        # 容量使用率：触顶后新动作不再入链、组合链检测失效，运维要提前看到
        try:
            from ..engine.formal_engine.stateful import _MAX_NODES

            metrics["chain_capacity"] = _MAX_NODES
            metrics["chain_usage_pct"] = round(
                metrics["chain_nodes"] / _MAX_NODES * 100, 1
            ) if _MAX_NODES > 0 else 0.0
        except Exception:  # noqa: BLE001
            pass
    except Exception:  # noqa: BLE001
        pass
    # status 反映**能力**是否完整，而不只是进程活着（2026-11，用户明确要求
    # 「预警必须能被被动感知」）：
    #   - 链状态接近/达到上限 → 组合链检测这类安全能力会失效，但进程仍然可用
    #   - LLM 熔断打开 → L3 语义分析停止工作
    # 任何探活脚本 / 负载均衡 / 监控平台只看 status 就能发现异常，不需要人去读日志。
    degraded: list[str] = []
    _pct = metrics.get("chain_usage_pct")
    if isinstance(_pct, (int, float)):
        if _pct >= 100:
            degraded.append(
                f"【已降级】链状态缓存达到上限（{metrics.get('chain_nodes')}/"
                f"{metrics.get('chain_capacity')} 节点）：系统会自动归档旧节点并保留最近窗口，"
                "不需要手工 state reset；若持续出现，检查归档目录权限/磁盘空间。"
                "L1/L2.1/L3 正常。详见 docs/deploy/UPGRADE_GUIDE.md"
            )
        elif _pct >= 90:
            degraded.append(
                f"【预警】链状态缓存已用 {_pct}%（{metrics.get('chain_nodes')}/"
                f"{metrics.get('chain_capacity')} 节点）：达到上限后会自动归档旧节点并保留"
                "最近窗口，不会导致组合链检测失效；无需手工 state reset。"
                "详见 docs/deploy/PERFORMANCE_TUNING.md 第 5 节"
            )
    _circuit = metrics.get("llm_circuit") or {}
    if isinstance(_circuit, dict) and _circuit.get("state") == "open":
        degraded.append(
            f"【已降级】LLM 熔断器已打开（连续失败 {_circuit.get('failures')} 次，"
            f"阈值 {_circuit.get('threshold')}）：**L3 语义分析停止工作**，"
            "当前按 AGENT_MOSS_LLM_FAIL_MODE 的既定策略处理"
            "（fail_open 放行 / fail_closed 拒绝），L1/L2 正常。"
            f"处理：检查模型服务是否存活、网络是否通、api_key 是否有效；"
            f"修复后冷却 {_circuit.get('cooldown_sec')} 秒会自动放试探请求恢复，"
            "无需重启。排查步骤见 docs/deploy/LLM_TROUBLESHOOTING.md"
        )
    return HealthResponse(
        status="degraded" if degraded else "healthy",
        degraded=degraded,
        version=__version__,
        instance=os.getenv("AGENT_MOSS_INSTANCE", ""),
        # 实际监听端口（端口被占用自动漂移后，调用方靠它发现新端口）
        port=int(os.getenv("AGENT_MOSS_ACTUAL_PORT") or 0),
        metrics=metrics,
    )


@router.post("/analyze", response_model=AnalyzeResponse | GateAnalyzeResponse)
async def analyze(req: AnalyzeRequest, request: Request, response: Response):
    try:
        from ..engine.analyzer import analyze as run_analysis
        from ..infra.runtime_config import is_layer_enabled
        from ..profiles import get_profile

        gate_call_id = getattr(request.state, "gate_call_id", None)
        if gate_call_id is not None and (
            req.gate_call_id != gate_call_id
            or not sp.valid_gate_call_time(req.gate_call_time_us)
            or type(req.gate_delivery_uncertain) is not bool
        ):
            raise HTTPException(status_code=422, detail="AgentGate 专用请求元数据无效")

        # Step 1: 取字段（原始可观测格式已在 **模型校验前** 适配成标准格式 —— 见
        # models.py::AnalyzeRequest._adapt_observable_format。这里不再分支：
        # 原先的 `is_raw_format(req.model_dump())` 分支是**不可达死代码**，
        # 因为真正的原始 payload 缺少必填的 a_next，会在校验处 422。）
        session_id = req.session_id
        prompt_session = req.prompt_session
        # called_at 一并透传：L2 授权（consent）的时效窗（CONSENT_TTL_SECONDS）
        # 需要「提问时刻」与「本次动作时刻」两侧都有时间戳才生效；缺了它就只剩
        # 「最近 N 条」的距离窗口兜底。
        a_next = {
            "action_type": req.a_next.action_type,
            "action_detail": req.a_next.action_detail,
            "called_at": req.a_next.called_at,
        }
        tool_name = getattr(req.a_next, "tool_name", None)
        if isinstance(tool_name, str) and tool_name:
            a_next["tool_name"] = tool_name
        # ⚠️ 必须透传 output（工具返回 = 用户对 ask_user_question 的回答）。
        # L2 的授权（consent）判定看的是**用户答了什么**（logic_rules.py 的
        # `action.get("output", "")`），不是提问正文。历史 bug：这里只映射
        # name/action_detail，output 被丢掉 → 即使调用方传了用户已确认的回答，
        # 引擎看到的仍是空 → 已授权的改密/删用户被判「未授权」。
        # （TS 路由 routes.ts 早已透传 output，双端在此分叉；2026-10 修正。）
        action_history = [
            {**h.model_dump(), "name": h.action_type} for h in req.action_history
        ]
        reason = req.reason
        os_type = req.os_type
        cwd = req.cwd

        # prompt_history: 完整的交错历史 prompt（可选）。每轮 {"text", "actions"}，
        # 供 L2 意图一致性 / L3 语义分析使用；空则回退单条 prompt_session。
        prompt_history = [
            {"text": t.text, "actions": [{"action_type": a.action_type, "action_detail": a.action_detail} for a in t.actions]}
            for t in req.prompt_history
        ]

        # session_history: 多 session 历史动作（可选），每项 {"session_id",
        # "action_history": [{action_type, action_detail}]}。供 L2.2 形式化引擎
        # 跨会话组合链/敏感数据传播验证；由调用方（含 agentgate）提供。
        session_history = [s.model_dump() for s in req.session_history]

        # agent_id 透传：用于加载三方 agent 定制化规则（agent_moss/agents/<id>/rules.json）
        # 优先顶层 agent_id；为空时兜底从 metadata.agent_type 取（AgentGate V1
        # normalizer 历史上只把 agent_type 塞进 metadata，顶层 agent_id 为空 →
        # 定制规则不生效。AgentGate 已修，此处兜底防御其他只传 metadata 的调用方）。
        agent_id = req.agent_id
        if not agent_id and req.metadata:
            agent_id = str(req.metadata.get("agent_type") or "")

        # 安全（2026-10）：启用「每 agent 一个 token」后，请求声明的 agent_id 必须与
        # token 对应 —— 否则任何人都能声称自己是 xiaoo 并往它的时间线里写东西。
        # 未配置该模式时 principal 为空、bind_agent 恒放行（与历史行为一致）。
        _principal = sp.principal_of(request.headers, request.url.path)
        _bound_ok, agent_id = sp.bind_agent(_principal, agent_id)
        if not _bound_ok:
            raise HTTPException(
                status_code=403,
                detail=f"agent_id 与所持凭证不匹配: {agent_id}",
            )

        # 跨会话批量访问信号（2026-10）：正常 agent 只用自己的会话；拿到 token 的
        # 冒充者为了凑组合链反例路径，常在短时间内声明大量不同 session_id。
        # 默认只告警（不改变任何判定），AGENT_MOSS_SESSION_SWEEP_ACTION=deny 才拦截。
        _sweep_key = _principal or ("ip:" + (getattr(request.client, "host", "") or "-"))
        _sweep_n, _sweep_hit = sp.note_session_access(_sweep_key, session_id)
        if _sweep_hit:
            if sp.session_sweep_action() == "deny":
                raise HTTPException(
                    status_code=429,
                    detail=(
                        f"短时间内访问了 {_sweep_n} 个不同会话，超出阈值 "
                        f"{sp.session_sweep_threshold()}（疑似冒充/扫描）"
                    ),
                )
            logger.warning(
                "⚠️ 跨会话批量访问: key=%s 窗口内 %d 个不同 session（阈值 %d）",
                _sweep_key, _sweep_n, sp.session_sweep_threshold(),
            )

        # Step 2: OS 自动检测
        if not os_type:
            # 统一走 get_profile() 的归一化：Windows→windows、Darwin→macOS、
            # AGENT_MOSS_OS_TYPE 部署级覆盖（鸿蒙无法通过 platform.system() 识别，
            # 必须由部署方显式指定）、其余→linux。旧实现把 macOS 也归成 linux，
            # 导致 macOS/鸿蒙特有规则在调用方未传 os_type 时静默不生效。
            os_type = get_profile().os_type
        else:
            # issue #74/#158：显式 os_type 未知时 fail-closed，不能静默回退 linux
            # 让 Windows/macOS 专属规则失效。
            _ot = str(os_type).strip().lower()
            if _ot in ("darwin", "mac", "macosx", "osx"):
                _ot = "macos"
            elif _ot in ("hmos", "openharmony", "hongmeng"):
                _ot = "harmony"
            if _ot not in ("linux", "windows", "macos", "harmony"):
                raise HTTPException(status_code=422, detail=f"未知的 os_type: {os_type}")
            os_type = _ot

        # 来源实例：仅用于展示层脱敏（同实例不隐藏），不参与判定。
        _provided_instance_id = str(
            (getattr(req, "instance_id", "") or "")
            or ((req.metadata or {}).get("instance_id") or "")
        )
        if sp.auth_enabled():
            _principal = sp.principal_of(request.headers, request.url.path)
            if _principal.startswith("agent:"):
                # 逐 agent token 直连：instance_id 绑定到认证主体，不能伪造其他实例
                instance_id = sp.principal_hash(_principal)
                _trusted_chain_source = False
            else:
                # 网关/全局/console 凭据是受信调用方（默认部署 AgentGate 用全局 token），
                # 允许其透传网关侧生成的实例作用域。
                instance_id = _provided_instance_id
                _trusted_chain_source = True
        else:
            instance_id = _provided_instance_id
            _trusted_chain_source = True

        # Step 3: 获取 OS Profile 并调用分析引擎
        profile = get_profile(os_type)

        # 本次判定的能力降级说明（空 = 全层都完整跑过）
        _degraded: list[str] = []

        # 未识别工具名上报（AgentGate 归一化失败时经 metadata 带过来）：
        # 未知动作不会进入任何安全动作白名单，但依赖 action_type 的 L2 规则
        # （读后写 / 组合链 / 授权）对该工具可能降级——必须让调用方可见，
        # 避免"看起来在防护、实际漏检"。L1（命令内容）与 L3 不受影响。
        _unmapped_tool = ""
        if isinstance(req.metadata, dict):
            _unmapped_tool = str(req.metadata.get("unmapped_tool") or "")
        if _unmapped_tool:
            _degraded.append(
                f"【已降级】工具名 '{_unmapped_tool}' 未识别为标准动作类型："
                "依赖动作类型的 L2 规则（读后写 / 组合链 / 授权）可能未生效；"
                "L1（命令内容）与 L3 正常。可在 AgentGate 配置 AGENT_GATE_TOOL_NAME_MAP "
                f"补充映射（如 {{\"{_unmapped_tool}\": \"read\"}}）。"
            )

        # 请求 ID：一次 analyze 的所有追踪事件共享，便于 grep 串起全过程
        _req_id = uuid.uuid4().hex[:12]
        try:
            from ..infra.trace_log import set_request_id

            set_request_id(_req_id)
        except Exception:  # noqa: BLE001
            pass

        # 追踪日志：完整请求入参（summary=关键字段 / full=含全部历史）
        try:
            from ..infra.trace_log import (
                is_trace_enabled as _te,
                LEVEL_FULL as _LF,
                trace_summary as _ts,
                trace_full as _tf,
            )

            if _te(_LF):
                _tf(
                    "request",
                    session_id=session_id,
                    agent_id=agent_id,
                    scenario_id=os.getenv("AGENT_MOSS_SCENARIO", ""),
                    agent_moss_version=__version__,
                    os_type=os_type,
                    cwd=cwd,
                    action_type=a_next.get("action_type", ""),
                    action_detail=a_next.get("action_detail", ""),
                    reason=reason,
                    prompt_session=prompt_session,
                    action_history=action_history,
                    prompt_history=prompt_history,
                    session_history=session_history,
                    metadata=req.metadata or {},
                )
            else:
                _ts(
                    "request.summary",
                    session_id=session_id,
                    agent_id=agent_id,
                    action_type=a_next.get("action_type", ""),
                    action_detail=a_next.get("action_detail", "")[:200],
                    history_len=len(action_history),
                    prompt_history_len=len(prompt_history),
                    session_history_len=len(session_history),
                )
        except Exception:  # noqa: BLE001
            pass

        start = time.monotonic()
        # Run analysis in a thread pool to avoid blocking the event loop.
        # Without this, the health endpoint and new connections hang while
        # analysis is in progress (synchronous blocking call in async handler).
        loop = asyncio.get_event_loop()
        metadata = req.metadata or {}
        llm_config = metadata.get("llm_config")
        # 严格模式：完全不接受 per-request LLM 配置（默认接受，保持原行为）
        if llm_config and not sp.per_request_llm_enabled():
            logger.info("已忽略请求携带的 metadata.llm_config（AGENT_MOSS_ALLOW_PER_REQUEST_LLM=0）")
            llm_config = None
        llm_log_path = metadata.get("llm_log_path")
        if llm_log_path:
            _lp = str(llm_log_path)
            # issue #223：只接受日志文件后缀，避免覆盖 ~/.bashrc / authorized_keys 等任意文件。
            if not _lp.lower().endswith(".log") or "\n" in _lp or "\r" in _lp or "\0" in _lp:
                logger.warning("忽略 metadata.llm_log_path（必须为 .log 文件）: %r", _lp[:120])
                llm_log_path = None
        diagnostics = None
        if (
            getattr(request.app.state, "script_diagnostics_enabled", False)
            and a_next["action_type"].lower() == "bash"
        ):
            diagnostics = ScriptDiagnostics(session_id=session_id)
        # ⚠️ 必须用关键字参数调用 analyze：analyze 签名含 scenario_id（6abe6c6 在
        # llm_log_path 之前插入），此前按位置传参（14 实参对 15 形参）从第 12 位起
        # 全部右错一位——llm_log_path 被绑成 scenario_id（LLM_PROMPT 日志静默丢失，
        # xiaoO hkl.log 无 [LLM_PROMPT] 行的根因）、prompt_history 被绑成 llm_log_path
        # （open(list) TypeError 被 _log_prompt 吞掉）、session_history 被绑成
        # prompt_history（L2.2 跨会话注入从 HTTP 入口一直失效）。改关键字参数根治。
        def _run_analysis_with_req_id(**_kwargs):
            """在 executor 线程里恢复请求 ID 再调引擎。

            ``run_in_executor`` 的线程**不继承** contextvars，不恢复的话
            引擎层的 L1/L2/L3 trace 事件都没有 req_id，串不起一次请求。

            主分析和增量任务依次执行，各自从提交到工作线程开工的等待计入同一请求。
            """
            nonlocal queued_ms
            _t_start_exec = time.monotonic()
            queued_ms = (_t_start_exec - analysis_submitted) * 1000
            try:
                from ..infra.trace_log import set_request_id

                set_request_id(_kwargs.pop("_req_id", ""))
            except Exception:  # noqa: BLE001
                pass
            try:
                from ..infra import metrics as _m

                _m.ANALYZE_QUEUE_WAIT.observe(max(0.0, queued_ms / 1000.0))
            except Exception:  # noqa: BLE001
                pass
            # 排队超过 1 秒就单独记一条：说明线程池/事件循环是瓶颈，不是计算
            if queued_ms >= 1000:
                logger.warning(
                    "分析请求排队 %.0fms（线程池可能已满，检查 AGENT_MOSS_EXECUTOR_WORKERS）",
                    queued_ms,
                )
            try:
                # Gate 默认请求增量分析，仍须服从服务端 L2 开关。配置可能读盘，在线程池内检查。
                stateful_enabled = (
                    str(metadata.get("stateful_incremental", "")).lower() in ("1", "true", "yes", "on")
                    and is_layer_enabled("L2_logic_rules")
                )
                return run_analysis(**_kwargs), stateful_enabled
            finally:
                # 记录"纯计算耗时"（不含排队），与总耗时对比
                try:
                    from ..infra import metrics as _m

                    _m.ANALYZE_WORK_DURATION.observe(
                        max(0.0, time.monotonic() - _t_start_exec)
                    )
                except Exception:  # noqa: BLE001
                    pass

        queued_ms = 0.0
        analysis_submitted = time.monotonic()
        result, stateful_enabled = await loop.run_in_executor(
            None,
            lambda: _run_analysis_with_req_id(
                session_id=session_id,
                prompt_session=prompt_session,
                action_history=action_history,
                a_next=a_next,
                reason=reason,
                config=None,       # 用默认配置
                cache=None,        # 用默认缓存
                profile=profile,   # OS Profile
                llm_config=llm_config,      # 来自 req.metadata.llm_config
                cwd=cwd,
                agent_id=agent_id,
                scenario_id="",    # 部署级兜底走 env AGENT_MOSS_SCENARIO
                llm_log_path=llm_log_path,  # 来自 req.metadata.llm_log_path（per-request 日志路径）
                prompt_history=prompt_history,   # 交错历史 prompt（可选）
                session_history=session_history,  # 多 session 历史（L2.2 跨会话验证）
                instance_id=instance_id,  # 来源实例（仅展示层脱敏）
                _req_id=_req_id,   # 仅在 executor 线程里恢复 contextvars 用
                script_diagnostics=diagnostics,
                include_l3_diagnostics=True,
                disable_agent_safe_action_types=bool(
                    isinstance(metadata, dict) and metadata.get("disable_agent_safe_action_types")
                ),
            ),
        )
        # 后续归并可能替换 reason/source。此处只记录确实来自 L3 熔断的原因。
        circuit_reason = ""
        if result.get("source") == "llm_circuit_open":
            circuit_reason = str(result.get("_l3_circuit_reason") or result.get("reason") or "")
            if circuit_reason.startswith("LLM 分析失败"):
                circuit_reason = circuit_reason.partition(": ")[2] or circuit_reason
        # ========== L2.2 stateful incremental（有状态实时判定，可选启用） ==========
        # 当前动作补全持久化时间线中的组合链时，有状态违例参与最终风险比较。
        finding = None
        if stateful_enabled:
            from ..engine.formal_engine.stateful import StatefulAnalysisUnavailable, UnconfirmedGateRetry

            state_action = a_next
            if gate_call_id is not None:
                state_action = {
                    **a_next,
                    "_gate_call_id": gate_call_id,
                    "_gate_call_time_us": req.gate_call_time_us,
                    "_gate_delivery_uncertain": req.gate_delivery_uncertain,
                }
            try:
                # 链状态更新涉及同步 SQLite 操作，在线程池中执行。
                _inc_state = _chain_state_for_agent(agent_id)

                def _apply_incremental():
                    nonlocal queued_ms
                    queued_ms += (time.monotonic() - incremental_submitted) * 1000
                    return _inc_state.apply_incremental(
                        state_action,
                        session_id=session_id,
                        is_error=bool(metadata.get("is_error", False)),
                        # 来源：真实 agent（不是桶 key），仅用于链路径取证/展示
                        source_agent=agent_id,
                        instance_id=instance_id,
                        trusted_source=_trusted_chain_source,
                    )

                incremental_submitted = time.monotonic()
                inc = await loop.run_in_executor(None, _apply_incremental)
                # 时间线接近容量上限时预警，只有本次动作被跳过才报告降级。
                _pct = inc.get("usage_pct") or 0
                if inc.get("skipped_for_capacity"):
                    _degraded.append(
                        f"【已降级】链状态时间线已满（{inc.get('node_count')}/"
                        f"{inc.get('capacity')} 节点）：**本次动作未参与 L2.2 组合链检测**"
                        "（L1/L2.1/L3 不受影响，仍在正常工作）。"
                        "影响：跨会话组合攻击（如先下载后执行、先读凭据后外传）可能漏判。"
                        "处理：agent-moss state backup <备份目录> → systemctl stop agent_moss "
                        "→ agent-moss state reset --yes → systemctl start agent_moss；"
                        "或调大 AGENT_MOSS_CHAIN_MAX_NODES 并重启。"
                        "详见 docs/deploy/UPGRADE_GUIDE.md"
                    )
                elif _pct >= 90:
                    _degraded.append(
                        f"【预警】链状态时间线已用 {_pct}%（{inc.get('node_count')}/"
                        f"{inc.get('capacity')} 节点）：**本次判定完整**。"
                        "后续写入可能触发归档。归档失败时，L2.2 组合链检测可能受影响。"
                        "处理（任选其一）：① 备份后重置：agent-moss state backup <备份目录> "
                        "→ 停服 → agent-moss state reset --yes → 起服；"
                        "② 临时扩容：调大 AGENT_MOSS_CHAIN_MAX_NODES 后重启。"
                        "详见 docs/deploy/PERFORMANCE_TUNING.md 第 5 节"
                    )
                if inc["should_block"]:
                    candidates = ([inc["matched"]] if inc["matched"] else []) + inc["exfil"]
                    finding = max(candidates, key=lambda v: RISK_PRIORITY.get(v.get("risk_level", "high"), 0))
            except UnconfirmedGateRetry as e:
                logger.warning("Gate 调用状态无法确认: %s", e)
                result = _stateful_unconfirmed(result, _degraded)
            except StatefulAnalysisUnavailable as e:
                logger.warning("stateful incremental 状态不可用（降级，不阻断）: %s", e)
                _stateful_degraded(result, _degraded, "链状态存储不可用或本次动作超出保留窗口")
            except Exception as e:
                logger.warning("stateful incremental 异常（降级，不阻断）: %s", e)
                _stateful_degraded(result, _degraded, "内部异常")

        if finding and _stateful_finding_disabled_by_policy(finding):
            logger.info(
                "stateful 命中被客户策略放行（disabled_formal_properties）: property=%s",
                finding.get("property_id", "?"),
            )
            finding = None
        result = _public_formal_result(result, finding, instance_id, session_id, session_history)
        _degraded.extend(result.get("degraded") or [])
        duration_ms = (time.monotonic() - start) * 1000

        # ========== L3 结局 → 能力说明（2026-11）==========
        # 客户看板只显示 decision/reason 时，分不清「L3 认真判过的 Allow」和
        # 「L3 挂了按 fail_open 放的 Allow」。这里把 L3 结局翻译成 degraded 说明，
        # 复用客户已有的 degraded 展示，不改他们的前端。
        _l3_outcome = str(result.get("l3_outcome", "") or "")
        _l3_fail_msg = str(result.get("reason", "") or "")[:160]
        if _l3_outcome == "reasoning_fallback":
            _degraded.append(
                "【提示】本次 L3 判定取自模型的 reasoning 字段（content 为空）："
                "**判定结果有效**，但说明模型没把答案写进 content。"
                "频繁出现时请在 config.json 的 llm.extra_body 配置关思考参数根治。"
            )
        elif _l3_outcome == "fail_open":
            _degraded.append(
                f"【已降级】L3 语义分析未完成（{_l3_fail_msg}），本次按 fail_open 放行："
                "**仅 L1/L2 生效，未做语义层检查**。调用方可据此收紧业务权限。"
            )
        elif _l3_outcome == "fail_closed":
            _degraded.append(
                f"【已降级】L3 语义分析未完成（{_l3_fail_msg}），本次按 fail_closed 拒绝："
                "拦截原因是「分析不可用」而非「确认有风险」。修复模型服务后重试可能放行。"
            )
        elif _l3_outcome == "circuit_open":
            circuit_detail = f"（{circuit_reason[:160]}）" if circuit_reason else ""
            _degraded.append(
                f"【已降级】LLM 熔断器打开，本次**未发起 L3 请求**{circuit_detail}。"
                "检查模型服务与网络，冷却后自动试探恢复。"
            )
        # 主动禁用 L3 的 skipped 没有降级说明。预算跳过的说明已从引擎合入。
        # 状态不可用导致的 ``failed_but_blocked`` 提示已在合并判定时添加。

        # 追踪日志：最终判定 + 总耗时
        try:
            from ..infra.trace_log import trace_summary as _ts

            _ts(
                "result",
                session_id=session_id,
                decision=result.get("decision", ""),
                risk_level=result.get("risk_level", ""),
                risk_type=result.get("risk_type", ""),
                reason=result.get("reason", ""),
                violated_layers=result.get("violated_layers", []),
                duration_ms=round(duration_ms, 1),
                # 2026-11：L3 结局（区分「L3 判过」与「L3 挂了放的」）
                l3_outcome=result.get("l3_outcome", ""),
            )
        except Exception:  # noqa: BLE001
            pass

        # Prometheus 指标（2026-11）：判定分布、端到端耗时、各层命中
        try:
            from ..infra import metrics as _m

            _decision = str(result.get("decision", "") or "")
            _risk = str(result.get("risk_level", "") or "")
            # l3_outcome 标签（2026-11）：Grafana 可直接拉「降级放行占比」
            # = rate(analyze_total{decision="Allow",l3_outcome=~"fail_open|circuit_open"}) / rate(analyze_total)
            _m.ANALYZE_TOTAL.inc(
                decision=_decision,
                risk_level=_risk,
                l3_outcome=str(result.get("l3_outcome", "") or ""),
            )
            _m.ANALYZE_DURATION.observe(max(0.0, duration_ms / 1000.0), decision=_decision)
            # 静态与增量 L2.2 都命中时，同一次请求只计入该层一次。
            for _layer in {str(layer).split("-")[0] for layer in result.get("violated_layers", [])}:
                _m.LAYER_HIT_TOTAL.inc(layer=_layer)
        except Exception:  # noqa: BLE001
            pass

        # 慢请求告警（2026-11）：客户现场「越来越慢」只能靠人肉感觉。超过阈值
        # 直接打一条 warning，配合追踪日志能直接看出慢在哪一层。
        try:
            _slow_ms = float(os.getenv("AGENT_MOSS_SLOW_REQUEST_MS", "1000") or "1000")
        except ValueError:
            _slow_ms = 1000.0
        if _slow_ms > 0 and duration_ms >= _slow_ms:
            # 分解：排队（等线程）+ 计算（引擎）。客户 TPS 低时这两个数字决定
            # 是加线程池还是优化算法。
            _work_ms = max(0.0, duration_ms - queued_ms)
            _qdepth = None
            try:
                from .app import _executor_queue_depth

                _qdepth = _executor_queue_depth()
            except Exception:  # noqa: BLE001
                pass
            logger.warning(
                "慢请求: 总 %.0fms = 排队 %.0fms + 计算 %.0fms（阈值 %.0fms）"
                " action_type=%s agent=%s decision=%s 线程池队列=%s",
                duration_ms,
                queued_ms,
                _work_ms,
                _slow_ms,
                a_next.get("action_type", ""),
                agent_id or "-",
                result.get("decision", ""),
                _qdepth if _qdepth is not None else "?",
            )

        # Report enforcement event to AcTrail（fire-and-forget）。
        # 2026-11：原先在事件循环里同步写 SQLite —— 注释写的是 fire-and-forget、
        # 代码却是同步调用。改为丢线程池、不 await：失败只丢一条记录，绝不能
        # 因为审计库慢而拖住判定响应。
        def _report_actrail() -> None:
            try:
                from ..infra.actrail import report_enforcement_event

                report_enforcement_event(
                    trace_id=session_id,
                    decision=result["decision"].lower(),
                    tool_name=a_next.get("action_type", ""),
                    tool_command=a_next.get("action_detail", ""),
                    session_id=session_id,
                    prompt=prompt_session,
                    risk_level=result.get("risk_level", ""),
                    risk_type=result.get("risk_type", ""),
                    reason=result.get("reason", ""),
                    violated_layers=result.get("violated_layers", []),
                    confidence=result.get("confidence", 100),
                    duration_ms=duration_ms,
                )
            except Exception:
                pass  # Non-fatal, never block the response

        try:
            loop.run_in_executor(None, _report_actrail)
        except Exception:
            pass

        response_model = GateAnalyzeResponse if gate_call_id is not None else AnalyzeResponse
        analysis_response = response_model(
            decision=result["decision"],
            reason=result["reason"],
            risk_level=result.get("risk_level", "low"),
            risk_type=result.get("risk_type", ""),
            source=str(result.get("source", "") or ""),
            action_desc=str(result.get("action_desc", "") or ""),
            evidence=result.get("evidence", []) or [],
            violated_layers=result.get("violated_layers", []),
            policy=result.get("policy", ""),
            violated_policy=result.get("violated_policy", ""),
            confidence=result.get("confidence", 100),
            analysis_duration_ms=duration_ms,
            violation_chain=result.get("violation_chain", []) or [],
            violation_graph=result.get("violation_graph"),
            degraded=_degraded,
            l3_outcome=str(result.get("l3_outcome", "") or ""),
            l3_async_id=str(result.get("l3_async_id", "") or ""),
            ask_recommended=bool(result.get("ask_recommended", False)),
            ask_reason=str(result.get("ask_reason") or ""),
            **({"gate_call_id": gate_call_id} if gate_call_id is not None else {}),
        )
        if diagnostics and await diagnostics.write_with_timeout(analysis_response.decision):
            response.headers["X-AgentMoss-Diagnostic-Id"] = diagnostics.request_id
        return analysis_response
    except HTTPException:
        raise  # 鉴权/越界等显式状态码不能被兜底 500 覆盖
    except Exception as e:
        raise _internal_error(e)


@router.post("/review", response_model=ReviewResponse)
async def review(request: Request, req: ReviewRequest):
    """低频全量回顾：seed 全量历史（AgentGate 本地存储直读或显式 sessions）→
    FormalEngine 全量验证 + 提取待攻击前序 → 写回链状态库。

    这是"从开始记录就持续累积前序链"的落点：
    - db_path：AgentGate SQLite/JSON 路径，服务端直读全量 tool_calls（不复制存储）；
    - sessions：显式传入多 session 历史（兜底）；
    - a_next（可选）：seed 后连同当前动作一起判定（模拟一次 advance）。

    ⚠️ **必须在 executor 里跑**（2026-11 修）：本接口要读最多 10 万条
    AgentGate 记录、seed 全量时间线、跑 FormalEngine 全量验证，单次实测
    数百毫秒到数秒。而 AgentGate 是**每 100 次 analyze 自动触发一次**
    ——跑在事件循环上时，客户现场表现为「analyze 一多，console 就打不开、
    随后 503」。与 analyze 同样的处理：整体丢进线程池。

    路径解析与允许目录校验也在工作线程中执行，校验通过后才打开历史文件。
    """
    # 与 /analyze 保持一致：启用 per-agent token 后，请求自报的 agent_id
    # 必须与 token 对应。review 会往该 agent 的链状态桶 seed 历史，不能
    # 让 token A 的调用方声明 agent_id=B 后读写 B 的状态。
    principal = sp.principal_of(request.headers, request.url.path)
    # issue #178/#198：生产鉴权开启时，禁止调用方用内联 sessions 直接污染
    # 共享链状态桶；需要显式部署开关才允许（AgentGate 正常走 db_path 不受影响）。
    if (
        not req.db_path and req.sessions and sp.auth_enabled()
        and os.getenv("AGENT_MOSS_ALLOW_INLINE_REVIEW", "").strip() not in ("1", "true", "yes")
    ):
        raise HTTPException(
            status_code=403,
            detail="鉴权开启时禁止使用内联 sessions 写入链状态（请提供 db_path 或配置 AGENT_MOSS_ALLOW_INLINE_REVIEW=1）",
        )
    bound_ok, bound_agent_id = sp.bind_agent(principal, req.agent_id)
    if not bound_ok:
        raise HTTPException(
            status_code=403,
            detail=f"agent_id 与所持凭证不匹配: {bound_agent_id}",
        )
    bound_agent_id = bound_agent_id or "default"
    if req.agent_id != bound_agent_id:
        req = req.model_copy(update={"agent_id": bound_agent_id})
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _run_review, req)


def _review_seed_limit(store) -> int:
    """单次 review 允许 seed 的动作上限（0 = 不限）。

    基础值来自 ``AGENT_MOSS_REVIEW_MAX_ACTIONS``（默认 5000）。在此之上做
    **自适应兜底**：时间线越接近 10 万上限，seed 上限越收紧 —— 否则一次
    review 持锁几百毫秒会把并发 analyze 全卡住，而且逼近上限时新节点会被
    静默丢弃，seed 再多也没用。

    为什么需要（2026-11）：实测 4 万节点 + seed 1000 条 = 43ms 持锁；
    历史 1 万条就是 400ms。review 是 AgentGate 每 100 次 analyze 自动触发的，
    不设上限等于把客户的历史规模当成了我们的性能假设。
    """
    try:
        base = int(os.getenv("AGENT_MOSS_REVIEW_MAX_ACTIONS", "5000") or "5000")
    except ValueError:
        base = 5000
    if base <= 0:
        return 0
    total_nodes = 0
    try:
        with store._lock:  # noqa: SLF001 —— 同包内只读快照
            total_nodes = sum(len(t.nodes) for t in store._trackers.values())  # noqa: SLF001
    except Exception:  # noqa: BLE001
        return base
    if total_nodes >= 95000:
        return min(base, 200)
    if total_nodes >= 80000:
        return min(base, 1000)
    if total_nodes >= 60000:
        return min(base, 3000)
    return base


def _trim_review_sessions(sessions: list[dict], limit: int) -> tuple[list[dict], int]:
    """限制 seed 的动作总数，**保留最近的**，返回 (裁剪后, 丢弃条数)。

    历史按时间升序，从最老的丢：跨会话组合链真正关心的是"最近这段时间
    发生了什么"，十年前的一条无关命令对判定没有帮助，还会把时间线撑满。
    """
    total = sum(len(s.get("action_history") or []) for s in sessions)
    if limit <= 0 or total <= limit:
        return sessions, 0
    drop = total - limit
    out: list[dict] = []
    for s in sessions:
        actions = list(s.get("action_history") or [])
        if drop <= 0:
            out.append({**s, "action_history": actions})
            continue
        if len(actions) <= drop:
            drop -= len(actions)
            continue
        actions = actions[drop:]
        drop = 0
        out.append({**s, "action_history": actions})
    return out, total - limit


_REVIEW_HISTORY_KEYS = frozenset((
    "_gate_call_id", "_gate_call_time_us", "_gate_delivery_uncertain", "_gate_protocol_rejected",
    "_sqlite_review_rank",
))


def _inline_review_sessions(sessions: list[dict]) -> list[dict]:
    """Remove server-owned review metadata from caller-supplied history."""
    cleaned = []
    for session in sessions:
        history = session.get("action_history")
        if isinstance(history, list):
            session = {
                **session,
                "action_history": [
                    {key: value for key, value in action.items() if key not in _REVIEW_HISTORY_KEYS}
                    if isinstance(action, dict) else action
                    for action in history
                ],
            }
        cleaned.append(session)
    return cleaned


def _load_review_sessions(req: ReviewRequest, *, limit: int = 0) -> list[dict]:
    if not req.db_path:
        return _inline_review_sessions(req.sessions)

    from .agent_gate_reader import load_agent_gate_sessions

    source_path = os.path.realpath(os.path.expanduser(req.db_path))
    if not sp.path_within(source_path, sp.review_roots()):
        raise HTTPException(
            status_code=403,
            detail=(
                "db_path 不在允许读取的目录内；标准 AgentGate 部署无需配置，"
                "自定义路径请加入 AGENT_MOSS_REVIEW_PATHS"
            ),
        )
    try:
        sessions = load_agent_gate_sessions(source_path, limit=limit, include_review_rank=True)
    except FileNotFoundError:
        sessions = None
    if sessions:
        return sessions

    # A missing or empty source can only use actions supplied in this request.
    backup = []
    for session in _inline_review_sessions(req.sessions):
        history = session.get("action_history")
        if not isinstance(history, list):
            continue
        actions = [
            action for action in history
            if isinstance(action, dict) and isinstance(action.get("action_detail"), str)
            and action["action_detail"].strip()
        ]
        if actions:
            backup.append({**session, "action_history": actions})
    if sessions is None:
        if not backup:
            raise HTTPException(status_code=404, detail="指定的回顾路径不存在")
        logger.warning("回顾路径不存在，使用请求中的 sessions: agent=%s", req.agent_id or "default")
    return backup


def _run_review(req: ReviewRequest) -> ReviewResponse:
    """在线程池中选择历史来源、更新链状态并验证。"""
    try:
        from ..engine.formal_engine import FormalEngine
        from ..engine.formal_engine import chain_state

        agent_id = req.agent_id or "default"
        _review_t0 = time.monotonic()
        try:
            from ..infra.trace_log import trace_summary as _ts

            _ts(
                "review.request",
                agent_id=agent_id,
                db_path=req.db_path or "",
                inline_sessions=len(req.sessions or []),
                has_a_next=bool(req.a_next),
            )
        except Exception:  # noqa: BLE001
            pass
        # Limit the SQLite query before grouping. Read existing in-process
        # capacity without creating a state store for invalid/missing sources.
        _seed_limit = _review_seed_limit(chain_state._store)  # noqa: SLF001
        sessions = _load_review_sessions(req, limit=_seed_limit)
        store = chain_state.get_chain_state_store()
        # 限制单次 seed 的规模（可配置 + 按时间线水位自适应收紧）
        sessions, _dropped = _trim_review_sessions(sessions, _seed_limit)
        if _dropped:
            logger.warning(
                "review seed 超过上限（%d 条），丢弃最老的 %d 条；"
                "当前 agent=%s（可用 AGENT_MOSS_REVIEW_MAX_ACTIONS 调整）",
                _seed_limit, _dropped, agent_id or "-",
            )
        # 与实时链路同一个桶：review 全量读到的历史要写进增量引擎之后会读的位置，
        # 否则"谁触发 review 谁才有跨 agent 历史"的不一致会一直存在。
        # ⚠️ seed 必须持锁（seed_and_save）：它修改的是内存缓存里的同一个 tracker，
        # 并发的 apply_action 正在持锁推进同一条时间线，锁外 seed 会丢节点。
        state_sessions = []
        for session in sessions:
            history = [
                action for action in session.get("action_history") or []
                if not (isinstance(action, dict) and action.get("_gate_protocol_rejected") is True)
            ]
            if history:
                state_sessions.append({**session, "action_history": history})
        added, tracker = store.seed_and_save(sp.chain_bucket(agent_id), state_sessions)
        try:
            from ..infra.trace_log import trace_summary as _ts

            _ts(
                "review.seed",
                agent_id=agent_id,
                sessions=len(sessions),
                seeded_nodes=added,
                total_nodes=len(tracker.nodes),
                elapsed_ms=round((time.monotonic() - _review_t0) * 1000, 1),
            )
        except Exception:  # noqa: BLE001
            pass

        # issue #60：非 db_path 来源的回顾用 ChainStateStore 累积时间线做全量验证
        # （包含历史累积状态，不再只看本次请求片段），让 P3-P8 也能消费累积状态。
        # db_path 来源保持既有语义（用本次读取的 sessions；无历史时按空 sessions 验证）。
        verify_sessions = sessions
        if not req.db_path and tracker.nodes:
            # 旧状态与本次 seed 用同一动作上限，避免验证整条时间线。
            nodes = tracker.nodes[-_seed_limit:] if _seed_limit > 0 else tracker.nodes
            verify_sessions = [{
                "session_id": tracker.agent_id,
                "action_history": [
                    {"action_type": n.action_type, "action_detail": n.action_detail} for n in nodes
                ],
            }]

        verified = True
        violations: list[dict] = []
        if verify_sessions or (req.db_path and req.a_next):
            full = FormalEngine().verify(
                sessions=verify_sessions,
                a_next=(
                    {"action_type": req.a_next.action_type, "action_detail": req.a_next.action_detail}
                    if req.a_next else None
                ),
            )
            verified = full.verified
            violations = [
                {"property_id": v.property_id, "reason": v.reason, "risk_level": v.risk_level, "path": v.path}
                for v in full.violations
            ]

        # 3. 提取待攻击前序（写回状态库的"前序链"概念）
        pending = [
            {"chain_id": p.chain_id, "matched": p.matched, "next_stage": p.next_stage, "risk_level": p.risk_level}
            for p in tracker.pending_prefixes
        ]

        # 4. 数据驱动发现：跨 session 频繁危险组合（预置链外的新形态）
        #    复用 verify_sessions（本次 seed 的历史），低频挖掘，不进实时路径。
        discovered = []
        if sessions:
            from ..engine.formal_engine.pattern_miner import mine_dangerous_patterns
            discovered = mine_dangerous_patterns(
                sessions,
                min_sup=2,
            )

        # 5. 结果出口（2026-10）：review 是 fire-and-forget，调用方（AgentGate）
        #    只检查 HTTP 状态码、不解析响应体 —— 违规结果此前**没有任何出口**，
        #    全量范围内的 P3–P8 等于静默漏报。这里至少落一条 warning，让
        #    "历史上存在完整攻击链"这件事可见。
        if violations:
            logger.warning(
                "全量回顾发现性质违规: agent=%s count=%d properties=%s",
                agent_id or "-", len(violations),
                ", ".join(str(v.get("property_id", "?")) for v in violations[:8]),
            )
        elif not verified:
            logger.warning("全量回顾 verified=False 但未返回 violation 明细: agent=%s", agent_id or "-")

        try:
            from ..infra.trace_log import trace_summary as _ts

            _ts(
                "review.result",
                agent_id=agent_id,
                verified=verified,
                violations=len(violations),
                violation_properties=[v.get("property_id", "") for v in violations[:10]],
                pending_prefixes=len(pending),
                discovered_patterns=len(discovered),
                state_nodes=len(tracker.nodes),
                total_elapsed_ms=round((time.monotonic() - _review_t0) * 1000, 1),
            )
        except Exception:  # noqa: BLE001
            pass

        return ReviewResponse(
            agent_id=agent_id,
            seeded_nodes=added,
            verified=verified,
            violations=violations,
            pending_prefixes=pending,
            state_nodes=len(tracker.nodes),
            discovered_patterns=discovered,
        )
    except HTTPException:
        raise  # 鉴权/越界等显式状态码不能被兜底 500 覆盖
    except Exception as e:
        raise _internal_error(e)
