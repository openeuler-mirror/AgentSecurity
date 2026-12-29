"""FastAPI route handlers for AgentGate service."""

import asyncio
import inspect
import os
import socket
import time
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from loguru import logger
from starlette.concurrency import run_in_threadpool

from ..client import moss_client as moss_client_module
from ..client.moss_client import resolve_moss_gate_token
from . import security as sp
from .dashboard import broadcast_event
from .models import (
    AgentGateInput,
    AgentGateResponse,
    DeleteToolCallsRequest,
    HealthResponse,
    ErrorResponse,
    SessionTraceResponse,
    ToolCallRecord,
)


def get_repo():
    """Dependency: get Repository instance."""
    from ..storage.repository import Repository
    return Repository()


def get_orchestrator():
    """Dependency: get CollectorOrchestrator."""
    from agent_gate.shared.collector import get_orchestrator as _get_orch
    return _get_orch()


async def get_moss_client(request: Request) -> AsyncIterator[moss_client_module.MossClient]:
    """Own the request's client until it is handed to a review task."""
    building = asyncio.get_running_loop().create_task(run_in_threadpool(moss_client_module.MossClient))
    try:
        client = await asyncio.shield(building)
    except asyncio.CancelledError:
        # The constructor can finish in its worker after the request is cancelled.
        try:
            client = await building
        except Exception:
            pass
        else:
            await moss_client_module.close_moss_client(client)
        raise
    try:
        request.state.gate_owned_moss_client = client
        yield client
    finally:
        if request.state.gate_owned_moss_client is client:
            await moss_client_module.close_moss_client(client)


def get_normalizer():
    """Dependency: get Normalizer with repository."""
    from agent_gate.shared.normalizer import Normalizer
    from ..storage.repository import Repository
    return Normalizer(repo=Repository())


router = APIRouter(prefix="/api/v1")


#: 低频回顾触发计数：每 _REVIEW_INTERVAL 条落库触发一次 ``/api/v1/review``。
#: 与 TS 版 ``ts/src/v1/routes.ts::v1ReviewCounter`` **一一对应** —— 此前只有
#: TS 侧实现，Python 侧从未触发过 review（双端不一致，2026-10 补齐）。
_REVIEW_INTERVAL = 100
_review_counter = 0

#: 持有 review 和连接关闭任务的强引用，直到各自完成。
_review_tasks: dict[asyncio.Task[None], moss_client_module.MossClient | None] = {}
_review_close_tasks: set[asyncio.Task[None]] = set()


def _finish_review(task: asyncio.Task[None]) -> None:
    try:
        client = _review_tasks.pop(task)
    except KeyError:
        return
    if client is not None:
        # 完成回调在任务尚未启动就取消时也会执行。
        closing = task.get_loop().create_task(moss_client_module.close_moss_client(client))
        _review_close_tasks.add(closing)
        closing.add_done_callback(_review_close_tasks.discard)
    if not task.cancelled() and (exc := task.exception()) is not None:
        logger.warning("AgentMoss review failed: {!r}", exc)


async def shutdown_reviews() -> None:
    """Cancel reviews and await their client close tasks on the current loop."""
    loop = asyncio.get_running_loop()
    reviews = [task for task in _review_tasks if task.get_loop() is loop]
    for task in reviews:
        task.cancel()
    if reviews:
        await asyncio.gather(*reviews, return_exceptions=True)
        # 已完成的 review 可能还有未执行的完成回调。
        for task in reviews:
            _finish_review(task)
    closures = [task for task in _review_close_tasks if task.get_loop() is loop]
    if closures:
        await asyncio.gather(*closures, return_exceptions=True)


def _maybe_trigger_review(
    moss_client: moss_client_module.MossClient, agent_id: str, repo, *, close_client: bool = False,
) -> bool:
    """每 100 条落库投递一次，成功登记后接管由 Gate 创建的客户端。"""
    global _review_counter
    _review_counter += 1
    if _review_counter % _REVIEW_INTERVAL != 0:
        return False
    review = None
    try:
        review = moss_client.review(agent_id=agent_id, db_path=repo.db_path)
        task = asyncio.create_task(review)
    except Exception as exc:  # noqa: BLE001
        if inspect.iscoroutine(review):
            review.close()
        logger.warning("AgentMoss review scheduling failed: {!r}", exc)
        return False
    _review_tasks[task] = moss_client if close_client else None
    task.add_done_callback(_finish_review)
    return True


def _agent_gate_version() -> str:
    """包版本（与 TS 版 AGENTGATE_VERSION 对齐）。

    此前 HealthResponse.version 硬编码 "0.2.2"，任何版本升级后看板页脚都显示
    错误版本。**源码版本优先**：发行源码仓/开发目录旁边常装着别的
    ``agent-gate-sec`` 分发，只读 metadata 会把 0.9.x 源码报成陈旧版本；
    分发元数据只作为 version.py 缺失时的兜底。
    """
    try:
        from ...version import __version__ as _source_version
        return _source_version
    except Exception:  # noqa: BLE001 - 打包异常时继续尝试分发元数据
        pass
    try:
        from importlib.metadata import version as _pkg_version
        return _pkg_version("agent-gate-sec")
    except Exception:  # PackageNotFoundError / 其他元数据异常
        return "0.0.0-dev"


@router.get("/health", response_model=HealthResponse)
async def health_check(moss_client=Depends(get_moss_client)):
    """Health check endpoint（与 TS 版同构：网关状态 + 版本 + 身后 AgentMoss 状态）。"""
    moss = await moss_client.health()
    # 归属标识由启动方注入：同机多套 AgentGate 时供探测端区分是谁起的服务。
    return HealthResponse(
        instance=os.getenv("AGENT_GATE_INSTANCE", ""),
        version=_agent_gate_version(),
        # 实际监听端口（端口漂移后调用方靠它发现）
        port=int(os.getenv("AGENT_GATE_ACTUAL_PORT") or 0),
        moss_version=moss["moss_version"],
        moss_status=moss["moss_status"],
    )


@router.post("/analyze", response_model=AgentGateResponse)
async def analyze(
    input_data: AgentGateInput,
    request: Request,
    repo=Depends(get_repo),
    orchestrator=Depends(get_orchestrator),
    moss_client=Depends(get_moss_client),
    normalizer=Depends(get_normalizer),
):
    """Main analysis endpoint.

    Receives tool-call data from an Agent, collects system context,
    normalizes the data, calls AgentMoss every time (no decision reuse),
    and returns the security decision.
    """
    start = time.monotonic()
    accepted_at_us = time.time_ns() // 1000 if resolve_moss_gate_token() else None
    # 0'. 与 TS 版对齐：只发 a_next（Python API 格式）的调用方，tool_name/command
    #     从 action_type/action_detail 兜底；两者都有时以顶层字段为准。
    _a_next_in = input_data.a_next or {}
    tool_name = input_data.tool_name or str(_a_next_in.get("action_type") or "unknown")
    command = input_data.command or str(_a_next_in.get("action_detail") or "")
    # 临时排障：记录 OpenDesk 送进来的原始 history（不提交）
    if os.environ.get("AGENT_GATE_DUMP"):
        try:
            import json as _json
            with open(os.environ["AGENT_GATE_DUMP"], "a", encoding="utf-8") as _f:
                _f.write(_json.dumps(input_data.model_dump(), ensure_ascii=False) + "\n")
        except Exception:
            pass

    # 0. 身份绑定：配了 AGENT_GATE_AGENT_TOKENS 时，自报的 agent_type 必须与
    #    凭证一致 —— 否则任何人拿自己的 token 声称是 opendesk，就能把脏数据
    #    写进别人的会话历史（"仿冒 agent"）。
    _principal = getattr(request.state, "principal", "") or ""
    _ok, _who = sp.bind_agent(_principal, input_data.agent_type)
    if not _ok:
        logger.warning("拒绝身份不匹配的请求: principal={} claimed={}", _principal, input_data.agent_type)
        raise HTTPException(status_code=403, detail=_who)
    # 仅逐 agent token 绑定一致的请求可触发 agent 专属安全动作白名单；全局
    # token / 未绑定请求自报 agent_type 不能绕过 L2/L3。
    _allow_agent_safe_actions = sp.agent_safe_actions_trusted(_principal, input_data.agent_type)

    # 1. Register agent & session in SQLite.
    #
    # Identity is taken from what the *caller* reports about itself, not from
    # this gateway's own host. Using socket.gethostname() filed every agent
    # under the gateway's machine name — an agent on another host (a Windows
    # QwenPaw talking to a gateway in WSL) was recorded as coming from the
    # gateway, and two agents of the same type collapsed into a single
    # ``agent_id`` with no way to tell them apart afterwards.
    #
    # Both fields are optional: callers that report nothing keep the previous
    # behaviour (fall back to the gateway's own view).
    metadata = input_data.metadata or {}
    hostname = str(metadata.get("hostname") or "") or socket.gethostname()
    os_type = str(metadata.get("os_type") or "")

    agent_id = repo.get_or_create_agent(
        agent_type=input_data.agent_type,
        hostname=hostname,
        agent_version=input_data.agent_version,
    )
    # 会话所有权校验：已存在的 session 归属其他 agent 时拒绝复用，防止 agent B
    # 向 agent A 的会话注入 tool_call 或覆盖其 user_prompt/cwd/os_type。
    _existing_session = repo.get_session(input_data.session_id)
    if _existing_session:
        _owner_type = str(_existing_session.get("agent_type") or "").strip().lower()
        if _owner_type and _owner_type != (input_data.agent_type or "").strip().lower():
            logger.warning(
                "拒绝跨 agent 会话复用: session={} owner={} caller={}",
                input_data.session_id, _owner_type, input_data.agent_type,
            )
            raise HTTPException(
                status_code=403,
                detail="该会话不属于当前 agent，拒绝跨 agent 复用 session_id",
            )
        _owner_id = str(_existing_session.get("agent_id") or "")
        if _owner_id and _owner_id != agent_id:
            # 同 agent_type 但不同主机：不覆盖原有会话归属/元数据，拒绝写入。
            logger.warning(
                "拒绝跨主机 agent 复用会话: session={} owner_id={} caller_id={}",
                input_data.session_id, _owner_id, agent_id,
            )
            raise HTTPException(
                status_code=403,
                detail="该会话不属于当前 agent 实例，拒绝跨主机复用 session_id",
            )
    repo.get_or_create_session(
        session_id=input_data.session_id,
        agent_id=agent_id,
        cwd=input_data.cwd,
        user_prompt=input_data.user_prompt,
        os_type=os_type,
    )

    # 2. The application factory supplies the cache for asynchronous collection.
    collect_async = getattr(orchestrator, "collect_async", None)
    hostname_cache = getattr(request.app.state, "hostname_cache", None)
    if collect_async is None or hostname_cache is None:
        context = orchestrator.collect()
    else:
        context = await collect_async(hostname_cache)

    # 3. Normalize to AgentMoss format (includes DB action_history lookup)
    moss_request = await normalizer.normalize(
        input_data, context, allow_agent_safe_actions=_allow_agent_safe_actions,
    )

    # 4. Call AgentMoss
    #
    # 每次都真实分析，不复用历史判定。判定依赖的不只是命令文本：策略开关、
    # 单条规则启停、会话历史、脚本文件内容、L3 结果都会改变结论。缓存 Allow
    # 等于赌“这些都没变”，只要漏一项就是漏报；因此这里不再保留决策缓存。
    if accepted_at_us is None:
        moss_result = await moss_client.analyze(moss_request)
    else:
        moss_result = await moss_client.analyze(moss_request, accepted_at_us=accepted_at_us)

    # 5. Write tool_call record
    tool_call_dict = {
        "tool_name": tool_name,
        "command": command,
        "description": input_data.description,
        "cwd": input_data.cwd,
        "action_type": tool_name,
        "action_detail": command or input_data.description,
    }
    tool_call_id = repo.insert_tool_call(
        session_id=input_data.session_id,
        tool_call=tool_call_dict,
        moss_result=moss_result,
    )

    # 6. Write system snapshot (deferred from step 3)
    context_dict = context.model_dump() if hasattr(context, "model_dump") else {}
    repo.insert_system_snapshot(
        session_id=input_data.session_id,
        tool_call_id=tool_call_id,
        context=context_dict,
    )

    elapsed = (time.monotonic() - start) * 1000
    logger.info(
        f"Analysis complete: {tool_name} → {moss_result.get('decision')} "
        f"({elapsed:.1f}ms total)"
    )

    # 7. Broadcast to dashboard WebSocket clients
    broadcast_event({
        "type": "analyze_complete",
        "agent_type": input_data.agent_type,
        "session_id": input_data.session_id,
        "tool_name": tool_name,
        "command": command,
        "decision": moss_result.get("decision", "Deny"),
        "risk_level": moss_result.get("risk_level", ""),
        "analysis_duration_ms": elapsed,
    })

    # 8. 低频回顾（fire-and-forget）：每 N 条落库触发一次，让 AgentMoss 直读
    #     本地存储重建链状态 + 提取待攻击前序。对齐 TS 版 v1/routes.ts；
    #     不阻塞本次响应，失败也不影响已算出的判定。
    owns_moss_client = getattr(request.state, "gate_owned_moss_client", None) is moss_client
    if _maybe_trigger_review(moss_client, agent_id, repo, close_client=owns_moss_client) and owns_moss_client:
        request.state.gate_owned_moss_client = None

    # 兼容已对接 agent：source 继续表示“网关结果来源”（agent_moss /
    # gateway_fail_closed / gateway_gate_protocol_rejected / ...）。
    # AgentMoss 内部判定层来源放到新字段 judgment_source，避免把 heuristic/llm
    # 写进旧 source 破坏客户端逻辑。
    _moss_source = str(moss_result.get("source") or "")
    _is_gateway_source = _moss_source.startswith("gateway_")
    _public_source = _moss_source if (_is_gateway_source or not _moss_source) else "agent_moss"
    _judgment_source = "" if _is_gateway_source else (
        _moss_source if _moss_source not in ("", "agent_moss") else ""
    )
    return AgentGateResponse(
        decision=moss_result.get("decision", "Deny"),
        reason=moss_result.get("reason", ""),
        risk_level=moss_result.get("risk_level", ""),
        risk_type=moss_result.get("risk_type", ""),
        violated_layers=moss_result.get("violated_layers", []),
        evidence=moss_result.get("evidence", []) or [],
        policy=moss_result.get("policy", ""),
        confidence=moss_result.get("confidence", 0),
        analysis_duration_ms=elapsed,
        # 组合式拦截时的攻击链图：与 TS 版同字段，调用方无需再查库。
        violation_graph=moss_result.get("violation_graph"),
        # 能力降级/预警：**透传**给调用方（客户的 agent），不要吞掉
        degraded=moss_result.get("degraded") or [],
        # L3 结局：透传 AgentMoss 的稳定枚举，便于客户直接看「L3 有没有真判」
        l3_outcome=moss_result.get("l3_outcome") or "",
        # L3 异步模式：后台审计任务 ID（实时 decision 是 L1/L2 的结论）
        l3_async_id=str(moss_result.get("l3_async_id") or ""),
        # Deny 但建议询问用户：网关超时/不可用或规则不确定时透传，旧 agent 可忽略
        ask_recommended=bool(moss_result.get("ask_recommended", False)),
        ask_reason=str(moss_result.get("ask_reason") or ""),
        collected_context=context,
        source=_public_source or "agent_moss",
        judgment_source=_judgment_source,
    )


@router.get("/sessions/{session_id}/traces", response_model=SessionTraceResponse)
async def get_session_traces(
    session_id: str,
    request: Request,
    repo=Depends(get_repo),
):
    """Get full tool_call trace for a session."""
    # 跨会话批量访问信号（默认只告警）：这条接口返回用户 prompt + 该会话全部命令，
    # 短时间翻大量 session_id 就是在把别人的历史拼出来。
    _principal = getattr(request.state, "principal", "") or (
        "ip:" + (getattr(request.client, "host", "") or "-")
    )
    _n, _hit = sp.note_session_access(_principal, session_id)
    if _hit:
        if sp.session_sweep_action() == "deny":
            raise HTTPException(status_code=429, detail="会话访问过于集中，疑似批量扫描")
        logger.warning(
            "⚠️ 疑似跨会话扫描: key=%s 窗口内访问了 %d 个不同 session", _principal, _n,
        )

    session = repo.get_session(session_id)
    # 逐 agent token：只能读**自己 agent** 的会话。
    # 无权访问与不存在统一返回 404 + 相同 detail，避免 403/404 差异造成
    # 跨 agent 会话存在性侧信道（session existence oracle）。
    _bound = sp.bound_agent_of(getattr(request.state, "principal", "") or "")
    _not_found = HTTPException(status_code=404, detail="Session not found")
    if not session:
        raise _not_found
    if _bound and (session.get("agent_type") or "").lower() != _bound.lower():
        raise _not_found

    traces_raw = repo.get_session_traces(session_id)
    traces = [ToolCallRecord(**t) for t in traces_raw]

    return SessionTraceResponse(
        session_id=session_id,
        agent_type=session.get("agent_type", ""),
        agent_version=session.get("agent_version", ""),
        status=session.get("status", ""),
        cwd=session.get("cwd", ""),
        user_prompt=session.get("user_prompt", ""),
        created_at=str(session.get("created_at", "")),
        tool_call_count=session.get("tool_call_count", 0),
        tool_calls=traces,
    )


@router.get("/tool_calls")
async def query_tool_calls(
    request: Request,
    session_id: Optional[str] = Query(None),
    agent_id: Optional[str] = Query(None),
    decision: Optional[str] = Query(None),
    risk_level: Optional[str] = Query(None),
    from_time: Optional[str] = Query(None, alias="from"),
    to_time: Optional[str] = Query(None, alias="to"),
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1),
    repo=Depends(get_repo),
):
    """Query tool call records with filters. Returns {total, data} for pagination.

    ``limit`` 超过 500 时**静默截断**（与 TS 侧一致）：此前是 422，但两端行为
    不一致会让同一个客户端在不同实现上表现不同。
    """
    limit = min(limit, 500)
    # 按 session_id 查询同样接入跨会话扫描检测（与 traces/sessionlog 共用策略）；
    # 否则逐个枚举 session_id 可绕过批量访问阈值。
    if session_id:
        _principal = getattr(request.state, "principal", "") or (
            "ip:" + (getattr(request.client, "host", "") or "-")
        )
        _n, _hit = sp.note_session_access(_principal, session_id)
        if _hit:
            if sp.session_sweep_action() == "deny":
                raise HTTPException(status_code=429, detail="会话访问过于集中，疑似批量扫描")
            logger.warning(
                "⚠️ 疑似跨会话扫描: key=%s 窗口内访问了 %d 个不同 session", _principal, _n,
            )
    # 逐 agent token：忽略调用方传的 agent_id，强制按凭证绑定的 agent_type
    # 过滤 —— 否则 agent A 能按 session_id/agent_id 枚举 agent B 的全部记录。
    _bound = sp.bound_agent_of(getattr(request.state, "principal", "") or "")
    if _bound:
        agent_id = None
    total = repo.count_tool_calls(
        agent_id=agent_id,
        agent_type=_bound or None,
        session_id=session_id,
        decision=decision,
        risk_level=risk_level,
        from_time=from_time,
        to_time=to_time,
    )
    records = repo.query_tool_calls(
        agent_id=agent_id,
        agent_type=_bound or None,
        session_id=session_id,
        decision=decision,
        risk_level=risk_level,
        from_time=from_time,
        to_time=to_time,
        offset=offset,
        limit=limit,
    )
    return {
        "total": total,
        "data": [dict(r) for r in records],
    }


# ==================== 会话流（sessionlog）====================
# 与 TS V1 的 /api/v1/sessionlog* 同路径（Python 侧原有 /dashboard/sessionlog*，
# 保留为向后兼容别名，内部复用同一实现）。
@router.get("/sessionlog")
async def api_list_sessionlogs():
    from .dashboard import list_sessionlogs
    return await list_sessionlogs()


@router.get("/sessionlog/{session_id}")
async def api_sessionlog_detail(session_id: str, request: Request):
    from .dashboard import get_sessionlog_flow
    return await get_sessionlog_flow(session_id, request)


@router.get("/agents")
async def get_agents(request: Request, repo=Depends(get_repo)):
    """每个 agent 的会话数 / 调用数（与 TS `agentsRoute` 同构）。

    逐 agent token 只能看到自己的那一条；全局 token 看全部。
    """
    _bound = sp.bound_agent_of(getattr(request.state, "principal", "") or "")
    rows = repo.get_agents_list(_bound or None)
    if not _bound:
        return rows
    # 逐 agent token 只绑定到 agent_type，不能暴露同类型其他主机的 hostname
    # （#225）：按 agent_type 聚合为一条并隐藏 hostname/版本明细。
    agg: dict[str, dict] = {}
    for row in rows:
        key = str(row.get("agent_type") or "")
        item = agg.setdefault(key, {
            "agent_type": key,
            "hostname": "",
            "version": "",
            "session_count": 0,
            "call_count": 0,
        })
        item["session_count"] += int(row.get("session_count") or 0)
        item["call_count"] += int(row.get("call_count") or 0)
        version = str(row.get("version") or "")
        if version and not item["version"]:
            item["version"] = version
    return list(agg.values())


@router.get("/timeline")
async def get_timeline_api(
    request: Request,
    limit: int = Query(100, ge=1, le=500),
    repo=Depends(get_repo),
):
    """按分钟聚合的 Allow/Deny 曲线。全局聚合视图，逐 agent token 一律 403。"""
    if sp.bound_agent_of(getattr(request.state, "principal", "") or ""):
        raise HTTPException(
            status_code=403,
            detail="该凭证绑定到 agent，无权查看全局时间线",
        )
    return repo.get_timeline(limit)


@router.get("/storage_stats")
async def get_storage_stats_api(request: Request, repo=Depends(get_repo)):
    """存储占用统计。全局聚合视图，逐 agent token 一律 403。"""
    if sp.bound_agent_of(getattr(request.state, "principal", "") or ""):
        raise HTTPException(
            status_code=403,
            detail="该凭证绑定到 agent，无权查看存储统计",
        )
    stats = repo.get_storage_stats()
    threshold = float(os.getenv("AGENT_GATE_CLEANUP_THRESHOLD_MB", "100") or "100")
    total_mb = (stats["dbBytes"] + stats["jsonBytes"]) / 1024 / 1024
    return {
        "stats": stats,
        "oversize": total_mb > threshold,
        "thresholdMB": threshold,
    }


@router.delete("/tool_calls")
async def delete_tool_calls_api(
    request: Request,
    body: Optional[DeleteToolCallsRequest] = Body(default=None),
    repo=Depends(get_repo),
):
    """删除 tool_call 记录。破坏性操作：只允许全局 token。

    - 不传 body：清空全部（兼容原有行为）；
    - ``{"ids": [1, 2]}``：只删除指定记录；
    - ``{"ids": []}``：不删除任何记录。
    """
    if sp.bound_agent_of(getattr(request.state, "principal", "") or ""):
        raise HTTPException(
            status_code=403,
            detail="该凭证绑定到 agent，无权清理记录",
        )
    if body is not None and body.ids is not None:
        return {"deleted": repo.delete_tool_calls(body.ids)}
    return {"deleted": repo.clear_tool_calls()}
