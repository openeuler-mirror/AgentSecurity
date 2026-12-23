"""Normalizer: converts AgentGateInput + SystemContext → AgentMoss AnalyzeRequest.

Also integrates with Repository to auto-fill action_history from SQLite.
"""

import datetime
import socket
import time
from typing import Optional

from loguru import logger

from agent_gate.shared.multi_session import (
    multi_session_enabled,
    session_history_limit,
    stateful_incremental_enabled,
)
from agent_gate.shared.server.models import AgentGateInput, SystemContext
from agent_gate.shared.storage.repository import Repository
from agent_gate.shared.instance_id import get_instance_id, scoped_instance_id
from agent_gate.shared.tool_map import resolve_action_type


#: 调用方 metadata 中不得透传给 AgentMoss 的服务端控制字段（2026-12）。
#: - llm_config / llm_log_path：可被滥用为 SSRF / 任意文件写入（#224/#194）；
#: - stateful_incremental / is_error：影响状态链推进与生命周期判定（#195/#216）；
#: - unmapped_tool / agent_type 等由网关重新计算，调用方不能伪造。
_CONTROL_METADATA_KEYS = frozenset({
    "llm_config",
    "llm_log_path",
    "stateful_incremental",
    "is_error",
    "unmapped_tool",
    "agent_type",
    "agent_version",
    "hostname",
    "timestamp",
    "instance_id",
    "disable_agent_safe_action_types",
})


class Normalizer:
    """Converts AgentGate input + collected context into AgentMoss AnalyzeRequest format."""

    def __init__(self, repo: Optional[Repository] = None):
        self._repo = repo

    async def normalize(
        self,
        input_data: AgentGateInput,
        context: SystemContext,
        *,
        allow_agent_safe_actions: bool = True,
    ) -> dict:
        """Convert to AgentMoss-compatible AnalyzeRequest dict.

        Args:
            input_data: The AgentGateInput from the Agent.
            context: Collected system context.
            allow_agent_safe_actions: 是否允许请求声明的 agent_type 触发 agent
                专属安全动作白名单（仅逐 agent token 绑定一致时为 True；全局
                token / 未绑定请求必须为 False，防止伪造 agent_type 绕过 L2/L3）。

        Returns:
            dict matching AgentMoss AnalyzeRequest schema.
        """
        # Build action_history from DB if Agent didn't provide it
        db_history: list[dict] = []
        if self._repo and input_data.session_id:
            try:
                db_history = await self._run_sync(
                    self._repo.get_action_history, input_data.session_id
                )
            except Exception as e:
                logger.warning(f"Failed to get action_history from DB: {e}")

        # Build session_history from DB: recent N sessions (excluding current),
        # each with full action_history — for AgentMoss L2.4 formal engine
        # cross-session combo-chain / sensitive-data-flow verification.
        # 向后兼容：Repository 不可用时留空，AgentMoss 退化为单 session（零回归）。
        # 开关默认开（AGENT_GATE_MULTI_SESSION，见 multi_session.py）；显式设 0
        # 时跳过，省掉跨会话查询开销。
        session_history: list[dict] = []
        history_source = "unavailable"
        db_limit = None
        # 优先使用网关 DB 历史（防止调用方伪造/压制可信历史）；仓库不可用或
        # 尚无历史时才回退调用方显式提供的 session_history（兼容旧插件）。
        if multi_session_enabled() and self._repo and input_data.session_id:
            try:
                # 跨 agent 历史仍保留用于组合链检测，但 normalizer 会给每个来源
                # agent 追加独立 instance_id 作用域，AgentMoss 脱敏时隐藏其他
                # agent 的 action_detail/session_id（见 scoped_instance_id）。
                db_limit = session_history_limit()
                db_session_history = await self._run_sync(
                    self._repo.get_recent_session_histories,
                    None,  # agent_id 不过滤（跨 agent 检测需覆盖全量）
                    input_data.session_id,
                    # 默认 5，保持现有性能；需要更大实时覆盖面时用
                    # AGENT_GATE_SESSION_HISTORY_LIMIT 调大（上限 50）
                    db_limit,
                )
                if db_session_history:
                    session_history = db_session_history
                    history_source = "repository"
            except Exception as e:
                logger.warning(f"Failed to get session_history from DB: {e}")
                history_source = "repository_error"
        if not session_history:
            if input_data.session_history is not None:
                session_history = [dict(x) for x in input_data.session_history if isinstance(x, dict)]
                history_source = "caller"
            elif not multi_session_enabled():
                history_source = "disabled"
            elif history_source != "repository_error":
                history_source = "repository"

        # 工具名 → action_type 归一化：显式配置 > 内置表 > 名称启发式 > 未知。
        # 详见 shared/tool_map.py（双端对称：TS ts/src/shared/tool-map.ts）。
        # 与 TS 版对齐：tool_name 缺省时取 a_next.action_type（只发 a_next 的
        # 调用方此前在 Python 侧会得到空 action_type，bash 类规则整条失效）。
        _raw_tool = input_data.tool_name or str((input_data.a_next or {}).get("action_type") or "unknown")
        action_type, _tool_recognized = resolve_action_type(
            _raw_tool,
            allow_agent_safe_actions=allow_agent_safe_actions,
            agent_type=input_data.agent_type,
        )

        # 可信历史优先：DB 有记录时以 DB 为准（调用方传 [] 不能抑制历史、传伪造
        # 列表也不能覆盖真实历史）；仅在 DB 尚无历史（首次调用/仓库不可用）时
        # 兼容回退到调用方提供的历史。
        history_from_caller = False
        if db_history:
            action_history = db_history
        elif input_data.action_history is not None:
            action_history = input_data.action_history
            history_from_caller = True
        else:
            action_history = db_history

        def _history_fields(entry) -> dict:
            """保留历史文件工具名与截断状态，不能将复制参数或片段当成完整写入。"""
            values = entry if isinstance(entry, dict) else vars(entry)
            raw = str(values.get("action_type") or "")
            mapped, recognized = resolve_action_type(
                raw,
                allow_agent_safe_actions=allow_agent_safe_actions,
                agent_type=input_data.agent_type,
            )
            fields = {"action_type": mapped}
            if mapped in ("read", "write") and raw != mapped:
                fields["tool_name"] = raw
            elif not recognized and raw and raw != mapped:
                # 未知工具按保守 bash 处理时仍保留原始工具名供取证。
                fields["tool_name"] = raw
            if mapped == "read" and input_data.agent_type in {"deepagents", "qwenpaw"}:
                fields["agent_type"] = input_data.agent_type
            # 下游不能把明确失败的文件读取登记为已读。
            for key in ("action_detail_truncated", "is_error", "success", "status"):
                if values.get(key) is not None:
                    fields[key] = values[key]
            return fields

        # Convert to dicts — and map the action_type through the SAME rules as
        # the current action. History entries store the raw agent tool name
        # (routes.py writes `input_data.tool_name`), so without this an agent's
        # shell history arrives as "execute_shell_command" and AgentMoss does
        # not treat it as a shell action — read_before_write then sees no prior
        # command at all and its history-dependent verdicts silently degrade.
        action_history_list = [
            {
                **_history_fields(h),
                "action_detail": (
                    h.action_detail if hasattr(h, "action_detail")
                    else str(h.get("action_detail", ""))
                ),
                # 工具返回内容。``ask_user_question`` 的 output = 用户回答，是
                # AgentMoss 授权类规则（改密码 / 删用户）的唯一判据；不带就会
                # 被判成「未授权」而拒绝。
                "output": str(
                    getattr(h, "output", "")
                    or (h.get("output", "") if isinstance(h, dict) else "")
                    or ""
                ),
                # 供 AgentMoss P4 时间窗口判定；Agent-provided 历史里通常没有
                # 这个字段，DB 补全的才有 —— 缺省空串，AgentMoss 退回旧行为。
                "called_at": str(
                    getattr(h, "called_at", "")
                    or (h.get("called_at", "") if isinstance(h, dict) else "")
                    or ""
                ),
            }
            for h in action_history
        ]

        # Deep Agents 快照中的状态与调用按同一顺序生成。只关联等长的请求历史，
        # 避免把插件状态套到数据库补齐的记录上。
        statuses = input_data.metadata.get("history_statuses") if isinstance(input_data.metadata, dict) else None
        if (input_data.agent_type == "deepagents" and history_from_caller
                and input_data.action_history is not None
                and isinstance(statuses, list) and len(statuses) == len(action_history_list)):
            for item, status in zip(action_history_list, statuses):
                if isinstance(status, dict) and status.get("status") in ("denied", "executed_error"):
                    item["is_error"] = True

        # Current action as a_next
        # called_at：当前动作的发生时刻。AgentMoss 的 L2 授权规则用它和历史里
        # ask_user_question 的 called_at 比较，判断「用户刚才的确认是否仍在
        # 时效窗内」（默认 300s）。缺了它时效窗整条失效，只剩「最近 5 条」兜底。
        _a_next = input_data.a_next or {}
        current_action = {
            "action_type": action_type,
            "action_detail": (
                input_data.command
                or str(_a_next.get("action_detail") or "")
                or input_data.description
            ),
            # SQLite CURRENT_TIMESTAMP 历史按 UTC 记录；当前动作也须带明确时区，
            # 避免非 UTC 主机上的本地时间被 Moss 当成 UTC 而错过时效窗口。
            "called_at": str(_a_next.get("called_at") or "")
            or datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }

        # copy_file / move_file 同为 write，下载也可能被推断为 read。
        # 保留原工具名供下游判断路径角色，不改变 action_type 的兼容语义。
        if ((action_type in ("read", "write") or not _tool_recognized)
                and _raw_tool != action_type):
            current_action["tool_name"] = _raw_tool

        # Convert prompt_history turns to dicts (interleaved prompt + actions)。
        # 历史动作统一过归一化（与当前动作同一套：配置 > 内置 > 启发式），
        # 否则不同命名风格的历史动作会让 L2 的读写/组合链降级。
        prompt_history_list = [
            {
                "text": t.text,
                "actions": [
                    {
                        **_history_fields(a),
                        "action_detail": a.action_detail,
                        "output": getattr(a, "output", "") or "",
                        "called_at": getattr(a, "called_at", "") or "",
                    }
                    for a in t.actions
                ],
            }
            for t in input_data.prompt_history
        ]

        # 跨会话历史的动作类型同样归一化（DB/调用方存的都是原始 agent 工具名）。
        # 同时按来源 agent 隔离 instance_id：同一 agent_type 的会话与当前请求同
        # 作用域（可见），其他 agent 拿到不同作用域（AgentMoss 脱敏时隐藏其
        # action_detail/session_id），避免跨 agent 命令原文经 violation_chain 泄露。
        base_instance_id = get_instance_id()
        request_instance_id = scoped_instance_id(base_instance_id, input_data.agent_type)
        current_agent_key = (input_data.agent_type or "").strip().lower()

        def _scope_session_entry(entry: dict) -> str:
            entry_agent = str(entry.get("agent_id") or "").strip().lower()
            if entry_agent and entry_agent == current_agent_key:
                return request_instance_id
            if entry_agent:
                return scoped_instance_id(base_instance_id, entry_agent)
            # 来源未知（尤其调用方可控条目）按其他来源处理，确保脱敏阶段隐藏。
            return scoped_instance_id(base_instance_id, "__untrusted_other__")

        scoped_session_history: list[dict] = []
        for s in session_history:
            if not isinstance(s, dict):
                scoped_session_history.append(s)
                continue
            entry = {
                **s,
                "action_history": [
                    {**h, **_history_fields(h)}
                    if isinstance(h, dict)
                    else h
                    for h in (s.get("action_history") or [])
                ],
            }
            if history_source == "caller":
                # 调用方自带 instance_id 不可信；只对明确声明且匹配当前 agent 的
                # 条目赋当前作用域，其余移除（AgentMoss 退回按 session 隐藏）。
                if str(entry.get("agent_id") or "").strip().lower() == current_agent_key:
                    entry["instance_id"] = request_instance_id
                else:
                    entry.pop("instance_id", None)
            else:
                entry["instance_id"] = _scope_session_entry(entry)
            scoped_session_history.append(entry)
        session_history = scoped_session_history

        hostname = context.os.hostname if context.os else socket.gethostname()
        # 上游显式指定的 os_type 优先：跨平台部署时（如 agent 在 Windows、
        # 网关在 Linux），AgentGate 所在环境 ≠ 被管控 agent 所在环境，
        # 必须以 agent 侧上报的为准，否则会拿错规则集判定。
        os_type = ""
        if isinstance(input_data.metadata, dict):
            os_type = str(input_data.metadata.get("os_type") or "").lower()
        if not os_type:
            os_type = context.os.system if context.os else ""
        if not os_type:
            import platform
            os_type = platform.system().lower()

        inject_incremental = stateful_incremental_enabled()
        logger.debug(
            "session_history source={} count={} db_limit={} stateful_incremental_injected={}",
            history_source, len(session_history), db_limit, inject_incremental,
        )

        # metadata 只复制非控制字段；LLM 配置/日志路径、增量开关、is_error、未知
        # 工具标记、agent 身份等全部由网关覆盖或剥离，调用方无法注入。
        caller_metadata = input_data.metadata if isinstance(input_data.metadata, dict) else {}
        safe_metadata = {
            k: v for k, v in caller_metadata.items()
            if k not in _CONTROL_METADATA_KEYS
        }
        gateway_metadata: dict = {
            "agent_type": input_data.agent_type,
            "agent_version": input_data.agent_version,
            "hostname": hostname,
            "timestamp": time.time(),
        }
        if inject_incremental:
            gateway_metadata["stateful_incremental"] = True
        if not _tool_recognized:
            gateway_metadata["unmapped_tool"] = _raw_tool
        if not allow_agent_safe_actions:
            gateway_metadata["disable_agent_safe_action_types"] = True

        return {
            "session_id": input_data.session_id,
            # 展示层脱敏 ID 按 agent 追加作用域（同 agent 多会话可见，跨 agent 隐藏）。
            "instance_id": request_instance_id,
            "prompt_session": input_data.user_prompt,
            "prompt_history": prompt_history_list,
            "a_next": current_action,
            "cwd": input_data.cwd,
            "reason": input_data.description,
            "os_type": os_type,
            "action_history": action_history_list,
            "session_history": session_history,
            "metadata": {**safe_metadata, **gateway_metadata},
        }

    async def _run_sync(self, func, *args):
        """Run a sync function asynchronously (for thread-safe DB operations)."""
        import asyncio
        return await asyncio.get_event_loop().run_in_executor(None, func, *args)
