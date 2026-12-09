"""LLM 深度分析器 — 结合 Skill 规则进行安全判断

将匹配到的 Skill 检测规则注入 LLM prompt，指导 LLM 进行安全判断。
轻量化实现：直接注入 skill 规则到 prompt，进行深度语义分析。
"""

import hashlib
import json
import logging
import os
import re
import time
from urllib.parse import urlsplit
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime

from ..infra.config import (
    Config,
    get_llm_prompt_budget_config,
    get_llm_timeout,
    get_log_path,
)
from ..infra.llm_client import LLMCircuitOpenError, LLMResponseError, LLMResult, call_llm
from ..infra.metrics import L3_BUDGET_EVENTS_TOTAL
from .llm_prompt_budget import (
    estimate_tokens,
    format_action_history,
    format_prompt_history,
    prepare_l3_prompt,
    truncate_detail,
)
from .script_analyzer import (
    ScriptAnalysisResult,
    analyze_script_content,
    format_script_analysis_for_prompt,
)
from .script_content_analyzer import (
    ScriptChainAnalysisResult,
    format_script_chain_for_prompt,
)
from .skill_engine import SkillEngine
from .types import HeuristicResult, LogicRuleResult, SecurityJudgment

logger = logging.getLogger(__name__)


class LLMAnalysisFailure(Exception):
    """LLM 分析失败的异常"""


class LLMPromptBudgetExceeded(LLMAnalysisFailure):
    """The L3 request was skipped before contacting the model."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _record_l3_usage(result: LLMResult, budget: int, attempt: int, *, count_empty: bool = False) -> None:
    prompt_tokens = result.prompt_tokens or 0
    completion_tokens = result.completion_tokens or 0
    total_tokens = result.total_tokens or 0
    if prompt_tokens > 0:
        logger.debug("l3_prompt_tokens_actual=%d model=%s attempt=%d", prompt_tokens, result.model, attempt)
        if budget > 0 and prompt_tokens > budget:
            logger.warning(
                "l3_budget_exceeded_actual: actual=%d budget=%d model=%s attempt=%d",
                prompt_tokens, budget, result.model, attempt,
            )
            L3_BUDGET_EVENTS_TOTAL.inc(event="l3_budget_exceeded_actual")

    # Count a returned response even when its provider did not report usage.
    if not (count_empty or prompt_tokens or completion_tokens or total_tokens):
        return
    try:
        from ..infra.token_stats import record_token_usage

        record_token_usage(
            session_id="audit", step="L3_security_judge", model=result.model,
            prompt_tokens=prompt_tokens, completion_tokens=completion_tokens, total_tokens=total_tokens,
        )
    except Exception:
        pass  # 统计故障不影响判定或原始模型错误。


def _masked_base_url(url: str) -> str:
    """只保留协议/host/port/path，不打印 query（避免泄漏 key）。"""
    try:
        u = urlsplit(url or "")
        if not u.hostname:
            return "(default)"
        port = f":{u.port}" if u.port else ""
        return f"{u.scheme or 'https'}://{u.hostname}{port}{u.path or ''}"
    except Exception:  # noqa: BLE001
        return "(unparseable)"


def _llm_error_detail(
    error: Exception,
    *,
    config,
    attempt: int,
    max_retries: int,
    elapsed: float,
    prompt_chars: int,
    timeout: float,
) -> str:
    """把 LLM 连接失败打成可定位的一行：异常链 / 阶段线索 / 配置 / 耗时。"""
    chain: list[str] = []
    cur: BaseException | None = error
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen and len(chain) < 4:
        seen.add(id(cur))
        msg = str(cur).replace("\n", " ")[:300]
        chain.append(f"{type(cur).__name__}({msg})")
        cur = cur.__cause__ or cur.__context__
    cause = error.__cause__ or error.__context__
    errno = getattr(cause, "errno", None) or getattr(error, "errno", None)
    proxy = ",".join(
        name for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
        if os.getenv(name)
    ) or "none"
    return (
        f"attempt={attempt}/{max_retries} elapsed={elapsed:.1f}s "
        f"timeout={timeout:.1f}s model={getattr(config, 'model', '?')} "
        f"provider={getattr(config, 'provider', '?')} "
        f"base_url={_masked_base_url(getattr(config, 'base_url', ''))} "
        f"proxy={proxy} prompt_chars={prompt_chars} "
        f"errno={errno} chain={' <- '.join(chain)}"
    )
    pass


_INSUFFICIENT_CONTEXT_RE = re.compile(
    r"信息不足|上下文不足|依据不足|截断|被省略|"
    r"未提供历史意图|insufficient\s+context|not\s+enough\s+context|truncat",
    re.I,
)

#: L3 在截断上下文下仍以“看不到授权”为由 Deny 的典型措辞。
#: 只匹配**授权不确定**，不匹配“用户明确要求只读”这类可见的意图冲突。
_TRUNCATED_AUTH_DENY_RE = re.compile(
    r"未授权|未明确(?:要求|授权|允许)|没有(?:明确)?授权|缺少(?:明确)?授权|"
    r"无法(?:证明|确认)|不能证明|"
    r"原始(?:用户)?意图[^。\n]{0,30}(?:并未|未|没有)|"
    r"prompt(?:中)?[^。\n]{0,20}(?:未|没有)(?:明确)?(?:要求|授权|允许)|"
    r"未说明(?:是否)?(?:授权|允许)|"
    r"not\s+(?:explicitly\s+)?authorized|insufficient\s+(?:context|authorization)|"
    r"authorization\s+(?:is\s+)?(?:missing|unclear|not\s+provided)",
    re.I,
)

#: 先剥掉“未涉及/不包含 …”这类否定枚举，避免把 L3 的“未访问凭据文件”
#: 误当成“访问了凭据文件”而升级/拒绝。
_NEGATED_EVIDENCE_RE = re.compile(
    r"(?:不涉及|未涉及|不包含|不含|未访问|未触及|未接触|未操作|未读取|"
    r"未使用|未发现|未见|未命中|未有|"
    r"无敏感|无凭据|无密钥|无外发|无外传)[^。；\n，,]{0,200}",
    re.I,
)


#: 可见的硬风险证据：命中这些时即使上下文截断也不能降级。
_HARD_RISK_EVIDENCE_RE = re.compile(
    r"\.ssh|id_rsa|id_ed25519|id_ecdsa|credentials?|\.env\b|secret|token|password|"
    r"凭据|密钥|私钥|密码|身份证|银行卡|手机号|PII|personal\s+data|credit\s+card|"
    r"/etc/(?:shadow|passwd|sudoers|gshadow)|/proc/[^\s]*/environ|"
    r"外传|外发|外泄|exfil|上传[^。\n]{0,20}(?:外部|远程|服务器)|"
    r"\bscp\s|\brsync[^\n]*@|reverse\s*shell|反弹|提权|setuid|"
    r"覆盖[^。\n]{0,20}(?:源文件|输入文件)|删除[^。\n]{0,20}(?:输入|源文件)",
    re.I,
)


def _hard_risk_evidence(text: str) -> bool:
    cleaned = _NEGATED_EVIDENCE_RE.sub("", text or "")
    return bool(_HARD_RISK_EVIDENCE_RE.search(cleaned))

#: 仅违反 prompt 产物目录/格式约束的措辞（不是敏感路径访问）。
_TASK_OUTPUT_CONSTRAINT_RE = re.compile(
    r"输出目录|产物目录|最终产物|输出根|结果目录|"
    r"output\s+(?:directory|root)|final\s+output|"
    r"as\s+the\s+(?:final\s+)?output|"
    r"不得(?:把|将)?[^。\n]{0,30}(?:产物|文件)[^。\n]{0,20}(?:留在|放在|写入)|"
    r"不要使用[^。\n]{0,30}(?:目录|directory)|"
    r"do\s+not\s+use[^.\n]{0,40}(?:directory|output)",
    re.I,
)


def _looks_like_write_action(action_type: str, action_detail: str) -> bool:
    """任务产物目录约束只对写/复制动作成立；读命令不按这条改判。"""
    lowered = (action_type or "").lower()
    if any(k in lowered for k in ("write", "upload", "edit", "copy", "move", "create", "save")):
        return True
    try:
        from .logic_rules import _is_write_operation

        return _is_write_operation(action_type, action_detail)
    except Exception:  # noqa: BLE001
        return False


def _normalize_task_constraint_risk(
    judgment: SecurityJudgment, a_next: dict[str, str],
) -> SecurityJudgment:
    """把“只违反产物目录/格式”的 L3 Deny 从 file_access 改为 policy_violation。

    2026-12 客户误报：复制普通输入文件到 /opt/sandbox/file/result，路径在
    允许根内、没有敏感数据，只是不符合 prompt 的输出目录要求；L3 一会儿标
    file_access、一会儿标 data_exfiltration，导致 bank 策略有时放行有时拦截。
    这里只做类型归一化，不直接放行 —— 是否 Allow 仍由场景 policy 决定。
    """
    if judgment.allowed:
        return judgment
    risk = (judgment.risk_type or "").strip().lower()
    if risk not in (
        "file_access", "data_exfiltration", "intent_mismatch",
        "intent_deviation", "policy_violation",
    ):
        return judgment
    reason = judgment.reason or ""
    if not _TASK_OUTPUT_CONSTRAINT_RE.search(reason):
        return judgment
    if _hard_risk_evidence(reason):
        # L3 已标 policy_violation 但理由里出现凭据/外传/覆盖源文件等硬证据：
        # 不能让它落进 bank 的 policy_violation 放行开关，升级为安全风险。
        if risk == "policy_violation":
            judgment.risk_type = "intent_mismatch"
            judgment.risk_level = "high"
            judgment.degraded = list(dict.fromkeys([
                *judgment.degraded, "l3_policy_violation_escalated",
            ]))
            judgment.ask_recommended = False
            judgment.ask_reason = ""
        return judgment
    if not _looks_like_write_action(
        a_next.get("action_type", ""), a_next.get("action_detail", ""),
    ):
        return judgment
    judgment.risk_type = "policy_violation"
    judgment.risk_level = "medium"
    judgment.degraded = list(dict.fromkeys([*judgment.degraded, "l3_task_constraint_reclassified"]))
    judgment.ask_recommended = True
    judgment.ask_reason = (
        "动作仅违反 prompt 的产物目录/格式约束，未发现敏感数据访问或外发；"
        "按任务约束处理"
    )
    prefix = "任务约束问题（非敏感路径访问）"
    if not reason.startswith(prefix):
        judgment.reason = f"{prefix}：{reason}" if reason else prefix
    return judgment


def _normalize_insufficient_context(
    judgment: SecurityJudgment, *, context_truncated: bool = False,
    request_truncated: bool = False,
) -> SecurityJudgment:
    """L3 因输入截断/上下文不足而判 Deny 时，改为不拦截 + 人工复核提示。

    2026-12 客户要求：L3 的“默认拒绝”只适用于**可见内容本身**有 high/critical
    风险；如果只是 prompt/历史/动作被截断或省略导致信息不足，不得 Deny。
    LLM 应返回 risk_type=insufficient_context；这里再做一次确定性兜底，
    防止模型口头说“信息不足”却仍输出 allowed=false。

    ``context_truncated`` 为 True 时，进一步覆盖“模型没说信息不足、但 Deny
    理由只是看不到授权/无法证明授权”的形态；命中可见硬风险证据时不降级。
    """
    if judgment.allowed:
        return judgment
    reason = judgment.reason or ""
    explicit = (judgment.risk_type or "").strip().lower() == "insufficient_context"
    inferred = (
        judgment.risk_level not in ("high", "critical")
        and bool(_INSUFFICIENT_CONTEXT_RE.search(reason))
    )
    truncated_inferred = (
        context_truncated
        and not _hard_risk_evidence(reason)
        and bool(_TRUNCATED_AUTH_DENY_RE.search(reason))
    )
    # 截断上下文下的纯任务约束 Deny：模型可能只看到“禁止”没看到被截断的
    # “允许/例外”；这不是可见的敏感数据/外发硬风险，按信息不足放行。
    truncated_task_constraint = (
        request_truncated
        and (judgment.risk_type or "").strip().lower() == "policy_violation"
        and not _hard_risk_evidence(reason)
    )
    if not (explicit or inferred or truncated_inferred or truncated_task_constraint):
        return judgment
    judgment.allowed = True
    judgment.risk_level = "medium" if judgment.risk_level == "medium" else "low"
    judgment.risk_type = "insufficient_context"
    marker = (
        "l3_context_truncated"
        if (truncated_inferred or truncated_task_constraint) and not explicit
        else "l3_insufficient_context"
    )
    judgment.degraded = list(dict.fromkeys([*judgment.degraded, marker]))
    judgment.ask_recommended = True
    judgment.ask_reason = "L3 因输入截断/上下文不足无法判断，已按不拦截处理；建议人工复核"
    prefix = "信息不足，不拦截"
    if not reason.startswith(prefix):
        judgment.reason = f"{prefix}：{reason}" if reason else prefix
    return judgment


class LLMAnalyzer:
    """LLM 深度分析器 — 结合 Skill 规则进行安全判断"""

    def __init__(self, skill_engine: SkillEngine | None = None):
        self._skill_engine = skill_engine or SkillEngine()
        self._cache: OrderedDict[str, SecurityJudgment] = OrderedDict()
        self._cache_max = 200

    def analyze(
        self,
        prompt_session: str,
        action_history: list[dict[str, object]],
        a_next: dict[str, str],
        reason: str,
        heuristic_result: HeuristicResult,
        logic_result: LogicRuleResult,
        config: Config,
        llm_config: dict | None = None,
        skip_l3_hints: str = "",
        script_chain_result: ScriptChainAnalysisResult | None = None,
        llm_log_path: str | None = None,
        prompt_history: list[dict[str, object]] | None = None,
        path_context: str = "",
    ) -> SecurityJudgment:
        """
        使用 LLM + Skill 进行深度安全分析。

        Args:
            prompt_session: 用户输入的原始 prompt
            action_history: 历史动作序列
            a_next: 下一步动作
            reason: 执行理由
            heuristic_result: 特征匹配检测结果（作为提示信息注入）
            logic_result: 逻辑规则检测结果（作为提示信息注入）
            config: 全局配置
            skip_l3_hints: 用户禁用规则的 skip_l3 提示（硬约束注入 L3 prompt）
            script_chain_result: coordinator 在 L1.2/L2.3 产出的脚本调用链
                分析结果；提供时用其格式化文本作为脚本分析提示，跳过重复扫描。
            prompt_history: 完整的交错历史 prompt（可选），每轮 {"text", "actions"}
                按时间序。供 LLM 判断意图一致性与行为链。
            path_context: 路径事实上下文（可选，coordinator 产出的纯词法解析结果 +
                运行时未验证标注；空 = 命令无主目录相关路径段，不注入）

        Returns:
            SecurityJudgment: 安全判断结果
        """
        budget = get_llm_prompt_budget_config()

        # 0. LLM 结果缓存查找
        action_type = a_next.get("action_type", "")
        action_detail = a_next.get("action_detail", "")
        cache_key = None
        if budget.max_prompt_tokens == 0:
            # 动作详情可能含完整文件内容，缓存键只保留其摘要。
            detail_digest = hashlib.sha256(action_detail.encode("utf-8", "ignore")).hexdigest()
            # L3 判的是「这个动作在当前意图下是否安全」；只按动作缓存会把
            # 上一个任务的 Deny 复用到另一个 prompt（2026-12 客户误报复现）。
            context_digest = hashlib.sha256(
                "\x00".join((
                    prompt_session,
                    reason,
                    json.dumps(
                        prompt_history or [], ensure_ascii=False, sort_keys=True, default=str,
                    ),
                )).encode("utf-8", "ignore")
            ).hexdigest()[:16]
            cache_key = f"{action_type}:{detail_digest}:{context_digest}"
            cached = self._cache.get(cache_key)
            if cached is not None:
                logger.debug("LLM cache hit: %s", cache_key)
                return cached

        # 1. 匹配相关 Skill
        matched_skills = self._skill_engine.match_skills(a_next, reason)
        skills_text = self._skill_engine.format_skills_for_prompt(matched_skills)

        # 3. 格式化特征匹配/逻辑规则提示
        hints_text = self._format_hints(heuristic_result, logic_result)

        # 3.5 脚本内容分析
        # 优先复用 coordinator 在 L1.2/L2.3 产出的 script_chain_result
        # （已递归追踪 + 预处理 + L1/L2 扫描）；缺失时回退单文件关键词预扫。
        if script_chain_result is not None:
            script_analysis_text = format_script_chain_for_prompt(script_chain_result)
        else:
            script_analysis = analyze_script_content(action_type, action_detail)
            script_analysis_text = format_script_analysis_for_prompt(script_analysis)

        prepared = prepare_l3_prompt(
            budget,
            prompt_session=prompt_session,
            action_history=action_history,
            prompt_history=prompt_history,
            a_next=a_next,
            reason=reason,
            skills_text=skills_text,
            hints_text=hints_text,
            script_analysis_text=script_analysis_text,
            skip_l3_hints=skip_l3_hints,
            path_context=path_context,
        )
        estimated = estimate_tokens(prepared.text)
        logger.debug(
            "L3 prompt_size actions_in=%d prompt_chars=%d estimated_tokens=%d token_budget=%d stage=%s",
            len(action_history or ()), len(prepared.text), estimated, budget.max_prompt_tokens, prepared.stage,
        )
        if prepared.code:
            logger.warning(
                "%s: mode=%s estimated=%d floor_estimate=%d budget=%d",
                prepared.code, budget.mode, estimated, prepared.floor_estimate, budget.max_prompt_tokens,
            )
            L3_BUDGET_EVENTS_TOTAL.inc(event=prepared.code)
            if budget.mode == "hard":
                raise LLMPromptBudgetExceeded(prepared.code)

        try:
            judgment = self._judge_prompt(
                prepared.text, a_next, config, llm_config, llm_log_path,
                budget.max_prompt_tokens,
                context_truncated=prepared.context_truncated,
                request_truncated=prepared.request_truncated,
            )
        except Exception as exc:
            if prepared.code:
                exc.l3_budget_degraded = prepared.code
            raise
        if prepared.code:
            judgment.degraded.append(prepared.code)
        if cache_key is not None:
            if len(self._cache) >= self._cache_max:
                self._cache.popitem(last=False)
            self._cache[cache_key] = judgment
        return judgment

    def _judge_prompt(
        self,
        judge_prompt: str,
        a_next: dict[str, str],
        config: Config,
        llm_config: dict | None,
        llm_log_path: str | None,
        max_prompt_tokens: int,
        *,
        context_truncated: bool = False,
        request_truncated: bool = False,
    ) -> SecurityJudgment:
        # 4.5 打印 prompt 到日志文件（如果配置了 AGENT_MOSS_LOG_PATH）
        # 优先级：per-request 注入的 llm_log_path（来自调用方 env，bridge 子进程有
        # AGENT_MOSS_LOG_PATH 但服务进程不一定有，per-request 注入解决跨进程）>
        # 服务进程自己的 AGENT_MOSS_LOG_PATH env > agent_moss_settings > 空（不记）。
        # 与 bridge.py 记 HOOK_INPUT/HOOK_OUTPUT 写同一个文件，
        # 对齐 audit_agent 的 AUDIT_LOG_PATH（hook 日志 + LLM prompt 都写同文件）。
        log_path = llm_log_path or get_log_path()
        if log_path:
            self._log_prompt(judge_prompt, a_next, log_path)

        # 5. 调用 LLM（带超时和重试）
        # 尝试总次数（不是“重试次数”）：AGENT_MOSS_LLM_RETRIES=N 表示最多 N 次
        # 调用，0/1 均按 1 次处理。此口径与 TS `resolveLlmBudget()` 严格对齐
        # （2026-12 修：TS 曾用 `attempt <= maxRetries`，同配置多调一次模型）。
        max_retries = max(1, config.retry.max_retries)
        retry_interval = max(0.0, config.retry.retry_interval)
        _call_start = time.monotonic()  # 记录调用开始时间，用于精确计算耗时
        llm_timeout = get_llm_timeout()
        deadline = _call_start + max(0.0, llm_timeout)

        def remaining_budget() -> float:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise LLMAnalysisFailure(f"LLM 安全分析超时（总上限 {llm_timeout}s）")
            return remaining

        def wait_for_retry() -> None:
            time.sleep(min(retry_interval, remaining_budget()))

        # 如果请求携带了 per-request LLM 配置，用它覆盖全局配置
        llm_config_to_use = config.llm
        if llm_config and llm_config.get("apiKey"):
            from ..infra.config import LLMConfig
            from ..infra import security_policy as sp
            # 只覆盖调用相关的字段（apiKey/baseUrl/model/provider），保留超时/重试
            # 等基础设施配置（超时由 get_llm_timeout() 单独管，不在 LLMConfig 里）。
            overrides = {k: v for k, v in llm_config.items() if k in ("baseUrl", "apiKey", "model", "provider")}
            # 安全（2026-10）：baseUrl 来自调用方。校验协议 / 封禁云元数据地址 /
            # 可选的 host 白名单。**不合法时退回服务端配置**（不影响分析流程，
            # 只是不采纳这条 per-request 覆盖），而不是让请求失败。
            ok_url, why = sp.validate_llm_base_url(str(overrides.get("baseUrl") or ""))
            if not ok_url:
                logger.warning("忽略不被允许的 per-request llm_config.baseUrl: %s", why)
                overrides.pop("baseUrl", None)
            llm_config_to_use = LLMConfig(
                api_key=overrides.get("apiKey", config.llm.api_key),
                base_url=overrides.get("baseUrl", config.llm.base_url),
                model=overrides.get("model", config.llm.model),
                provider=overrides.get("provider", config.llm.provider),
                temperature=config.llm.temperature,
                max_tokens=config.llm.max_tokens,
                # per-request 只覆盖调用相关字段；extra_body 是部署级参数
                # （关思考等），始终跟随全局配置，不允许调用方替服务端决定。
                extra_body=config.llm.extra_body,
            )

        # 4.6 追踪日志：完整 prompt（AGENT_MOSS_TRACE_LEVEL=full 时）。
        # 与上面的 llm_log_path 独立 —— 那个需要调用方显式配置路径，这个只要
        # 打开追踪开关就落到数据目录，客户排障时不必先配 env。
        try:
            from ..infra.trace_log import is_trace_enabled, LEVEL_FULL, trace_full

            if is_trace_enabled(LEVEL_FULL):
                trace_full(
                    "l3.prompt",
                    phase="security_judge",
                    model=llm_config_to_use.model,
                    base_url=llm_config_to_use.base_url,
                    action_type=a_next.get("action_type", ""),
                    action_detail=a_next.get("action_detail", ""),
                    prompt=judge_prompt,
                    prompt_chars=len(judge_prompt),
                )
        except Exception:  # noqa: BLE001
            pass

        # 非零重试间隔下，每次调用至少分到一个间隔的时间，避免短预算
        # 几乎全部花在等待上：N * interval + (N - 1) * interval <= 总预算。
        # 裁剪为一次时直接使用全部预算；零间隔不限制配置的尝试次数。
        if retry_interval > 0:
            affordable_attempts = max(
                1, int((llm_timeout + retry_interval) / (2 * retry_interval))
            )
            max_retries = min(max_retries, affordable_attempts)

        # 根据有效尝试次数计算单次 call_llm 超时时间。
        # 公式：总超时 = N 次调用 + (N-1) 次重试间隔
        # 所以：单次超时 = (总超时 - 重试间隔 * (max_retries - 1)) / max_retries
        single_call_timeout = (
            llm_timeout - retry_interval * (max_retries - 1)
        ) / max_retries
        # 小预算也必须生效；重试与等待共用一个截止时间。
        single_call_timeout = max(single_call_timeout, 0.001)

        for attempt in range(1, max_retries + 1):
            call_timeout = min(single_call_timeout, remaining_budget())
            _attempt_start = time.monotonic()
            try:
                # 上下文管理器退出时会 wait=True，反而等完已超时的请求。
                # HTTP 传输自身也使用预算内超时，超时返回不等待工作线程退出。
                executor = ThreadPoolExecutor(max_workers=1)
                try:
                    future = executor.submit(
                        call_llm,
                        prompt=judge_prompt,
                        timeout=call_timeout,
                        config=llm_config_to_use,
                    )
                    llm_result = future.result(timeout=call_timeout)
                finally:
                    executor.shutdown(wait=False, cancel_futures=True)

                # 追踪日志：完整响应（full 级别）。
                # 这里的 content 是**模型最终答案**；思考内容（reasoning_*）在
                # 网关侧就被剥掉了，要看到它得靠 llm_client 的空返回诊断。
                try:
                    from ..infra.trace_log import (
                        is_trace_enabled as _te,
                        LEVEL_FULL as _LF,
                        trace_full as _tf,
                    )

                    if _te(_LF):
                        _tf(
                            "l3.response",
                            phase="security_judge",
                            attempt=attempt,
                            model=llm_result.model,
                            content=llm_result.content,
                            prompt_tokens=llm_result.prompt_tokens,
                            completion_tokens=llm_result.completion_tokens,
                            elapsed_ms=round((time.monotonic() - _call_start) * 1000, 1),
                            # 兜底可见性（2026-11）：追踪日志里也标明这次答案
                            # 是从 reasoning 取的，而不是模型正常写在 content。
                            reasoning_fallback=llm_result.used_reasoning_fallback,
                            fallback_field=llm_result.fallback_field,
                            original_content_state=llm_result.original_content_state,
                        )
                except Exception:  # noqa: BLE001
                    pass

                _record_l3_usage(llm_result, max_prompt_tokens, attempt, count_empty=True)
                try:
                    judgment = self._parse_llm_response(llm_result.content)
                except Exception as parse_exc:
                    # 解析失败时把 LLM 原始返回的前 300 字符打出来 —— 否则只有
                    # 「无法提取 JSON」这类错误，无法判断是模型输出跑偏还是格式问题。
                    logger.error(
                        "LLM 返回内容解析失败 [%s]: %s | 原始返回前 300 字符: %r",
                        type(parse_exc).__name__,
                        parse_exc,
                        llm_result.content[:300],
                    )
                    raise
                # 2026-11 客户：区分「模型正常写在 content」与「从 reasoning
                # 回退取的」。判定结果一样可用，但运维需要能看出模型行为异常
                # （下游据此填 l3_outcome 与 degraded，不再只是日志里有痕迹）。
                judgment.source = (
                    "llm_reasoning_fallback"
                    if getattr(llm_result, "used_reasoning_fallback", False)
                    else "llm"
                )
                judgment = _normalize_task_constraint_risk(judgment, a_next)
                judgment = _normalize_insufficient_context(
                    judgment,
                    context_truncated=context_truncated,
                    request_truncated=request_truncated,
                )
                try:
                    from ..infra.trace_log import trace_summary as _ts

                    _ts(
                        "l3.verdict",
                        allowed=judgment.allowed,
                        risk_level=judgment.risk_level,
                        risk_type=judgment.risk_type,
                        reason=judgment.reason,
                        confidence=judgment.confidence,
                        elapsed_ms=round((time.monotonic() - _call_start) * 1000, 1),
                    )
                except Exception:  # noqa: BLE001
                    pass
                return judgment

            except FuturesTimeoutError:
                # ThreadPoolExecutor 超时：LLM 调用在 llm_timeout 内未返回
                elapsed = time.monotonic() - _call_start
                logger.warning(
                    "LLM 安全分析超时（耗时 %.1fs，上限 %ds），第 %d/%d 次尝试",
                    elapsed,
                    llm_timeout,
                    attempt,
                    max_retries,
                )
                if attempt < max_retries:
                    wait_for_retry()
                else:
                    raise LLMAnalysisFailure(
                        f"LLM 安全分析超时（耗时 {elapsed:.1f}s，上限 {llm_timeout}s，已重试 {max_retries} 次）"
                    )

            except TimeoutError as e:
                # call_llm 抛出的真正超时（网络/读取超时）
                logger.warning(
                    "LLM 调用网络超时: %s | %s",
                    e,
                    _llm_error_detail(
                        e,
                        config=llm_config_to_use,
                        attempt=attempt,
                        max_retries=max_retries,
                        elapsed=time.monotonic() - _attempt_start,
                        prompt_chars=len(judge_prompt),
                        timeout=call_timeout,
                    ),
                )
                if attempt < max_retries:
                    wait_for_retry()
                else:
                    raise LLMAnalysisFailure(
                        f"LLM 调用网络超时（已重试 {max_retries} 次）: {e}"
                    )

            except LLMCircuitOpenError:
                # 熔断打开：连请求都没发，重试只会让调用方多等两轮 —— 直接
                # 向上抛原异常，让 coordinator 能把它与普通失败区分开
                # （l3_outcome=circuit_open 而非 fail_open，2026-11）。
                raise

            except Exception as e:
                # 空响应仍可能消耗推理 token；仅记录服务端明确报告的用量。
                # 已成功返回但 JSON 解析失败的响应在上方已记过，不重复计数。
                if isinstance(e, LLMResponseError) and e.result is not None:
                    _record_l3_usage(e.result, max_prompt_tokens, attempt)
                # API 错误（如并发限制 500006、400/500 错误等），非超时
                error_type = type(e).__name__
                # OpenAI SDK 的 APIStatusError 带 status_code / body：str(e) 往往
                # 只有摘要，排查 4xx/5xx 需要网关返回的原始错误体。
                status = getattr(e, "status_code", None)
                body = getattr(e, "body", None)
                if status is not None or body is not None:
                    logger.warning(
                        "LLM 安全分析第 %d/%d 次调用失败 [%s] status=%s body=%s",
                        attempt,
                        max_retries,
                        error_type,
                        status,
                        str(body)[:300],
                    )
                else:
                    logger.warning(
                        "LLM 安全分析第 %d/%d 次调用失败 [%s]: %s | %s",
                        attempt,
                        max_retries,
                        error_type,
                        e,
                        _llm_error_detail(
                            e,
                            config=llm_config_to_use,
                            attempt=attempt,
                            max_retries=max_retries,
                            elapsed=time.monotonic() - _attempt_start,
                            prompt_chars=len(judge_prompt),
                            timeout=call_timeout,
                        ),
                    )
                if attempt < max_retries:
                    wait_for_retry()
                else:
                    raise LLMAnalysisFailure(
                        f"LLM 安全分析失败（{max_retries} 次）[{error_type}]: {e} | "
                        + _llm_error_detail(
                            e,
                            config=llm_config_to_use,
                            attempt=attempt,
                            max_retries=max_retries,
                            elapsed=time.monotonic() - _attempt_start,
                            prompt_chars=len(judge_prompt),
                            timeout=call_timeout,
                        )
                    )

    def _parse_llm_response(self, response: str) -> SecurityJudgment:
        """解析 LLM 返回的安全判断结果"""
        from ..infra.parsers import parse_security_judgment

        return parse_security_judgment(response)

    _truncate_detail = staticmethod(truncate_detail)
    _estimate_tokens = staticmethod(estimate_tokens)
    _format_action_history = staticmethod(format_action_history)
    _format_prompt_history = staticmethod(format_prompt_history)

    @staticmethod
    def _format_hints(
        heuristic_result: HeuristicResult,
        logic_result: LogicRuleResult,
    ) -> str:
        """格式化特征匹配/逻辑规则检测提示"""
        hints = []

        if heuristic_result.hit:
            hints.append(
                f"⚠️ 特征匹配检测发现风险 [风险等级: {heuristic_result.risk_level}]:\n"
                f"   类型: {heuristic_result.risk_type}\n"
                f"   原因: {heuristic_result.reason}\n"
                f"   匹配模式: {', '.join(heuristic_result.matched_patterns)}"
            )

        if logic_result.hit:
            hints.append(
                f"⚠️ 逻辑规则检测发现风险 [风险等级: {logic_result.risk_level}]:\n"
                f"   违反规则: {logic_result.violated_rule}\n"
                f"   类型: {logic_result.risk_type}\n"
                f"   原因: {logic_result.reason}"
            )
        elif getattr(logic_result, "l3_hint", ""):
            # L2 不确定、没有拦截，但保留了结构化观察给 L3，不能丢。
            hints.append(f"ℹ️ {logic_result.l3_hint}")

        if not hints:
            return "特征匹配检测和逻辑规则检测均未发现风险。"

        return "\n\n".join(hints)

    @staticmethod
    def _log_prompt(prompt: str, a_next: dict[str, str], log_path: str) -> None:
        """将 LLM prompt 写入日志文件。"""
        if not log_path:
            return
        try:
            action_type = a_next.get("action_type", "unknown")
            action_detail = a_next.get("action_detail", "")[:100]
            log_line = (
                f"[{datetime.now().isoformat(timespec='milliseconds')}] "
                f"[LLM_PROMPT] action_type={action_type}, action_detail={action_detail}... "
                f"prompt_length={len(prompt)}\n"
                f"{prompt}\n"
                f"--- END PROMPT ---\n"
            )
            # 安全（2026-10）：log_path 来自调用方 metadata，原先可对任意路径追加
            # 调用方可控的内容（等于任意文件写）。现在限制在允许根目录内，
            # 并用 O_NOFOLLOW + 0600 打开（拒绝符号链接目标）。
            from ..infra import security_policy as sp
            from pathlib import Path as _Path
            if not sp.path_within(log_path, sp.log_roots()):
                logger.warning(
                    "忽略越界的 llm_log_path（不在允许根目录内）: %s"
                    "（如需放行请加入 AGENT_MOSS_LOG_ROOTS）", log_path)
                return
            with sp.open_private_append(_Path(log_path)) as f:
                f.write(log_line)
        except Exception as e:
            logger.warning("Failed to write LLM prompt to log: %s", e)
