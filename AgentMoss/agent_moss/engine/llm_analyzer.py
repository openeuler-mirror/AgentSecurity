"""LLM 深度分析器 — 结合 Skill 规则进行安全判断

将匹配到的 Skill 检测规则注入 LLM prompt，指导 LLM 进行安全判断。
轻量化实现：直接注入 skill 规则到 prompt，进行深度语义分析。
"""

import hashlib
import json
import logging
import os
import re
import threading
import time
from copy import deepcopy
from pathlib import Path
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


# ==================== L3 判定缓存（跨请求，2026-12） ====================
# 目的：同一动作/同一只读动作重复出现时不再调用 LLM。
# 安全边界：
#   - 只缓存 Allow（Deny、fail_open、degraded、ask_recommended 一律不缓存）；
#   - 精确缓存包含完整上下文（prompt/历史/cwd/规则指纹）；
#   - 每条缓存带规则指纹，命中前比对；规则/Console/场景/agent 变化立即 miss。
_L3_CACHE_MODE = os.getenv("AGENT_MOSS_L3_CACHE_MODE", "memory").strip().lower()
_L3_CACHE: "OrderedDict[str, tuple[str, float, SecurityJudgment]]" = OrderedDict()
_L3_CACHE_LOCK = threading.Lock()
_L3_CACHE_MAX = 2000
_L3_CACHE_TTL = 3600.0
_RULES_FP: tuple[float, str] = (0.0, "")

def _rules_fingerprint(config=None) -> str:
    """规则/配置指纹：规则文件 + runtime config + 场景/agent 规则。

    这是历史事故的硬约束：Console 改规则/开关后，缓存必须立即失效，
    不能等 TTL。指纹计算按文件 mtime/size，1 秒内复用结果。
    """
    global _RULES_FP
    now = time.monotonic()
    if now - _RULES_FP[0] < 1.0:
        return _RULES_FP[1]
    h = hashlib.sha256()
    root = Path(__file__).resolve().parent.parent
    paths: list[Path] = []
    for pattern in ("rules/*.json", "scenarios/*/rules.json", "agents/*/rules.json"):
        paths.extend(sorted(root.glob(pattern)))
    if config is not None:
        rules_path = getattr(getattr(config, "security", None), "rules_path", "") or ""
        if rules_path:
            p = Path(str(rules_path))
            try:
                if p.is_dir():
                    paths.extend(sorted(p.glob("*.json")))
                elif p.exists():
                    paths.append(p)
            except OSError:
                pass
    try:
        from ..infra.runtime_config import get_runtime_config_path

        paths.append(get_runtime_config_path())
    except Exception:  # noqa: BLE001
        pass
    for p in paths:
        try:
            st = Path(p).stat()
            h.update(f"{p}:{st.st_mtime_ns}:{st.st_size}".encode("utf-8", "ignore"))
        except OSError:
            h.update(f"{p}:-".encode("utf-8", "ignore"))
    h.update(str(os.getenv("AGENT_MOSS_SCENARIO", "")).encode("utf-8", "ignore"))
    h.update(str(os.getenv("AGENT_MOSS_RULES_MODE", "")).encode("utf-8", "ignore"))
    fp = h.hexdigest()[:16]
    _RULES_FP = (now, fp)
    return fp


def _l3_cache_keys(
    action_type: str,
    action_detail: str,
    prompt_session: str,
    reason: str,
    prompt_history,
    path_context: str,
    rules_fp: str,
    token_budget: int,
    budget_mode: str,
    agent_id: str,
    action_history,
    heuristic_result,
    logic_result,
    llm_scope: str,
    script_scope: str,
) -> list[str]:
    """返回精确缓存键列表（只读缓存已删除，只保留精确缓存）。"""
    detail_digest = hashlib.sha256(
        action_detail.encode("utf-8", "ignore")
    ).hexdigest()
    path_digest = hashlib.sha256(
        (path_context or "").encode("utf-8", "ignore")
    ).hexdigest()[:16]
    agent_digest = hashlib.sha256(
        (agent_id or "").encode("utf-8", "ignore")
    ).hexdigest()[:16]
    history_digest = hashlib.sha256(
        json.dumps(
            action_history or [], ensure_ascii=False, sort_keys=True, default=str,
        ).encode("utf-8", "ignore")
    ).hexdigest()[:16]
    # L1/L2 命中结果是 L3 的输入提示；同命令在不同规则/场景下可能不同。
    hint_digest = hashlib.sha256(
        json.dumps(
            {"heuristic": heuristic_result, "logic": logic_result},
            ensure_ascii=False, sort_keys=True, default=str,
        ).encode("utf-8", "ignore")
    ).hexdigest()[:16]
    llm_digest = hashlib.sha256(
        (llm_scope or "").encode("utf-8", "ignore")
    ).hexdigest()[:16]
    script_digest = hashlib.sha256(
        (script_scope or "").encode("utf-8", "ignore")
    ).hexdigest()[:16]
    context_digest = hashlib.sha256(
        "\x00".join((
            prompt_session,
            reason,
            json.dumps(
                prompt_history or [], ensure_ascii=False, sort_keys=True, default=str,
            ),
        )).encode("utf-8", "ignore")
    ).hexdigest()[:16]
    base = (
        f"{action_type}:{detail_digest}:{path_digest}:"
        f"{rules_fp}:{token_budget}:{budget_mode}:{agent_digest}:{llm_digest}:{script_digest}"
    )
    keys = [f"exact:{base}:{context_digest}:{history_digest}:{hint_digest}"]
    return keys


def _cacheable_judgment(judgment: SecurityJudgment) -> bool:
    """只缓存高置信度、无降级的正常 Allow。"""
    return (
        bool(judgment.allowed)
        and (judgment.risk_level or "low").lower() == "low"
        and int(judgment.confidence or 0) >= 80
        and not judgment.ask_recommended
        and not judgment.degraded
        and (judgment.source or "").lower() == "llm"
    )


def _l3_cache_get(keys: list[str], rules_fp: str) -> SecurityJudgment | None:
    now = time.monotonic()
    with _L3_CACHE_LOCK:
        for key in keys:
            item = _L3_CACHE.get(key)
            if item is None:
                continue
            item_fp, expires_at, judgment = item
            if item_fp != rules_fp or expires_at < now:
                _L3_CACHE.pop(key, None)
                continue
            _L3_CACHE.move_to_end(key)
            return deepcopy(judgment)
    return None


def _l3_cache_put(keys: list[str], rules_fp: str, judgment: SecurityJudgment) -> None:
    if _L3_CACHE_MODE == "off" or not _cacheable_judgment(judgment):
        return
    expires_at = time.monotonic() + _L3_CACHE_TTL
    with _L3_CACHE_LOCK:
        for key in keys:
            _L3_CACHE[key] = (rules_fp, expires_at, deepcopy(judgment))
            _L3_CACHE.move_to_end(key)
        while len(_L3_CACHE) > _L3_CACHE_MAX:
            _L3_CACHE.popitem(last=False)


def _reset_l3_cache() -> None:
    """测试/Console 规则变更时清空缓存。"""
    with _L3_CACHE_LOCK:
        _L3_CACHE.clear()


# ==================== L3 并发限制与观测（2026-12） ====================
def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)) or default)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)) or default)
    except ValueError:
        return default


class _LlmConcurrencyLimiter:
    """L3 并发上限 + observe 观测。

    默认 ``MAX_CONCURRENCY=0``（不限，保持现状）；``ADAPTIVE=observe`` 只统计并
    输出建议值，不改变实际上限。``on`` 模式才按建议值调整（本期先不默认开启）。
    """

    def __init__(self) -> None:
        self._limit = max(0, _env_int("AGENT_MOSS_LLM_MAX_CONCURRENCY", 0))
        self._wait_sec = max(
            0.0, _env_float("AGENT_MOSS_LLM_CONCURRENCY_WAIT_SEC", 5.0)
        )
        self._mode = (
            os.getenv("AGENT_MOSS_LLM_ADAPTIVE_CONCURRENCY", "observe") or "observe"
        ).strip().lower()
        self._min = max(1, _env_int("AGENT_MOSS_LLM_CONCURRENCY_MIN", 1))
        self._max = max(self._min, _env_int("AGENT_MOSS_LLM_CONCURRENCY_MAX", 256))
        self._init = min(
            self._max, max(self._min, _env_int("AGENT_MOSS_LLM_CONCURRENCY_INIT", 16))
        )
        self._window_sec = max(
            5.0, _env_float("AGENT_MOSS_LLM_CONCURRENCY_WINDOW_SEC", 30.0)
        )
        self._suggestion = self._init
        self._cond = threading.Condition()
        self._in_flight = 0
        self._events: list[tuple[float, bool, str, float | None]] = []
        self._last_report = time.monotonic()
        if self._mode == "on" and self._limit <= 0:
            self._limit = self._init

    @property
    def limit(self) -> int:
        return self._limit

    @property
    def wait_sec(self) -> float:
        return self._wait_sec

    def acquire(self) -> bool:
        if self._limit <= 0:
            return True
        deadline = time.monotonic() + self._wait_sec
        with self._cond:
            while self._in_flight >= self._limit:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._cond.wait(remaining)
            self._in_flight += 1
            return True

    def release(self) -> None:
        if self._limit <= 0:
            return
        with self._cond:
            self._in_flight = max(0, self._in_flight - 1)
            self._cond.notify()

    def record(self, ok: bool, kind: str = "", duration: float | None = None) -> None:
        if self._mode == "off":
            return
        now = time.monotonic()
        with self._cond:
            self._events.append((now, bool(ok), kind, duration))
            cutoff = now - self._window_sec
            while self._events and self._events[0][0] < cutoff:
                self._events.pop(0)
            if now - self._last_report < self._window_sec or len(self._events) < 20:
                return
            events = list(self._events)
            self._last_report = now
        total = len(events)
        ok_n = sum(1 for e in events if e[1])
        timeout_n = sum(1 for e in events if e[2] == "timeout")
        rate_n = sum(1 for e in events if e[2] == "429")
        durations = sorted(e[3] for e in events if e[3] is not None)
        p95 = (
            durations[min(len(durations) - 1, int(len(durations) * 0.95))]
            if durations else None
        )
        success_rate = ok_n / total if total else 0.0
        error_rate = 1.0 - success_rate
        suggestion = self._suggestion
        if error_rate > 0.05:
            suggestion = max(self._min, int(suggestion * 0.75))
        elif success_rate >= 0.99 and (p95 is None or p95 <= 30.0):
            suggestion = min(self._max, suggestion + max(1, int(suggestion * 0.1)))
        self._suggestion = suggestion
        if self._mode == "on":
            with self._cond:
                self._limit = suggestion
                self._cond.notify_all()
        logger.info(
            "L3 并发观测: 建议=%d（当前=%s；窗口 %.0fs：成功 %.1f%%，"
            "超时 %d，429 %d，P95 %.1fs，样本 %d）",
            suggestion,
            str(self._limit) if self._limit > 0 else "不限",
            self._window_sec,
            success_rate * 100,
            timeout_n,
            rate_n,
            p95 if p95 is not None else -1.0,
            total,
        )

    def snapshot(self) -> dict:
        with self._cond:
            return {
                "limit": self._limit,
                "in_flight": self._in_flight,
                "mode": self._mode,
                "suggested": self._suggestion,
                "window_sec": self._window_sec,
                "samples": len(self._events),
            }


_LLM_LIMITER = _LlmConcurrencyLimiter()


def get_l3_limiter_snapshot() -> dict:
    """health / doctor 读取 L3 并发观测快照。"""
    return _LLM_LIMITER.snapshot()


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
        agent_id: str = "",
        use_cache: bool = True,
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
            use_cache: 是否读写 L3 判定缓存（默认 True）。异步审计 worker 传 False：
                异步路径的提示词/上下文可能与实时路径不同（例如脚本调用链复用），
                不能让弱化结果写进实时精确缓存，也不能靠缓存「假装审计过了」。

        Returns:
            SecurityJudgment: 安全判断结果
        """
        budget = get_llm_prompt_budget_config()
        action_type = a_next.get("action_type", "")
        action_detail = a_next.get("action_detail", "")

        # 脚本内容必须在缓存键之前算：同一个 bash /tmp/x.sh，脚本正文变了
        # 不能复用旧 Allow（Python 以前只按 action_detail 做键）。
        if script_chain_result is not None:
            script_analysis_text = format_script_chain_for_prompt(script_chain_result)
        else:
            script_analysis = analyze_script_content(action_type, action_detail)
            script_analysis_text = format_script_analysis_for_prompt(script_analysis)

        # 0. L3 判定缓存（跨请求，2026-12）：只缓存高置信度 Allow；
        #    精确键含上下文，只读键不含历史；规则指纹变化立即 miss。
        rules_fp = _rules_fingerprint(config)
        cache_keys = _l3_cache_keys(
            action_type, action_detail, prompt_session, reason,
            prompt_history, path_context, rules_fp,
            budget.max_prompt_tokens, budget.mode,
            agent_id, action_history, heuristic_result, logic_result,
            "|".join(str(
                (llm_config or {}).get(camel)
                or (llm_config or {}).get(snake)
                or getattr(config.llm, snake, "")
            ) for snake, camel in (
                ("model", "model"),
                ("base_url", "baseUrl"),
                ("temperature", "temperature"),
                ("max_tokens", "maxTokens"),
                ("provider", "provider"),
            )),
            script_analysis_text,
        )
        if use_cache and _L3_CACHE_MODE != "off":
            cached = _l3_cache_get(cache_keys, rules_fp)
            if cached is not None:
                logger.debug("LLM cache hit: %s", cache_keys[0])
                return cached

        # 1. 匹配相关 Skill
        matched_skills = self._skill_engine.match_skills(a_next, reason)
        skills_text = self._skill_engine.format_skills_for_prompt(matched_skills)

        # 3. 格式化特征匹配/逻辑规则提示
        hints_text = self._format_hints(heuristic_result, logic_result)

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
        if use_cache:
            _l3_cache_put(cache_keys, rules_fp, judgment)
        return judgment

    @staticmethod
    def _is_retryable(exc: Exception, retry_cfg) -> bool:
        """按错误类型决定是否重试（2026-12）。

        - 429/408/5xx/连接错误：重试；
        - 其它 4xx：默认不重试（鉴权/参数错误，重试无意义）；
        - 空响应：按 ``retry_on_empty``；
        - 超时由调用方按 ``retry_on_timeout`` 单独处理，不走这里。
        """
        status = getattr(exc, "status_code", None)
        if status is None:
            status = getattr(exc, "status", None)
        if isinstance(status, int):
            if status in (408, 429):
                return True
            if 400 <= status < 500:
                return bool(getattr(retry_cfg, "retry_on_4xx", False))
            return True
        if isinstance(exc, LLMResponseError):
            return bool(getattr(retry_cfg, "retry_on_empty", True))
        return True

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
                if not _LLM_LIMITER.acquire():
                    _LLM_LIMITER.record(False, "wait_timeout", 0.0)
                    raise LLMAnalysisFailure(
                        f"L3 并发等待超时（{_LLM_LIMITER.wait_sec:.1f}s，"
                        f"上限 {_LLM_LIMITER.limit}）"
                    )
                try:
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
                finally:
                    _LLM_LIMITER.release()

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
                _LLM_LIMITER.record(True, "", time.monotonic() - _attempt_start)
                return judgment

            except FuturesTimeoutError:
                # ThreadPoolExecutor 超时：LLM 调用在 llm_timeout 内未返回
                elapsed = time.monotonic() - _call_start
                _LLM_LIMITER.record(False, "timeout", elapsed)
                logger.warning(
                    "LLM 安全分析超时（耗时 %.1fs，上限 %ds），第 %d/%d 次尝试",
                    elapsed,
                    llm_timeout,
                    attempt,
                    max_retries,
                )
                if attempt < max_retries and config.retry.retry_on_timeout:
                    wait_for_retry()
                else:
                    raise LLMAnalysisFailure(
                        f"LLM 安全分析超时（耗时 {elapsed:.1f}s，上限 {llm_timeout}s，"
                        + ("已重试" if config.retry.retry_on_timeout else "按策略不重试超时")
                        + "）"
                    )

            except TimeoutError as e:
                # call_llm 抛出的真正超时（网络/读取超时）
                _LLM_LIMITER.record(False, "timeout", time.monotonic() - _attempt_start)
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
                if attempt < max_retries and config.retry.retry_on_timeout:
                    wait_for_retry()
                else:
                    raise LLMAnalysisFailure(
                        "LLM 调用网络超时"
                        + ("（已重试）" if config.retry.retry_on_timeout else "（按策略不重试超时）")
                        + f": {e}"
                    )

            except LLMCircuitOpenError:
                # 熔断打开：连请求都没发，重试只会让调用方多等两轮 —— 直接
                # 向上抛原异常，让 coordinator 能把它与普通失败区分开
                # （l3_outcome=circuit_open 而非 fail_open，2026-11）。
                _LLM_LIMITER.record(False, "circuit", time.monotonic() - _attempt_start)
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
                _LLM_LIMITER.record(
                    False,
                    "429" if status == 429 else "error",
                    time.monotonic() - _attempt_start,
                )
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
                retryable = self._is_retryable(e, config.retry)
                if retryable and attempt < max_retries:
                    wait_for_retry()
                else:
                    suffix = "" if retryable else "，按策略不重试"
                    raise LLMAnalysisFailure(
                        f"LLM 安全分析失败（{attempt} 次尝试{suffix}）[{error_type}]: {e} | "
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
