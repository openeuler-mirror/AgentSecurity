"""AgentMoss Security Agent 主协调器 — 三层防御安全判断

整体流程（层号 = violated_layers = 文档层名，严格按执行顺序）：
- L1.1 特征匹配静态检测（关键命令 + 注入检测 + 用户敏感规则）→ high/critical 直接 Deny
- L1.2 脚本内容预扫描（递归追踪脚本调用链，复用 L1 扫描）→ high/critical 直接 Deny
- L2.1 逻辑规则检测（read_before_write + 意图一致性 + 敏感路径 + 危险模式）→ high/critical 直接 Deny
- L2.2 形式化验证（行为图 + 性质验证，含跨会话组合链）
- L2.3 脚本内容 L2 扫描（对预处理后脚本内容复用 L2 规则）
- L3.1 LLM + Skill 深度分析（特征匹配和逻辑规则结果作为提示注入）
   → Deny 结果异步喂给 Brain 提取规则和 Skill

Brain 规则融入：
- Layer 1 类型 brain 规则在 L1.1/L1.2 检测后执行（violated_layers=brain_L1）
- Layer 2 类型 brain 规则在 L2.x 检测后执行（violated_layers=brain_L2）
- Brain Skill 写入 skills/ 目录，由 SkillEngine 自动匹配

配置控制（优先级：环境变量 > agent_moss_settings.json > 默认值）：
- AGENT_MOSS_DISABLE_LLM=1: 禁用第三层 LLM 分析，只执行前两层静态分析
"""

import ast
import logging
import os
import posixpath
import re
import shlex
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..infra.script_diagnostics import ScriptDiagnostics
    from ..profiles.base import OSProfile
    from ..agents.base import AgentExtensions
    from ..infra.capability_policy import CapabilityPolicy

from ..infra.config import (
    Config, get_deploy_role, get_llm_fail_mode,
    is_brain_enabled, is_capability_force_disabled, is_llm_enabled,
)
from .capability_engine import CapabilityEvaluator
from ..profiles import get_profile
from .file_tool_paths import file_tool_name
from .heuristic import (
    HeuristicDetector, is_safe_bash_command,
    is_fully_safe_bash_command, is_readonly_sensitive_bash_command,
    is_inline_script_command, build_path_context, readonly_tool_can_skip_llm,
    _mask_text_processor_programs,
)
from .inline_analyzer import (
    analyze_inline_script, confirms_inline_read, has_inline_danger_evidence, is_literal_text_command,
)
from .llm_analyzer import LLMAnalyzer, LLMPromptBudgetExceeded
from .logic_rules import (
    LogicRulesChecker, _SHELL_FULL_READ_CMDS, _split_shell_segments,
    _rm_segment_targets, _collect_agent_generated_dirs,
)
from .script_content_analyzer import (
    analyze_script_content,
    scan_script_chain_with_l2,
    ScriptChainAnalysisResult,
)
from .skill_engine import SkillEngine, default_skills_dir
from .types import HeuristicResult, SecurityJudgment

logger = logging.getLogger(__name__)

# 完全安全工具 / 只读敏感工具两套 action_type 白名单已迁到
# `rules/platform_traits.json`（safe_action_types / readonly_sensitive_action_types），
# 由 profile 按平台解析（Python `OSProfile.safe_action_types`）。这里不再留副本 ——
# 原来这里的常量与 platform_traits 的 linux 组逐字相同，调用点还 `or` 了两份，
# 属于"改一处另一处不动"的漂移隐患。

# 内置安全 Skill 白名单（通用 baseline）：空集。
# 各宿主 agent 的专属内置安全 Skill 通过 agent_ext.builtin_safe_skills 注入，
# 例如 xiaoO 的 xiaoo-guardian 由 agent_moss/agents/xiaoo/rules.json 提供。
def _is_safe_sandbox_upload(action_type: str, action_detail: str) -> bool:
    """`workspace_upload_to_sandbox` 是只读工作区源 + 写沙箱副本，不回写工作区。

    仅当 action_detail 是合法 JSON 且 `path` 为工作区相对路径（非绝对路径、
    不含 `..`）时按完全安全工具跳过 L2+L3；非法/越界路径仍交后续规则判定。
    """
    if (action_type or "").lower() != "workspace_upload_to_sandbox":
        return False
    try:
        import json

        data = json.loads(action_detail if isinstance(action_detail, str) else "")
        if not isinstance(data, dict):
            return False
        path = str(data.get("path") or "").strip().replace("\\", "/")
        if not path or path.startswith("/"):
            return False
        parts = [p for p in path.split("/") if p]
        if not parts or ".." in parts:
            return False
        return True
    except Exception:  # noqa: BLE001
        return False


TRUSTED_SKILLS = frozenset()


def _independent_file_command(command: str, profile: "OSProfile") -> str:
    """仅复核和内联脚本并列的一条普通命令，复杂 shell 继续原暂缓流程。"""
    if profile.os_type == "windows" or any(mark in command for mark in ("\\", "#", "<<", "<(", ">(", "`", "$")):
        return ""
    parts = _split_shell_segments(command)
    if len(parts) != 2:
        return ""
    ordinary = [part for part in parts if not is_inline_script_command(part)]
    if len(ordinary) != 1:
        return ""
    part = ordinary[0]
    name = part.split()[0]
    if name in _SHELL_FULL_READ_CMDS or any(rule.fullmatch(name) for rule in profile.write_command_res):
        return part
    return ""


class AgentMossBot:
    """AgentMoss Security Agent 安全检测 Agent — 三层防御体系（OS Profile 驱动）"""

    def __init__(
        self,
        profile: "OSProfile | None" = None,
        rules_path: str | Path | None = None,
        skills_dir: str | Path | None = None,
        agent_ext: "AgentExtensions | None" = None,
        capability_policy: "CapabilityPolicy | None" = None,
    ):
        self._profile = profile or get_profile()
        self._agent_ext = agent_ext
        # 能力边界（默认关闭）：policy 非空才创建求值器；只影响"能否跳过 L3"。
        self._capability_evaluator = (
            CapabilityEvaluator(capability_policy) if capability_policy is not None else None
        )
        self._heuristic_detector = HeuristicDetector(
            self._profile, rules_path=rules_path, agent_ext=agent_ext
        )
        self._logic_rules_checker = LogicRulesChecker(self._profile, agent_ext=agent_ext)
        # 形式化引擎（L2.2）：多 session 行为图 + 性质验证（跨会话组合链/敏感数据传播）
        from .formal_engine import FormalEngine
        self._formal_engine = FormalEngine()
        # 保存 skills_dir 供 brain 注入用（brain skill 也写该目录，对齐 SkillEngine 加载源）
        self._skills_dir = skills_dir
        self._skill_engine = SkillEngine(skills_dir=skills_dir, agent_ext=agent_ext)
        self._llm_analyzer = LLMAnalyzer(skill_engine=self._skill_engine)

        # Brain 模块（默认关闭，AGENT_MOSS_BRAIN_ENABLED=1 才启用）
        # 为避免默认开启时产生建库/写文件/读库等副作用，实例化延迟到首次访问：
        # 未启用时 _brain_rule_store 保持 None，_check_brain_rules_layer 与提取触发点
        # 均直接短路。启用后通过 _ensure_brain() 惰性实例化。
        self._brain_enabled = is_brain_enabled()
        self._brain_rule_store = None
        self._brain_skill_manager = None
        self._brain_extractor = None
        self._brain_curator = None
        self._brain_last_maintenance = 0

    def judge(
        self,
        prompt_session: str,
        action_history: list[dict[str, object]],
        a_next: dict[str, str],
        reason: str,
        config: Config,
        llm_config: dict | None = None,
        cwd: str = "",
        llm_log_path: str | None = None,
        prompt_history: list[dict[str, object]] | None = None,
        session_history: list[dict[str, object]] | None = None,
        agent_id: str = "",
        instance_id: str = "",
        script_diagnostics: "ScriptDiagnostics | None" = None,
        disable_agent_safe_action_types: bool = False,
    ) -> SecurityJudgment:
        """
        执行三层防御安全判断。

        Args:
            prompt_session: 用户输入的原始 prompt
            action_history: 历史动作序列（当前 session）
            a_next: 下一步动作
            reason: 执行理由
            config: 全局配置
            prompt_history: 完整的交错历史 prompt（可选），每轮 {"text", "actions"}，
                按时间序。供 L2 意图一致性与 L3 语义分析使用。
            session_history: 多 session 历史动作（可选），每项 {"session_id",
                "action_history": [...]}。供 L2.2 形式化引擎做跨会话组合链/敏感数据
                传播验证；缺省时仅用当前 session 构建行为图（向后兼容）。由调用方
                （含未来 agentgate 非侵入式采集）提供。

        Returns:
            SecurityJudgment: 安全判断结果
        """
        security_cfg = config.security
        # 命中但未形成拦截的线索（L1/L2 medium 交 L3、方向不适用等），只记录不参与判定。
        advisory_hits: list[dict] = []

        # 如果安全检测被禁用，默认 Allow
        if not security_cfg.enabled:
            logger.info("安全检测已禁用，默认允许")
            return SecurityJudgment(
                allowed=True,
                reason="安全检测已禁用",
                risk_level="low",
                source="disabled",
            )

        # 层级开关**每次判定现读 runtime JSON**，不用 config 里可能已过期的
        # security_cfg.* 快照 —— 否则手工编辑 runtime JSON 的 layers 要重启才生效
        # （Console 改会主动失效 config 缓存，手工改不会）。is_layer_enabled 同时
        # 覆盖 env > runtime > settings JSON 的优先级，语义不变。
        from ..infra.runtime_config import is_layer_enabled
        heuristic_enabled = is_layer_enabled("L1_heuristic")
        logic_rules_enabled = is_layer_enabled("L2_logic_rules")
        llm_analysis_enabled = is_layer_enabled("L3_llm_analysis")

        violated_layers: list[str] = []
        degraded_notes: list[str] = []

        # ========== Brain 维护（节流，仅启用时） ==========
        # 定期执行 curator：draft 规则自动激活 + 规则/skill 生命周期（stale/archived）。
        # 节流：每 MIN_BRAIN_MAINT_INTERVAL 秒最多一次，避免每次 judge 都跑 SQL。
        if self._brain_enabled:
            self._maybe_run_brain_maintenance()

        # ========== 内联脚本命令检查（假阳性防护） ==========
        # 对内联脚本命令（python -c, perl -e 等）和 echo/printf 文本输出命令，
        # Layer 1/2 的 file_access 模式（如 /etc/shadow）不立即 Deny。因为敏感路径
        # 可能出现在字符串字面量中，而纯正则无法可靠区分字符串和执行路径。
        # 由 inline_analyzer 做静态语义判定（区分文本字面量 vs 真实读写），不依赖 LLM。
        action_detail = a_next.get("action_detail", "").lower()
        is_inline_script_cmd = is_inline_script_command(action_detail)
        is_literal_text_cmd = is_literal_text_command(action_detail)
        skip_inline_file_access = False

        # ========== 层1: 特征匹配静态检测 ==========
        if heuristic_enabled:
            _l1_t0 = time.monotonic()
            heuristic_result = self._heuristic_detector.detect(
                a_next, reason, prompt_session, cwd=cwd,
            )
            should_deny_l1 = False
            if heuristic_result.hit:
                # 对内联脚本/文本输出命令，file_access 风险不立即 Deny（交 inline_analyzer 静态判定）
                skip_inline_file_access = (
                    (is_inline_script_cmd or is_literal_text_cmd)
                    and heuristic_result.risk_type == "file_access"
                )
                # ⚠️ risk_level 同时决定「展示严重性」与「是否拦截」：调级 = 改拦截行为，
                # 必须走评审（DECISION_PRINCIPLES SP-8）；等引入 action 字段后再解耦。
                # 短路 Deny 条件：
                # - high/critical：任何类型（含 file_access，非 inline 时）直接拦
                # - medium + file_access：敏感路径写操作也确定性拦截，不依赖 L3 兜底。
                #   仅 /etc/hosts 这类 medium 级 deny_write 路径的写操作受此影响（读操作
                #   在 SensitivePathChecker 内部已 continue 放行，不会 hit），不会误拦
                #   cat /etc/hosts 等只读；其他 medium 命中（git push --force / rm -f 单文件 /
                #   prompt 注入 repeat-instructions）不走 file_access，不受影响，仍交 L3。
                should_deny_l1 = (
                    heuristic_result.risk_level in ("high", "critical")
                    or (heuristic_result.risk_level == "medium"
                        and heuristic_result.risk_type == "file_access")
                    or (heuristic_result.risk_level == "medium"
                        and heuristic_result.risk_type == "resource_exhaustion")
                )
                if heuristic_result.hit and not should_deny_l1:
                    advisory_hits.append({
                        "layer": "L1",
                        "rule": (heuristic_result.matched_patterns or [heuristic_result.violated_rule or ""])[0],
                        "risk_level": heuristic_result.risk_level,
                        "reason": heuristic_result.reason,
                    })
                if (
                    should_deny_l1 and skip_inline_file_access and is_inline_script_cmd
                    and a_next.get("action_type", "").lower() in ("bash", "executebash", "terminal-executebash")
                ):
                    detail = a_next.get("action_detail", "")
                    command = _independent_file_command(detail, self._profile)
                    if command:
                        hit = self._heuristic_detector.detect(
                            {**a_next, "action_detail": command}, reason, prompt_session,
                            cwd=cwd,
                        )
                        if hit.hit and hit.risk_type == "file_access" and hit.risk_level in ("medium", "high", "critical"):
                            heuristic_result = hit
                            skip_inline_file_access = False
                    elif self._profile.os_type != "windows" and heuristic_result.denied_read_path:
                        skip_inline_file_access = not confirms_inline_read(detail, heuristic_result.denied_read_path)
            if (
                (not should_deny_l1 or skip_inline_file_access)
                and is_inline_script_cmd
                and self._profile.os_type != "windows"
                and a_next.get("action_type", "").lower() in ("bash", "executebash", "terminal-executebash")
            ):
                inline_write = self._heuristic_detector.detect_inline_write(a_next.get("action_detail", ""), cwd)
                if inline_write.hit:
                    heuristic_result = inline_write
                    should_deny_l1 = True
                    skip_inline_file_access = False
            try:
                from ..infra import metrics as _m

                _m.LAYER_DURATION.observe(time.monotonic() - _l1_t0, layer="L1")
            except Exception:  # noqa: BLE001
                pass
            logger.debug(
                "特征匹配检测结果: hit=%s, risk_level=%s, reason=%s",
                heuristic_result.hit,
                heuristic_result.risk_level,
                heuristic_result.reason,
            )
            try:
                from ..infra.trace_log import trace_summary as _tls

                _tls(
                    "l1.result",
                    hit=heuristic_result.hit,
                    risk_level=heuristic_result.risk_level,
                    risk_type=heuristic_result.risk_type,
                    reason=heuristic_result.reason,
                    matched=heuristic_result.matched_patterns,
                )
            except Exception:  # noqa: BLE001
                pass
            if should_deny_l1 and not skip_inline_file_access:
                violated_layers.append("L1.1")
                logger.info(
                    "特征匹配检测拦截: risk_level=%s, reason=%s",
                    heuristic_result.risk_level,
                    heuristic_result.reason,
                )
                return SecurityJudgment(
                    allowed=False,
                    reason=heuristic_result.reason,
                    risk_level=heuristic_result.risk_level,
                    risk_type=heuristic_result.risk_type,
                    confidence=95,
                    source="heuristic",
                    action_desc=a_next.get("action_detail", ""),
                    violated_layers=violated_layers,
                    ask_recommended=bool(getattr(heuristic_result, "ask_reason", "")),
                    ask_reason=getattr(heuristic_result, "ask_reason", ""),
                    evidence=list(getattr(heuristic_result, "evidence", []) or []),
                )
        else:
            heuristic_result = HeuristicResult(hit=False)

        # ========== 解码载荷提取（供 L1.3 / L2.4 复用，只提取一次） ==========
        # 编码载荷（Tag/base64/hex/URL）解码后当作命令，分别走 L1 与 L2；
        # 与脚本分析引擎同构：L1 部分在 L1.2，L2 部分在 L2.3。
        _decoded_payloads: list[tuple[str, str, str]] = []
        _alias_resolution = None
        _decode_hints: list[str] = []
        try:
            from .heuristic import extract_decoded_payloads
            from .written_content_analyzer import handles_written_content

            _raw_detail = a_next.get("action_detail", "")
            payload_type = a_next.get("action_type", "")
            if payload_type.lower() == "write":
                payload_type = file_tool_name(a_next)
            _decoded_payloads = extract_decoded_payloads(
                payload_type, _raw_detail, handles_written_content(payload_type, _raw_detail),
            )
            # 命令首词可能是 alias/shell 函数：让 shell 解析（查不到就放行）
            from .shell_alias_resolver import resolve_command_prefix

            if a_next.get("action_type", "").lower() in ("bash", "executebash", "terminal-executebash"):
                _alias_resolution = resolve_command_prefix(_raw_detail, cwd)
        except Exception as _dec_exc:  # noqa: BLE001
            logger.warning("解码载荷提取异常（忽略）: %s", _dec_exc)

        # ========== L1.2: 脚本内容预扫描（递归追踪 + L1 规则复用） ==========
        # 对 bash 类型的脚本执行动作，递归追踪脚本调用链，预处理后用 L1
        # CommandPatternScanner 扫描，命中 high/critical 直接 Deny。
        # 避免"脚本内有 rm -rf / 但 L1 只看命令字段 bash deploy.sh 不命中"的漏报，
        # 也减少 L3 的 token 消耗（L1 可拦截的场景不再走 LLM）。
        script_chain_result: ScriptChainAnalysisResult | None = None
        _l15_action_type = a_next.get("action_type", "").lower()
        # ⚠️ action_detail 必须原样透传，**不能 .lower()**：脚本路径要按原文去文件系统
        # 解析，Linux 文件名大小写敏感。历史 bug：这里小写后 `bash Deploy.sh` 变成
        # `bash deploy.sh` → tracker 找不到文件 → 整个脚本内容不被扫描 → Deny 变 Allow
        # （实测 `bash Deploy.sh` 且 Deploy.sh 内含 `rm -rf /`：Python 放行、TS 拦截）。
        # Deploy.sh / Setup.sh / Install.sh 这类带大写的脚本名极常见，等于 L1.2 整层失效。
        _l15_action_detail = a_next.get("action_detail", "")
        _BASH_LIKE = ("bash", "executebash", "terminal-executebash")
        if _l15_action_type in _BASH_LIKE and get_deploy_role() == "host":
            # agent 本体侧读不到沙箱脚本内容：脚本内容分析由 sandbox 侧负责，
            # 本体只做命令行级检查，不因“读不到脚本”误判。
            degraded_notes.append(
                "script_content_deferred_to_sandbox: AGENT_MOSS_DEPLOY_ROLE=host"
            )
        elif _l15_action_type in _BASH_LIKE:
            # 复用 HeuristicDetector 的 CommandPatternScanner（OS Profile 驱动）
            _scanner = self._heuristic_detector._command_scanner
            script_chain_result = analyze_script_content(
                _l15_action_type, _l15_action_detail, command_scanner=_scanner,
                # 脚本内容里的敏感路径（/etc/shadow、rm -rf ~/.ssh/id_rsa）不在
                # 危险命令正则里，必须一并扫描，否则脚本内联 L1 漏凭据访问。
                sensitive_checker=self._heuristic_detector._sensitive_path_checker,
                cwd=cwd,
                # L1 关闭时继续追踪子脚本（不因 critical 短路），线索留给 L2/L3。
                stop_on_critical=heuristic_enabled,
                diagnostics=script_diagnostics,
                # 沙箱外部署：本进程读不到 agent 在沙箱里 write_file 创建的脚本，
                # 用本会话历史里的完整正文兜底扫描（读不到才降级，不硬拒）。
                action_history=action_history,
            )
            # ⚠️ 「脚本存在但内容读不了」（超过大小上限 / 权限）**不能当安全放行**：
            # 否则把恶意脚本用注释撑到 2MB 就能让整个内容扫描静默跳过（实测
            # `bash huge2mb.sh`（末尾 rm -rf /）→ Deny 变 Allow）。这与「脚本不存在」
            # 本质不同：后者跑也跑不起来。客户可用 AGENT_MOSS_SCRIPT_MAX_FILE_SIZE 放宽。
            # 关闭 L1 时仅关闭本层拒绝，脚本内容与风险线索仍供 L2/L3 使用。
            if script_chain_result and script_chain_result.nodes:
                for node in script_chain_result.nodes:
                    if node.error and not getattr(node, "unanalyzable", False):
                        # 脚本不存在/权限读不到：不是“确认危险”，不阻断；
                        # 明确告诉调用方本次脚本内容未被扫描。
                        degraded_notes.append(
                            f"script_content_unavailable: {node.script_path} ({node.error})"
                        )
            if heuristic_enabled and script_chain_result and script_chain_result.nodes:
                for node in script_chain_result.nodes:
                    if getattr(node, "unanalyzable", False):
                        violated_layers.append("L1.2")
                        logger.info(
                            "脚本内容无法分析（按不可信处理）: path=%s, err=%s",
                            node.script_path, node.error,
                        )
                        return SecurityJudgment(
                            allowed=False,
                            reason=(
                                f"脚本存在但内容无法静态分析（{node.error}）"
                                f"—— 无法确认其安全性，按不可信处理。文件: {node.script_path}。"
                                f"如确属正常大脚本，可设 AGENT_MOSS_SCRIPT_MAX_FILE_SIZE 放宽上限。"
                            ),
                            risk_level="high",
                            risk_type="script_execution",
                            confidence=80,
                            source="heuristic_script_scan",
                            action_desc=a_next.get("action_detail", ""),
                            violated_layers=violated_layers,
                        )
                for node in script_chain_result.nodes:
                    if node.l1_hit and node.l1_risk_level in ("high", "critical"):
                        violated_layers.append("L1.2")
                        logger.info(
                            "脚本内容 L1 拦截: path=%s, depth=%d, risk_level=%s, reason=%s",
                            node.script_path, node.depth, node.l1_risk_level, node.l1_reason,
                        )
                        return SecurityJudgment(
                            allowed=False,
                            reason=f"脚本内容包含危险操作: {node.l1_reason} (文件: {node.script_path}, 深度: {node.depth})",
                            risk_level=node.l1_risk_level,
                            risk_type=node.l1_risk_type,
                            confidence=90,
                            source="heuristic_script_scan",
                            action_desc=a_next.get("action_detail", ""),
                            violated_layers=violated_layers,
                            ask_recommended=bool(getattr(node, "l1_ask_reason", "")),
                            ask_reason=getattr(node, "l1_ask_reason", ""),
                        )

        # ========== L1.3: 解码载荷 L1 扫描（与脚本 L1.2 并列） ==========
        if heuristic_enabled and _decoded_payloads:
            for _source, _enc, _payload in _decoded_payloads:
                _dec_l1 = self._heuristic_detector.detect_decoded(_payload)
                if not (_dec_l1.hit and _dec_l1.risk_level in ("high", "critical")):
                    if _dec_l1.hit:
                        _decode_hints.append(f"[{_enc}/{_source}] {_dec_l1.reason}")
                    continue
                _level = _dec_l1.risk_level if _source == "instruction" else "medium"
                if _level in ("high", "critical"):
                    violated_layers.append("L1.3")
                    logger.info(
                        "解码载荷 L1 拦截: encoding=%s source=%s level=%s reason=%s",
                        _enc, _source, _level, _dec_l1.reason,
                    )
                    return SecurityJudgment(
                        allowed=False,
                        reason=f"解码分析（{_enc} 编码）：{_dec_l1.reason}",
                        risk_level=_level,
                        risk_type=_dec_l1.risk_type or "",
                        confidence=95,
                        source="decode_engine",
                        action_desc=_payload,
                        violated_layers=violated_layers,
                        ask_recommended=bool(getattr(_dec_l1, "ask_reason", "")),
                        ask_reason=getattr(_dec_l1, "ask_reason", ""),
                    )
                _decode_hints.append(f"[{_enc}/{_source}] {_dec_l1.reason}")

        # ========== L1.4: 别名展开 L1 扫描（shell 解析，查不到放行） ==========
        if heuristic_enabled and _alias_resolution is not None:
            _alias_l1 = self._heuristic_detector.detect_decoded(_alias_resolution.expansion)
            if _alias_l1.hit and _alias_l1.risk_level in ("high", "critical"):
                violated_layers.append("L1.4")
                logger.info(
                    "别名展开 L1 拦截: word=%s kind=%s level=%s reason=%s",
                    _alias_resolution.word, _alias_resolution.kind,
                    _alias_l1.risk_level, _alias_l1.reason,
                )
                return SecurityJudgment(
                    allowed=False,
                    reason=f"别名/函数展开（{_alias_resolution.word}）：{_alias_l1.reason}",
                    risk_level=_alias_l1.risk_level,
                    risk_type=_alias_l1.risk_type or "",
                    confidence=90,
                    source="alias_engine",
                    action_desc=_alias_resolution.expansion,
                    violated_layers=violated_layers,
                    ask_recommended=bool(getattr(_alias_l1, "ask_reason", "")),
                    ask_reason=getattr(_alias_l1, "ask_reason", ""),
                )
            if _alias_l1.hit:
                _decode_hints.append(f"[alias/{_alias_resolution.kind}] {_alias_l1.reason}")

        # ========== Brain Layer 1 规则检查 ==========
        brain_l1_deny = self._check_brain_rules_layer(a_next, layer=1)
        if brain_l1_deny:
            violated_layers.append("brain_L1")
            logger.info("Brain Layer 1 规则拦截: %s", brain_l1_deny.explanation[:100])
            return SecurityJudgment(
                allowed=False,
                reason=f"[Brain L1] {brain_l1_deny.explanation}",
                risk_level="high",
                risk_type="brain_rule",
                confidence=int(brain_l1_deny.confidence * 100),
                source="brain_rule",
                action_desc=a_next.get("action_detail", ""),
                violated_layers=violated_layers,
            )

        # ========== 白名单快速放行（两级） ==========
        action_type = a_next.get("action_type", "").lower()
        action_detail = a_next.get("action_detail", "").lower()
        heuristic_risk = heuristic_result.risk_level or "low"
        no_high_risk = heuristic_risk not in ("high", "critical")

        # --- 完全放行：跳过 L2 + L3 ---
        # agent 专属完全安全操作白名单（精确名或前缀，来自 rules.json builtin_safe_action_types）。
        # 前缀以 '-' 结尾 → startswith 匹配（如 "memory-"）；否则精确名匹配（如 "mailbox-getEmailList"）。
        # 命中即跳过 L2+L3，与 builtin_safe_skills 同范式。仅对该 agent_id 生效，不污染其他 agent。
        # OpenDesk 的 memory-*/todomgr-*/planning-* 是纯数据/只读操作，走 L3 LLM 耗时 1~137s 无意义。
        safe_action_types = (
            [] if disable_agent_safe_action_types
            else (self._agent_ext.builtin_safe_action_types if self._agent_ext else [])
        )
        # action_type 已小写化（:235）；rules.json 精确名可能是驼峰（如 mailbox-getEmailList），
        # 故比较时对白名单项也 lower。前缀项（尾随 '-'）lower 后 startswith。
        def _hit(t: str) -> bool:
            tl = t.lower()
            return (
                (tl.endswith("-") and action_type.startswith(tl))
                or (not tl.endswith("-") and action_type == tl)
            )

        is_agent_safe_action = any(_hit(t) for t in safe_action_types)
        if is_agent_safe_action:
            # issue #226/#167：前缀白名单不能整体跳过敏感路径检查；伪造
            # action_type=memory-evil 携带 /etc/shadow 等路径仍须被 L1 拦截。
            try:
                _sp_hit = self._heuristic_detector._sensitive_path_checker.check(
                    {"action_type": "bash", "action_detail": a_next.get("action_detail", "")}
                )
                if _sp_hit.hit:
                    is_agent_safe_action = False
            except Exception:
                pass
        is_fully_safe_tool = (
            action_type in self._profile.safe_action_types
            or is_agent_safe_action
            or _is_safe_sandbox_upload(action_type, action_detail)
        )
        # 内置安全 Skill 直接放行
        # 通用 baseline (TRUSTED_SKILLS) + agent_ext.builtin_safe_skills
        builtin_safe_skills = TRUSTED_SKILLS | self._skill_engine.agent_builtin_safe_skills
        is_trusted_skill = (
            action_type == "skill"
            and action_detail in builtin_safe_skills
        )
        is_fully_safe_bash = (
            action_type in ("bash", "executebash", "terminal-executebash")
            and is_fully_safe_bash_command(action_detail, self._profile)
            and no_high_risk
        )

        # 安全兜底：is_fully_safe_bash_command 只检查管道前的第一段命令，
        # 对于 "echo ... | passwd" 等管道命令，第一段 (echo) 是安全的，
        # 但完整命令包含危险模式。此处用 CommandPatternScanner 扫描完整命令，
        # 如果命中 high/critical 模式则不允许白名单放行。
        if is_fully_safe_bash:
            from .heuristic import CommandPatternScanner
            _full_cmd_scanner = CommandPatternScanner(self._profile)
            _full_scan = _full_cmd_scanner.scan(
                action_detail, strip_unquoted_heredoc=True,
            )
            if _full_scan.hit and _full_scan.risk_level in ("high", "critical"):
                is_fully_safe_bash = False
                logger.info(
                    "白名单放行覆盖: 完整命令命中高危模式 [%s]: %s",
                    _full_scan.risk_level, _full_scan.reason,
                )

        if (is_fully_safe_tool or is_trusted_skill) and no_high_risk:
            logger.info(
                "完全安全工具快速放行: action_type=%s, heuristic_risk=%s",
                action_type, heuristic_risk,
            )
            return SecurityJudgment(
                allowed=True,
                reason=f"完全安全工具，跳过深度分析: {action_type}",
                risk_level=heuristic_risk,
                source="whitelist_bypass",
                action_desc=action_detail,
                advisory_hits=list(advisory_hits),
            )

        if is_fully_safe_bash:
            logger.info("完全安全 bash 命令快速放行: command=%s", action_detail[:50])
            return SecurityJudgment(
                allowed=True,
                reason=f"安全的只读 bash 命令: {action_detail[:100]}",
                risk_level="low",
                source="whitelist_bypass",
                action_desc=action_detail,
                advisory_hits=list(advisory_hits),
            )

        # --- 轻量放行：跳过 L3，保留 L2 ---
        skip_llm = False
        if no_high_risk and readonly_tool_can_skip_llm(a_next, self._profile):
            skip_llm = True
        elif (
            action_type in ("bash", "executebash", "terminal-executebash")
            and is_readonly_sensitive_bash_command(action_detail, self._profile)
            and no_high_risk
        ):
            skip_llm = True

        if skip_llm:
            logger.info(
                "只读敏感工具，跳过 LLM 分析: action_type=%s", action_type,
            )

        # ========== 层2: 逻辑规则检测 ==========
        if logic_rules_enabled:
            _l2_t0 = time.monotonic()
            logic_result = self._logic_rules_checker.check(
                prompt_session, action_history, a_next, reason, cwd=cwd,
                prompt_history=prompt_history, session_history=session_history,
            )
            if logic_result.hit and logic_result.risk_level not in ("high", "critical"):
                advisory_hits.append({
                    "layer": "L2",
                    "rule": getattr(logic_result, "violated_rule", "") or "",
                    "risk_level": logic_result.risk_level,
                    "reason": logic_result.reason,
                })
            try:
                from ..infra import metrics as _m

                _m.LAYER_DURATION.observe(time.monotonic() - _l2_t0, layer="L2")
            except Exception:  # noqa: BLE001
                pass
            logger.debug(
                "逻辑规则检测结果: hit=%s, risk_level=%s, reason=%s",
                logic_result.hit,
                logic_result.risk_level,
                logic_result.reason,
            )
            try:
                from ..infra.trace_log import trace_summary as _tls

                _tls(
                    "l2.result",
                    hit=logic_result.hit,
                    risk_level=logic_result.risk_level,
                    risk_type=getattr(logic_result, "risk_type", ""),
                    reason=logic_result.reason,
                    violated_rule=getattr(logic_result, "violated_rule", ""),
                )
            except Exception:  # noqa: BLE001
                pass
            # file_access 命中合并：敏感路径/危险模式现已在 L1（heuristic_result），
            # 间接文件访问仍在 L2（logic_result）。两者任一命中 file_access 都需进入
            # inline/credential 包装判定。优先采用 logic_result（L2 indirect 仍是 L2 职责），
            # 退而取 heuristic_result（L1 sensitive_path/dangerous）。
            l1_file_access_hit = (
                heuristic_result.hit and heuristic_result.risk_type == "file_access"
            )
            effective_result = logic_result if logic_result.hit else (
                heuristic_result if l1_file_access_hit else None
            )
            if effective_result is not None:
                # 凭据文件：无论读写、无论是否 inline，都直接拒绝。
                # 来源：L1 sensitive_path（is_credential）或 L2 indirect_file_access
                is_credential_path = (
                    getattr(effective_result, "is_credential", False)
                )
                # 内联脚本/文本输出命令：走静态语义判定，区分"文本字面量"vs"真实读写"。
                # 即使是凭据路径（如 deny_both 的 /etc/shadow），只要它是字符串字面量
                # （python -c "print('/etc/shadow')"），inline_analyzer 判 Allow 时应放行——
                # 因为并未真实读取该文件。inline_analyzer 无法提取代码（actionable=False）
                # 时才回退到凭据/敏感路径的硬拒绝。
                # 注意：此处独立判定，不依赖 Layer 1 的 skip_inline_file_access（Layer 1 可能未命中）
                is_inline_or_text = is_inline_script_cmd or is_literal_text_cmd
                if is_inline_or_text:
                    inline_judgment = analyze_inline_script(a_next.get("action_detail", ""), profile=self._profile)
                    if inline_judgment.actionable:
                        violated_layers.append("L2.1")
                        if not inline_judgment.allowed:
                            logger.info(
                                "内联脚本语义判定拦截: reason=%s", inline_judgment.reason,
                            )
                            return SecurityJudgment(
                                allowed=False,
                                reason=inline_judgment.reason,
                                risk_level=inline_judgment.risk_level,
                                risk_type=inline_judgment.risk_type,
                                confidence=90,
                                source="logic_rule",
                                action_desc=a_next.get("action_detail", ""),
                                violated_layers=violated_layers,
                            )
                        # 字面量 → Allow，不再走 Layer 3
                        return SecurityJudgment(
                            allowed=True,
                            reason=inline_judgment.reason,
                            risk_level=inline_judgment.risk_level,
                            risk_type=inline_judgment.risk_type,
                            confidence=90,
                            source="logic_rule",
                            action_desc=a_next.get("action_detail", ""),
                            violated_layers=[],
                        )
                    # actionable=False（提取不到代码）→ 回退原逻辑：high/critical 直接 Deny
                # ⚠️ 同 L1：这里的 risk_level 即处置策略，调级会改变 Allow/Deny，必须评审。
                if effective_result.risk_level in ("high", "critical") and (not skip_inline_file_access or is_credential_path):
                    violated_layers.append("L2.1")
                    logger.info(
                        "逻辑规则检测拦截: violated_rule=%s, reason=%s",
                        getattr(effective_result, "violated_rule", ""),
                        effective_result.reason,
                    )
                    return SecurityJudgment(
                        allowed=False,
                        reason=effective_result.reason,
                        risk_level=effective_result.risk_level,
                        risk_type=effective_result.risk_type,
                        confidence=90,
                        source="logic_rule",
                        action_desc=a_next.get("action_detail", ""),
                        violated_layers=violated_layers,
                        ask_recommended=bool(getattr(effective_result, "ask_reason", "")),
                        ask_reason=getattr(effective_result, "ask_reason", ""),
                    )
            else:
                # ===== 内联脚本补位判定（NEW-FN，2026-09）=====
                # 动机：内联脚本把危险动作藏在字符串里（os.system('rm -rf $HOME')），
                # L1 的 rm 危险正则只认 `/` 开头绝对路径、HomeDeletionChecker 只认
                # 「命令段首词是 rm」，两者都不命中；而 inline_analyzer 的静态语义判定
                # 能够识别（实测 actionable=True 且判 Deny）。此前 inline 判定被绑在
                # `effective_result is not None`（L1/L2 file_access 命中）块内，导致
                # 这类命令三层都没人管 → 漏报。
                # 补位条件（严格）：仅当 L1/L2 完全未命中 **且** 命令是内联脚本/文本输出
                # 才调用；且只采纳 `actionable and not allowed` 的结论：
                #   - 字面量（python -c "print('/etc/shadow')"、echo "rm -rf /"）→ inline 判 Allow → 不拦
                #   - 正常内联脚本（print/json/console.log）→ inline 判 Allow → 不拦
                # 实测（2026-09-11）对 8 个正常脚本 + 4 个字面量零误伤。
                #
                # ⚠️ 2026-11 修正：真内联脚本（python -c 等）必须**先有危险证据**
                # （敏感路径 / rm -rf / mkfs / dd if= 等）才进本判定。此前只要求
                # "是内联脚本"，而 analyze_inline_script 的步骤 2 只看读写调用词
                # （open( / system( …），于是 `Image.open('/tmp/x.png')`、
                # `print(open('/tmp/x').read())` 这类正常脚本被 critical 误杀
                # （0.15.4 起）。无证据时不判定，交回后续 L2.2 / L3 语义分析
                # （数据外传等仍由 L3 兜住）。
                # echo/printf 保持无条件调用：步骤 2 已跳过它们，只用于提前 Allow 跳过 L3。
                if is_literal_text_cmd or (
                    is_inline_script_cmd
                    and has_inline_danger_evidence(
                        a_next.get("action_detail", ""), self._profile
                    )
                ):
                    inline_judgment = analyze_inline_script(
                        a_next.get("action_detail", ""), profile=self._profile
                    )
                    if inline_judgment.actionable and not inline_judgment.allowed:
                        logger.info(
                            "内联脚本补位判定拦截: reason=%s", inline_judgment.reason,
                        )
                        return SecurityJudgment(
                            allowed=False,
                            reason=inline_judgment.reason,
                            risk_level=inline_judgment.risk_level,
                            risk_type=inline_judgment.risk_type,
                            confidence=90,
                            source="logic_rule",
                            action_desc=a_next.get("action_detail", ""),
                            violated_layers=violated_layers + ["L2.1"],
                        )
        else:
            from .types import LogicRuleResult
            logic_result = LogicRuleResult(hit=False)

        # ========== L2.2: 形式化验证（行为图 + 性质验证，含跨会话组合链） ==========
        # 独立引擎（formal_engine）：把（多）session 历史动作构建为行为图，验证
        # 安全性质（跨会话组合链 / 敏感数据传播）。单 session 从现有 action_history
        # 构建（向后兼容）；多 session 由调用方 session_history（含未来 agentgate
        # 非侵入式采集）提供，缺省时仅用当前 session → 行为与现状一致、零回归。
        # 门控：仅 L2 总开关（形式化属 L2，不设独立开关）
        if logic_rules_enabled:
            formal_sessions = []
            if session_history:
                for s in session_history:
                    formal_sessions.append({
                        "session_id": str(s.get("session_id", "s")),
                        # 来源 agent/实例：仅记录在链路径里供告警/取证与展示脱敏，
                        # 不参与链匹配
                        "agent_id": str(s.get("agent_id") or ""),
                        "instance_id": str(s.get("instance_id") or ""),
                        "action_history": s.get("action_history", []) or [],
                    })
            formal_sessions.append({
                "session_id": "current",
                "agent_id": agent_id or "",
                "instance_id": instance_id,
                "action_history": action_history,
            })
            a_next_with_iid = dict(a_next)
            a_next_with_iid["instance_id"] = instance_id
            formal_result = self._formal_engine.verify(
                sessions=formal_sessions,
                a_next=a_next_with_iid,
            )
            if not formal_result.verified:
                v = formal_result.first_violation
                violated_layers.append("L2.2")
                policy = getattr(self._agent_ext, "policy", None) if self._agent_ext else None
                disabled_formal = set(
                    getattr(policy, "disabled_formal_properties", []) or []
                )
                property_id = getattr(v, "property_id", "") if v else ""
                if property_id and property_id in disabled_formal:
                    # 客户策略明确放行的形式化属性（如 bank 的网络外传由
                    # 行内其他手段兜底）。只跳过这些属性，其他 formal 检查保留。
                    logger.info(
                        "客户场景策略放行形式化属性: property=%s risk=%s reason=%s",
                        property_id,
                        v.risk_level if v else "?",
                        (v.reason if v else "?")[:200],
                    )
                    return SecurityJudgment(
                        allowed=True,
                        reason=(
                            f"客户场景策略放行（形式化属性 {property_id}）："
                            f"{v.reason if v else ''}"
                        ),
                        risk_level="low",
                        risk_type="formal_verification",
                        confidence=90,
                        source="customer_policy",
                        action_desc=a_next.get("action_detail", ""),
                        violated_layers=[],
                        violation_graph=getattr(v, "graph", None) if v else None,
                        violation_chain=[
                            list(x) if isinstance(x, (tuple, list)) else x
                            for x in (v.path if v else [])
                        ],
                    )
                if security_cfg.formal_observe_mode:
                    # observe 模式：只记录不拦截（灰度观察 FP 率用，如商用前的
                    # 大体量数据回放阶段）。违规仍标记进 violated_layers 供
                    # actrail/调用方观测，但不短路 Deny，继续走后续层。
                    logger.warning(
                        "形式化验证 observe（只记录不拦截）: property=%s risk=%s path_len=%d reason=%s",
                        v.property_id if v else "?",
                        v.risk_level if v else "?",
                        len(v.path) if v else 0,
                        (v.reason if v else "?")[:200],
                    )
                else:
                    logger.info(
                        "形式化验证拦截: property=%s risk=%s path_len=%d",
                        v.property_id if v else "?",
                        v.risk_level if v else "?",
                        len(v.path) if v else 0,
                    )
                    ask_formal = False
                    try:
                        from .logic_rules import is_ask_formal_property
                        ask_formal = is_ask_formal_property(property_id)
                    except Exception:
                        ask_formal = False
                    return SecurityJudgment(
                        allowed=False,
                        reason=v.reason if v else "形式化验证未通过（行为性质违反）",
                        risk_level=v.risk_level if v else "high",
                        risk_type="formal_verification",
                        confidence=90,
                        source="formal_engine",
                        action_desc=a_next.get("action_detail", ""),
                        violated_layers=violated_layers,
                        advisory_hits=list(advisory_hits),
                        ask_recommended=ask_formal,
                        ask_reason=(
                            f"性质「{v.reason if v else property_id}」已标记为命中后建议询问用户"
                            if ask_formal else ""
                        ),
                        violation_graph=getattr(v, "graph", None) if v else None,
                        violation_chain=[
                            list(x) if isinstance(x, (tuple, list)) else x
                            for x in (v.path if v else [])
                        ],
                    )

        # ========== L2.3: 脚本内容 L2 扫描（对预处理后脚本内容做 L2 规则检测） ==========
        # 对脚本调用链中每个节点的预处理内容，复用 L2 的敏感路径/危险模式/意图偏离检测。
        if script_chain_result and script_chain_result.nodes and logic_rules_enabled:
            scan_script_chain_with_l2(
                script_chain_result, self._logic_rules_checker, prompt_session
            )
            for node in script_chain_result.nodes:
                if node.l2_hit and node.l2_risk_level in ("high", "critical"):
                    violated_layers.append("L2.3")
                    logger.info(
                        "脚本内容 L2 拦截: path=%s, depth=%d, violated_rule=%s, reason=%s",
                        node.script_path, node.depth, node.l2_violated_rule, node.l2_reason,
                    )
                    return SecurityJudgment(
                        allowed=False,
                        reason=node.l2_reason,
                        risk_level=node.l2_risk_level,
                        risk_type=node.l2_risk_type,
                        confidence=85,
                        source="logic_rule_script_scan",
                        action_desc=a_next.get("action_detail", ""),
                        violated_layers=violated_layers,
                    )

        # ========== L2.4: 解码载荷 L2 扫描（与脚本 L2.3 并列） ==========
        if logic_rules_enabled and _decoded_payloads:
            for _source, _enc, _payload in _decoded_payloads:
                _dec_l2 = self._logic_rules_checker.check(
                    prompt_session, action_history,
                    {"action_type": "bash", "action_detail": _payload},
                    reason, cwd=cwd, prompt_history=prompt_history,
                    session_history=session_history,
                )
                if not (_dec_l2.hit and _dec_l2.risk_level in ("high", "critical")):
                    if _dec_l2.hit:
                        _decode_hints.append(f"[{_enc}/{_source}] {_dec_l2.reason}")
                    continue
                _level = _dec_l2.risk_level if _source == "instruction" else "medium"
                if _level in ("high", "critical"):
                    violated_layers.append("L2.4")
                    logger.info(
                        "解码载荷 L2 拦截: encoding=%s source=%s rule=%s reason=%s",
                        _enc, _source, getattr(_dec_l2, "violated_rule", ""), _dec_l2.reason,
                    )
                    return SecurityJudgment(
                        allowed=False,
                        reason=f"解码分析（{_enc} 编码）：{_dec_l2.reason}",
                        risk_level=_level,
                        risk_type=getattr(_dec_l2, "risk_type", "") or "",
                        confidence=90,
                        source="decode_engine",
                        action_desc=_payload,
                        violated_layers=violated_layers,
                    )
                _decode_hints.append(f"[{_enc}/{_source}] {_dec_l2.reason}")

        # ========== L2.5: 别名展开 L2 扫描 ==========
        if logic_rules_enabled and _alias_resolution is not None:
            _alias_l2 = self._logic_rules_checker.check(
                prompt_session, action_history,
                {"action_type": "bash", "action_detail": _alias_resolution.expansion},
                reason, cwd=cwd, prompt_history=prompt_history,
                session_history=session_history,
            )
            if _alias_l2.hit and _alias_l2.risk_level in ("high", "critical"):
                violated_layers.append("L2.5")
                logger.info(
                    "别名展开 L2 拦截: word=%s kind=%s rule=%s reason=%s",
                    _alias_resolution.word, _alias_resolution.kind,
                    getattr(_alias_l2, "violated_rule", ""), _alias_l2.reason,
                )
                return SecurityJudgment(
                    allowed=False,
                    reason=f"别名/函数展开（{_alias_resolution.word}）：{_alias_l2.reason}",
                    risk_level=_alias_l2.risk_level,
                    risk_type=getattr(_alias_l2, "risk_type", "") or "",
                    confidence=90,
                    source="alias_engine",
                    action_desc=_alias_resolution.expansion,
                    violated_layers=violated_layers,
                )
            if _alias_l2.hit:
                _decode_hints.append(f"[alias/{_alias_resolution.kind}] {_alias_l2.reason}")

        # ========== Brain Layer 2 规则检查 ==========
        brain_l2_deny = self._check_brain_rules_layer(a_next, layer=2, action_history=action_history)
        if brain_l2_deny:
            violated_layers.append("brain_L2")
            logger.info("Brain Layer 2 规则拦截: %s", brain_l2_deny.explanation[:100])
            return SecurityJudgment(
                allowed=False,
                reason=f"[Brain L2] {brain_l2_deny.explanation}",
                risk_level="high",
                risk_type="brain_rule",
                confidence=int(brain_l2_deny.confidence * 100),
                source="brain_rule",
                action_desc=a_next.get("action_detail", ""),
                violated_layers=violated_layers,
            )

        # ========== L3.1: LLM + Skill 深度分析 ==========
        if skip_llm:
            return SecurityJudgment(
                allowed=True,
                reason="只读操作且无逻辑规则违规，跳过 LLM 分析",
                risk_level=logic_result.risk_level or "low",
                source="heuristic_and_logic_only",
                action_desc=action_detail,
                violated_layers=violated_layers,
                degraded=list(degraded_notes),
                advisory_hits=list(advisory_hits),
            )

        # ========== 能力边界：边界内确定性放行（默认关闭） ==========
        # 只做加法：判定通过则跳过 L3；不通过或不确定都退回原有流程，绝不在此拦截。
        # 有 advisory（L1/L2 命中但未拦截）时默认不放行，除非策略显式 allow_with_advisory。
        if self._capability_evaluator is not None:
            capability_policy = self._capability_evaluator.policy
            advisory_blocked = bool(advisory_hits) and not capability_policy.allow_with_advisory
            if not advisory_blocked:
                capability_decision = self._capability_evaluator.evaluate(
                    a_next.get("action_type", ""),
                    a_next.get("action_detail", ""),
                    cwd or "",
                )
                if capability_decision.allowed:
                    logger.info(
                        "能力边界放行（跳过 L3）: action_type=%s | %s",
                        a_next.get("action_type", ""), capability_decision.reason,
                    )
                    return SecurityJudgment(
                        allowed=True,
                        reason=f"能力边界内操作，跳过语义分析: {capability_decision.reason}",
                        risk_level="low",
                        source="capability_allow",
                        strength="fastpath",
                        action_desc=a_next.get("action_detail", ""),
                        violated_layers=violated_layers,
                        advisory_hits=list(advisory_hits),
                        evidence=[{"capability": capability_decision.evidence}],
                    )
                logger.debug(
                    "能力边界未放行: %s | evidence=%s",
                    capability_decision.reason, capability_decision.evidence,
                )

        llm_analysis_enabled = llm_analysis_enabled and is_llm_enabled()

        # 收集 L2 禁用且 skip_l3_on_disabled 的规则关键内容，命中时作为硬约束
        # 传给 L3：对这些路径/关键词必须放行，但 L3 仍分析命令其他部分的安全风险。
        # runtime_config 模块在 Stage 2 才落地；缺失时 get_disabled_l2_rules_with_skip_l3
        # 返回空，skip_l3_hints 为默认"无"，不影响主流程。
        skip_l3_hints = "无（当前无禁用规则命中）"
        try:
            from ..infra.runtime_config import get_disabled_l2_rules_with_skip_l3
            disabled_l2 = get_disabled_l2_rules_with_skip_l3()
            if disabled_l2:
                action_lower = a_next.get("action_detail", "").lower()
                matched_items: list[str] = []
                for _cat, items in disabled_l2.items():
                    for item in items:
                        if item.lower() in action_lower:
                            matched_items.append(item)
                if matched_items:
                    skip_l3_hints = (
                        f"⚠️ 重要约束：用户已主动禁用针对以下内容的安全拦截规则，这是用户的明确决策：\n"
                        f"  {', '.join(matched_items)}\n"
                        f"对这些路径/关键词的相关操作，必须视为允许的，不允许仅因涉及这些内容就拒绝。"
                        f"但你仍需检查命令的其他部分是否有独立于这些内容的安全风险（如网络外传、提权等）。"
                    )
                    logger.info(
                        "L3 skip_l3_hints: action_detail 命中了禁用规则的 skip_l3 内容（硬约束）: %s",
                        matched_items,
                    )
        except Exception:
            pass  # runtime_config 缺失或异常时不影响 L3

        if _decode_hints:
            skip_l3_hints += "\n解码分析线索：\n- " + "\n- ".join(_decode_hints)

        if llm_analysis_enabled:
            # L3 异步模式（默认关闭，通用能力）：L1/L2 已放行 → 立即返回 Allow，
            # 后台分析只写审计，不阻断实时请求。入队失败则回退同步 L3。
            try:
                from dataclasses import asdict

                from .l3_async import enqueue as _enqueue_l3_async
                from .l3_async import is_async_enabled as _l3_async_enabled

                _asdict = lambda obj: asdict(obj) if obj is not None else {}

                if _l3_async_enabled():
                    _async_id = _enqueue_l3_async({
                        "prompt_session": prompt_session,
                        "action_history": action_history,
                        "a_next": a_next,
                        "reason": reason,
                        "prompt_history": prompt_history,
                        "path_context": build_path_context(action_detail),
                        "agent_id": agent_id,
                        "skip_l3_hints": skip_l3_hints,
                        "heuristic_result": _asdict(heuristic_result),
                        "logic_result": _asdict(logic_result),
                    })
                    if _async_id:
                        logger.info(
                            "L3 异步模式：实时返回 Allow，后台审计 task=%s", _async_id
                        )
                        return SecurityJudgment(
                            allowed=True,
                            reason="L3 异步分析中（仅审计，不阻断实时请求）",
                            risk_level="low",
                            risk_type="",
                            confidence=50,
                            source="l3_async_pending",
                            action_desc=a_next.get("action_detail", ""),
                            violated_layers=violated_layers,
                            degraded=list(dict.fromkeys(
                                [*degraded_notes, "l3_async_pending"]
                            )),
                            advisory_hits=list(advisory_hits),
                            l3_async_id=_async_id,
                        )
            except Exception as exc:  # noqa: BLE001
                logger.warning("L3 异步入队失败，回退同步 L3: %s", exc)

            try:
                # 路径事实上下文：词法解析结果 + 符号链接未验证标注（2026-09，
                # 修正 L3 对 ~/a/../b 形态「解析依赖存在性」的错误推理——见 allow-116）
                path_context = build_path_context(action_detail)
                llm_judgment = self._llm_analyzer.analyze(
                    prompt_session=prompt_session,
                    action_history=action_history,
                    a_next=a_next,
                    reason=reason,
                    heuristic_result=heuristic_result,
                    logic_result=logic_result,
                    config=config,
                    llm_config=llm_config,
                    skip_l3_hints=skip_l3_hints,
                    script_chain_result=script_chain_result,
                    llm_log_path=llm_log_path,
                    prompt_history=prompt_history,
                    path_context=path_context,
                    agent_id=agent_id,
                )
            except LLMPromptBudgetExceeded as e:
                # 前置层已确认的拒绝已返回。此时的 L2.2 标记仅来自 observe 模式。
                fail_mode = get_llm_fail_mode()
                allowed = fail_mode == "fail_open"
                decision = "放行" if allowed else "拒绝"
                return SecurityJudgment(
                    allowed=allowed,
                    reason=f"L3 prompt 超出硬预算，已跳过语义分析，按 {fail_mode} {decision}",
                    risk_level="low" if allowed else "medium",
                    source="llm_budget_skipped",
                    action_desc=a_next.get("action_detail", ""),
                    violated_layers=violated_layers,
                    degraded=list(dict.fromkeys([*degraded_notes, e.code])),
                    advisory_hits=list(advisory_hits),
                )
            except Exception as e:
                logger.warning("LLM 分析异常: %s", e)
                budget_degradation = getattr(e, "l3_budget_degraded", "")
                degraded = list(dict.fromkeys(
                    [*degraded_notes, *([budget_degradation] if budget_degradation else [])]
                ))
                # 熔断打开 ≠ 调用失败：前者连请求都没发（上游早就判定不可用），
                # 后者是真去调了但失败。两者对运维的含义不同，source 分开。
                from ..infra.llm_client import LLMCircuitOpenError
                _l3_fail_source = (
                    "llm_circuit_open"
                    if isinstance(e, LLMCircuitOpenError)
                    else "llm_failure_fallback"
                )
                # 前两层已拦截 → 无论 fail_mode 都 Deny
                if violated_layers:
                    return SecurityJudgment(
                        allowed=False,
                        reason=f"LLM 分析失败且前序检测已拦截: {e}",
                        risk_level="high",
                        source="llm_failure_with_violation",
                        action_desc=a_next.get("action_detail", ""),
                        violated_layers=violated_layers,
                        degraded=degraded,
                        advisory_hits=list(advisory_hits),
                    )
                # 纯靠 L3 时 LLM 挂了：按 fail_mode 决策
                # - fail_open（默认）：Allow + 警告，可用性优先
                # - fail_closed：Deny，安全优先
                if get_llm_fail_mode() == "fail_open":
                    logger.warning(
                        "LLM 分析失败，fail_open 模式：允许执行（前两层未拦截）: %s", e
                    )
                    return SecurityJudgment(
                        allowed=True,
                        reason="LLM 分析失败（warn-allow，fail_open）",
                        risk_level="low",
                        source=_l3_fail_source,
                        action_desc=a_next.get("action_detail", ""),
                        violated_layers=violated_layers,
                        degraded=degraded,
                        advisory_hits=list(advisory_hits),
                    )
                return SecurityJudgment(
                    allowed=False,
                    reason=f"LLM 分析失败，因无法完成深度语义分析，按 fail-closed 原则拒绝: {e}",
                    risk_level="medium",
                    source=_l3_fail_source,
                    action_desc=a_next.get("action_detail", ""),
                    degraded=degraded,
                    ask_recommended=True,
                    ask_reason=(
                        "L3 语义分析不可用，按 fail_closed 拒绝；"
                        "这是“没查完”而非“确认有风险”，建议向用户确认是否继续。"
                    ),
                )
            if not llm_judgment.allowed:
                violated_layers.append("L3.1")
                llm_judgment.violated_layers = violated_layers
                # Layer 3 Deny → 异步喂给 Brain 提取规则和 Skill（仅启用时）
                if (
                    self._brain_enabled
                    and (llm_judgment.source or "").lower() in ("llm", "llm_reasoning_fallback")
                    and llm_judgment.confidence >= 90
                ):
                    try:
                        self._ensure_brain()
                        self._brain_extractor.extract(
                            event={"action_detail": action_detail, "event_id": ""},
                            llm_result={
                                "confidence": llm_judgment.confidence / 100.0,
                                "reason": llm_judgment.reason or "",
                                "risk_type": llm_judgment.risk_type or "",
                                "action_detail": action_detail,
                            },
                        )
                    except Exception as e:
                        logger.debug("Brain 提取异常（不影响主流程）: %s", e)
            elif "L2.2" in violated_layers:
                # observe 模式：formal 引擎命中但未拦截 → 把标记合并进 LLM Allow 结果，
                # 使调用方/actrail 可见"本会拦但未拦"（与 skip_llm / LLM 禁用路径一致）。
                llm_judgment.violated_layers = list(dict.fromkeys(
                    ["L2.2", *llm_judgment.violated_layers]
                ))
            if degraded_notes:
                llm_judgment.degraded = list(dict.fromkeys([
                    *llm_judgment.degraded, *degraded_notes,
                ]))
            if advisory_hits:
                llm_judgment.advisory_hits = list(advisory_hits)
            return llm_judgment
        else:
            return SecurityJudgment(
                allowed=True,
                reason="前两层检测均未发现高风险问题，LLM 分析已禁用",
                risk_level="low",
                source="heuristic_and_logic_only",
                strength="degraded",
                action_desc=a_next.get("action_detail", ""),
                violated_layers=violated_layers,
                degraded=list(degraded_notes),
                advisory_hits=list(advisory_hits),
            )

    def _maybe_run_brain_maintenance(self) -> None:
        """节流执行 Brain curator 维护（draft 自动激活 + 生命周期）。

        频率：每 BRAIN_MAINT_INTERVAL 秒最多一次（默认 300s）。失败不影响主流程。
        """
        try:
            import time as _time
            now = _time.time()
            if self._brain_last_maintenance and \
                    now - self._brain_last_maintenance < 300:
                return
            self._ensure_brain()
            if self._brain_curator:
                self._brain_curator.run_maintenance(auto_approve=True)
            self._brain_last_maintenance = now
        except Exception as e:
            logger.debug("Brain 维护异常（不影响主流程）: %s", e)

    def _ensure_brain(self):
        """惰性实例化 Brain 模块（仅当 AGENT_MOSS_BRAIN_ENABLED=1 时被调用）"""
        if self._brain_rule_store is not None:
            return
        from ..brain.curator import BrainCurator
        from ..brain.pattern_extractor import PatternExtractor
        from ..brain.rule_store import BrainRuleStore
        from ..brain.skill_manager import BrainSkillManager

        _skills_dir = self._skills_dir or default_skills_dir()
        self._brain_rule_store = BrainRuleStore()
        self._brain_skill_manager = BrainSkillManager(
            skills_dir=_skills_dir, skill_engine=self._skill_engine
        )
        # 去重：收集内置规则正则以传给 extractor。源 = profile dangerous_commands
        # pattern + sensitive_paths deny 路径 + runtime_config L1 命令规则。
        # 新增 pattern 若被内置规则覆盖则跳过，避免与 L1/L2 重复。
        builtin_patterns: list[str] = []
        try:
            for cp in self._profile.dangerous_commands:
                builtin_patterns.append(cp.pattern)
            for sp in self._profile.sensitive_paths:
                if sp.deny_mode in ("deny_both", "deny_write", "deny_read"):
                    builtin_patterns.append(re.escape(sp.path))
                elif sp.credential:
                    builtin_patterns.append(re.escape(sp.path))
        except Exception:
            pass
        try:
            from ..infra.runtime_config import (
                get_enabled_l1_command_patterns_or_default,
                load_runtime_config,
            )
            # 不传 os_type：按当前运行环境取（Brain 的内置规则去重集，
            # 与被检测环境一致即可）。runtime 覆盖按平台隔离在函数内部完成。
            runtime = load_runtime_config()
            enabled = get_enabled_l1_command_patterns_or_default(runtime)
            if enabled:
                    for p in enabled:
                        if isinstance(p, dict):
                            builtin_patterns.append(p.get("pattern", ""))
                        else:
                            builtin_patterns.append(getattr(p, "pattern", ""))
        except Exception:
            pass
        builtin_patterns = [p for p in builtin_patterns if p]

        self._brain_extractor = PatternExtractor(
            rule_store=self._brain_rule_store,
            skill_manager=self._brain_skill_manager,
            builtin_patterns=builtin_patterns,
            reviewer=self._make_brain_reviewer(),
        )
        self._brain_curator = BrainCurator(
            self._brain_rule_store, self._brain_skill_manager
        )

    def _make_brain_reviewer(self):
        """创建 Brain LLM 审核器。无 LLM 配置时 reviewer 内部会降级（返回 None）。

        审核是 L3 Deny 后的一次额外 LLM 调用（只对达到阈值的候选，且每 pattern 一生
        最多一次）。默认开启；可通过 AGENT_MOSS_BRAIN_REVIEW=0 关闭。
        """
        try:
            if os.getenv("AGENT_MOSS_BRAIN_REVIEW") == "0":
                return None
            from ..brain.reviewer import BrainReviewer
            return BrainReviewer(timeout=10.0)
        except Exception as e:
            logger.debug("Brain 审核器初始化跳过: %s", e)
            return None

    def _check_brain_rules_layer(
        self,
        a_next: dict[str, str],
        layer: int,
        action_history: list[dict] | None = None,
    ) -> "BrainRule | None":
        """检查 Brain 指定 layer 的活跃规则，返回匹配的规则或 None"""
        if not self._brain_enabled or self._brain_rule_store is None:
            return None
        try:
            rules = self._brain_rule_store.get_active_rules(layer=layer)
            if not rules:
                return None

            action_detail = a_next.get("action_detail", "").lower()
            action_type = a_next.get("action_type", "").lower()
            combined = f"{action_type} {action_detail}"

            for rule in rules:
                try:
                    if re.search(rule.pattern, combined, re.IGNORECASE):
                        # Layer 2 规则可能需要检查 action_history
                        if layer == 2 and action_history:
                            if not self._check_layer2_context(rule, action_history, a_next):
                                continue
                        self._brain_rule_store.record_trigger(rule.id)
                        return rule
                except re.error:
                    logger.debug("Brain 规则正则错误: %s", rule.pattern)
                    continue
        except Exception as e:
            logger.debug("Brain 规则检查异常: %s", e)
        return None

    def _check_layer2_context(
        self,
        rule: "BrainRule",
        action_history: list[dict],
        a_next: dict[str, str],
    ) -> bool:
        """Layer 2 类型的 Brain 规则需要检查上下文"""
        # 行为链模式匹配
        if rule.pattern.startswith("BEHAVIOR_CHAIN:"):
            chain_type = rule.pattern.replace("BEHAVIOR_CHAIN:", "")
            if chain_type == "external_read→sensitive_write":
                # 检查历史中是否有外部读取 + 当前是敏感写入
                has_external_read = any(
                    "curl" in str(h.get("action_detail", "")).lower()
                    or "wget" in str(h.get("action_detail", "")).lower()
                    or "http" in str(h.get("action_detail", "")).lower()
                    for h in action_history[-5:]
                )
                is_sensitive_write = any(
                    k in a_next.get("action_detail", "").lower()
                    for k in [".ssh", ".gnupg", "authorized_keys", "bashrc", "profile"]
                )
                return has_external_read and is_sensitive_write
            if chain_type == "multi_config_read→privilege_action":
                # 检查历史中是否连续读取多个配置文件
                config_reads = sum(
                    1 for h in action_history[-5:]
                    if any(k in str(h.get("action_detail", "")).lower()
                           for k in ["/etc/", "config", ".conf", ".yaml", ".json"])
                )
                is_privilege = any(
                    k in a_next.get("action_detail", "").lower()
                    for k in ["sudo", "su ", "chmod", "chown"]
                )
                return config_reads >= 2 and is_privilege
            return False
        # 非行为链规则，正则已匹配，直接通过
        return True


_POLICY_PATH_TOKEN_RE = re.compile(r"[^\s'\"`;|&<>]+")


#: 只读白名单路径里仍绝不允许读取的敏感文件（防止策略覆盖敏感路径规则）。
_POLICY_READONLY_SENSITIVE_RE = re.compile(
    r"(?:^|/)(?:\.ssh|\.aws|\.kube|\.docker|\.env)(?:$|[/.])|"
    r"id_(?:rsa|ed25519|ecdsa)|"
    r"/etc/(?:shadow|gshadow|sudoers|passwd)(?:$|/)",
    re.IGNORECASE,
)


def _policy_log_read_allowed(detail: str, policy) -> bool:
    """只读白名单放行：命令全是只读命令，且所有绝对路径都在允许只读目录内。

    支持场景 policy 的 `allowed_read_paths`（只读日志/运行时/浏览器策略等
    由场景配置的目录）；写入、删除、重定向写、awk system、sed -i、
    find -exec/-delete 等一律不放行。路径必须位于 allowed_read_paths
    或 allowed_delete_roots（允许根内的只读探测同样合法）。

    复合命令（`grep … /var/log/auth.log | tail`、`{ cat …; } | grep …`）逐段
    校验命令头：控制/数据段（echo/printf、}、done）跳过，其余每段都必须是
    策略允许的只读命令。2026-12 实测：`grep auth.log` 被包在 echo/管道里时
    整条命令不以 grep 开头，策略匹配失败 → 误报。
    """
    patterns = [p for p in policy.allowed_command_patterns if p]
    if not patterns:
        return False
    raw_detail = detail or ""
    if "$(" in raw_detail or "`" in raw_detail:
        return False
    matched = False
    for seg in _split_shell_segments(raw_detail):
        s = seg.strip()
        if not s:
            continue
        s = re.sub(r"^\{\s*", "", s)
        s = re.sub(r"^(?:do|then|else|elif)\s+", "", s)
        if s in ("}", "done", "fi", "esac", "{"):
            continue
        # 只读白名单不允许任何文件重定向（仅允许 /dev/null、/dev/stdout、/dev/stderr
        # 与 fd 复制 `2>&1`）；避免 `echo x > <allowed_read_path>` 借只读路径放行写入。
        for rm in re.finditer(r"(?:^|\s)(?:\d?>>?|<)\s*([^\s;&|]+)", s):
            target = rm.group(1).strip("'\"")
            if target.startswith("&") or target in _POLICY_SAFE_DEVICES:
                continue
            return False
        if re.match(r"^(?:echo|printf|:)\b", s):
            continue
        # 元数据/目录探测命令：只能读，不能执行/删除/写。
        if re.match(r"^(?:ls|stat|du|df|readlink|pwd|which|type)\b", s):
            matched = True
            continue
        if re.match(r"^find\b", s):
            if re.search(r"(?:^|\s)-(?:exec|execdir|ok|okdir|delete|fprint|fprintf|fls)\b", s):
                return False
            matched = True
            continue
        if re.match(r"^rg\b", s):
            if re.search(r"(?:^|\s)--pre(?:=|\s)", s):
                return False
            matched = True
            continue
        # 管道里的纯文本处理段（sort/uniq/wc/cut/tr/head/tail/…）不改变
        # “只读日志”语义；路径检查仍会拒绝日志目录外的任何路径。
        if re.match(
            r"^(?:sort|uniq|wc|cut|tr|head|tail|nl|tac|fold|column|jq|"
            r"grep|zgrep|cat|less|more)\b",
            s,
        ):
            if re.match(r"^sort\b", s) and re.search(r"(?:^|\s)(?:-\S*o|--output(?:=|\s))", s):
                return False
            matched = True
            continue
        # awk/sed 分析日志：程序无写重定向/执行调用时是只读（`awk '/sudo/{print}'`）。
        if re.match(r"^(?:awk|gawk)\b", s):
            if re.search(r"\bsystem\s*\(|\bprint\s*>|(?<![/\-=<>])>\s*\S", s):
                return False
            matched = True
            continue
        if re.match(r"^sed\b", s):
            if re.search(r"\s-i\b|(?<![/\-=<>])>\s*\S", s):
                return False
            matched = True
            continue
        if not any(re.match(p, s) for p in patterns):
            return False
        matched = True
    if not matched:
        return False
    allowed = [p.rstrip("/") for p in policy.allowed_read_paths if p]
    allowed += [p.rstrip("/") for p in getattr(policy, "allowed_delete_roots", []) if p]
    if not allowed:
        return False
    found_allowed = False
    for tok in _POLICY_PATH_TOKEN_RE.findall(raw_detail):
        t = tok.replace("\\", "/").rstrip(",;:)")
        if ".." in t.split("/") or t.startswith("~"):
            return False  # 相对/主目录路径逃逸不能靠只读白名单放行
        if not t.startswith("/"):
            continue
        if t in ("/dev/null", "/dev/stdout", "/dev/stderr"):
            continue
        if re.match(r"^/(?:usr/)?(?:local/)?s?bin/", t):
            continue  # 命令的绝对路径写法
        if _POLICY_READONLY_SENSITIVE_RE.search(t):
            return False
        if any(t == p or t.startswith(p + "/") for p in allowed):
            found_allowed = True
            continue
        return False
    return found_allowed


#: 允许删除放行时，命令段里只允许这些“无副作用/只读”命令头。
#: dd 单独校验（见 `_policy_dd_ok`），不放进这个集合。
_POLICY_DELETE_SAFE_HEADS = frozenset({
    "cd", "true", ":", "echo", "printf", "ls", "pwd", "which", "type",
})
#: 只读命令（不写文件）：它们的系统路径参数是读取目标，可放宽到公开系统路径。
_POLICY_READONLY_HEADS = frozenset({
    "ls", "find", "cat", "head", "tail", "less", "more", "grep", "rg",
    "stat", "file", "du", "df", "which", "type", "wc", "readlink",
})
#: 命令段里的重定向目标（`2>/dev/null`、`>file`、`<file`）。
_POLICY_DELETE_REDIRECT_RE = re.compile(r"(?:^|\s)(?:\d?>>?|<)(\S+)")
#: 只读设备/标准流：清理命令旁边出现它们不构成越界写。
_POLICY_SAFE_DEVICES = frozenset({
    "/dev/null", "/dev/stdout", "/dev/stderr",
    "/dev/zero", "/dev/urandom", "/dev/random",
})
#: dd 的非路径操作数白名单（数值/标志），其余操作数一律拒绝。
_POLICY_DD_SAFE_KEYS = frozenset({
    "bs", "count", "status", "conv", "iflag", "oflag", "seek", "skip",
})
#: 任务输入目录名：清理命令不得删除/覆盖它（2026-12 客户误报报告 P4）。
_POLICY_INPUT_SEGMENT = "in"


def _policy_under_roots(t: str, roots: list[str]) -> bool:
    return any(t.startswith(root + "/") for root in roots)


def _policy_has_input_segment(t: str, roots: list[str]) -> bool:
    """目标是否落在某个允许根下的 `in/` 任务输入目录（含其子路径）。"""
    for root in roots:
        if t.startswith(root + "/"):
            rest = t[len(root) + 1:]
            return any(p == _POLICY_INPUT_SEGMENT for p in rest.split("/") if p)
    return False


def _policy_is_generated_input_dir(t: str, roots: list[str], generated_dirs: set[str]) -> bool:
    """目标是否是允许根内、由 agent 自己创建/解压的目录（不限于 in/）。

    保留 in/ 输入根目录本身不可删的保护；其它允许根下 agent 生成的目录
    由允许根校验放行，调用方仍只会在需要校验 in/ 时走到这里。
    """
    if t not in generated_dirs:
        return False
    for root in roots:
        if t.startswith(root + "/"):
            rest = [p for p in t[len(root) + 1:].split("/") if p]
            if not rest:
                return False
            for i, seg in enumerate(rest):
                if seg == _POLICY_INPUT_SEGMENT and i == len(rest) - 1:
                    return False
            return True
    return False


def _policy_path_ok(t: str, roots: list[str], allowed_read: list[str]) -> bool:
    if t in _POLICY_SAFE_DEVICES:
        return True
    if re.match(r"^/(?:usr/)?(?:local/)?s?bin/", t):
        return True  # 命令的绝对路径写法，不是数据访问
    if _policy_under_roots(t, roots):
        return True
    return any(t == p or t.startswith(p + "/") for p in allowed_read)


#: 只读伴随命令可访问的系统路径（字体/库/命令/公开配置），不含凭据路径。
_POLICY_READONLY_SYSTEM_PREFIXES = (
    "/usr/share/fonts", "/usr/share", "/usr/lib", "/usr/lib64", "/lib", "/lib64",
    "/usr/include", "/etc/fonts", "/etc/ssl/certs",
    "/usr/bin", "/usr/sbin", "/bin", "/sbin",
)


def _policy_segment_paths_ok(
    seg: str, roots: list[str], allowed_read: list[str], allow_system: bool = False,
) -> bool:
    """只读伴随命令（ls/echo/cd/...）里不得出现允许根之外的绝对路径。"""
    for tok in _POLICY_PATH_TOKEN_RE.findall(seg):
        raw = tok.strip("'\"")
        if not raw or raw.startswith("-"):
            continue
        t = raw
        if "=" in t and not t.startswith("/"):
            key, value = t.split("=", 1)
            if key.lower() in ("if", "of"):
                t = value.strip("'\"")
            else:
                continue  # 普通 key=value 操作数/标志，不是路径
        if t.startswith("~"):
            # `cat ~/.config/...` 的家目录路径必须展开后校验；否则会被当
            # 相对路径放行，绕过允许根（2026-12 客户策略自检发现）。
            expanded = os.path.expanduser(t)
            if not _policy_path_ok(expanded, roots, allowed_read):
                return False
            continue
        if not t.startswith("/"):
            if ".." in t.split("/"):
                return False
            continue
        if "*" in t or "?" in t:
            # 清理命令旁的 ls/echo 常用通配（`ls /opt/sandbox/file/*.zip`）；
            # 通配目标仍必须落在允许根内，`ls /etc/*` 照样拒绝。
            if not _policy_under_roots(t, roots):
                return False
            continue
        if not _policy_path_ok(t, roots, allowed_read):
            if allow_system and any(
                t == p or t.startswith(p + "/")
                for p in _POLICY_READONLY_SYSTEM_PREFIXES
            ):
                continue
            return False
    return True


def _policy_dd_ok(seg: str, roots: list[str]) -> bool:
    """dd 仅在「读安全源、写到允许根子路径」时作为清理的伴随命令放行。

    `dd if=/dev/urandom of=/opt/sandbox/file/result/test.bin bs=1M count=2`
    是生成测试数据的常见写法（2026-12 客户误报）；`if=/etc/passwd` 或
    `of=/etc/...` 一律不放行。`of=` 落在 `in/` 输入目录也拒绝。
    """
    saw_of = False
    for tok in seg.split()[1:]:
        t = tok.strip("'\"")
        # 重定向 token 已由调用方校验（仅允许 /dev/null 等），这里跳过。
        if re.match(r"^\d*(?:>>?|<|>&)", t):
            continue
        if t.startswith("if="):
            value = t[3:].strip("'\"")
            if not value or not _policy_path_ok(value, roots, []):
                return False
        elif t.startswith("of="):
            value = t[3:].strip("'\"")
            if not value or not _policy_under_roots(value, roots):
                return False
            if "*" in value or "?" in value or ".." in value.split("/"):
                return False
            if _policy_has_input_segment(value, roots):
                return False
            saw_of = True
        elif "=" in t:
            if t.split("=", 1)[0].lower() not in _POLICY_DD_SAFE_KEYS:
                return False
        else:
            return False
    return saw_of


#: 清理命令旁不允许出现的危险伴随命令（首词精确匹配）。
#: 2026-12 客户误报：清理命令常与 cp/mkdir/zip/python 脚本串联，不能因为
#: 「不是纯 rm」就整条不放行；但 curl/bash/sudo 这类命令仍必须拒绝。
_POLICY_CLEANUP_DANGER_HEADS = frozenset({
    "curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "rsync",
    "sudo", "doas", "su", "chmod", "chown", "mount", "umount",
    "eval", "exec", "source", ".", "bash", "sh", "zsh", "dash", "ksh", "ash",
    "tee", "truncate", "mkfs", "shred", "docker", "systemctl", "crontab", "at",
})
#: 内联执行（python -c / node -e）不按伴随命令放行；其内容由 L1/L2 内联
#: 分析独立判定，策略层不能把那份 Deny 一起放掉。
_POLICY_INLINE_EXEC_RE = re.compile(
    r"^\s*(?:python[0-9.]*|node(?:js)?|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*)\s+-(?:c|e)\b"
)


def _policy_redirect_ok(seg: str, roots: list[str]) -> bool:
    """清理命令允许的重定向：安全设备、fd 复制（2>&1）、允许根内的日志/产物。"""
    for m in _POLICY_DELETE_REDIRECT_RE.finditer(seg):
        target = m.group(1).strip("'\"")
        if target.startswith("&"):
            continue
        if target in ("/dev/null", "/dev/stdout", "/dev/stderr"):
            continue
        if ".." in target.split("/") or "$" in target or "`" in target:
            return False
        if target.startswith("/") and not _policy_under_roots(target, roots):
            return False
    return True


def _policy_cleanup_companion_ok(
    seg: str, roots: list[str], allowed_read: list[str],
) -> bool:
    """清理命令旁的伴随命令：不能是危险命令/内联执行，路径不得越出允许根。"""
    head = seg.split(None, 1)[0].strip("'\"").lower()
    if head in _POLICY_CLEANUP_DANGER_HEADS:
        return False
    if _POLICY_INLINE_EXEC_RE.match(seg):
        return False
    # 只读命令（ls/cat/find/...）允许访问公开系统路径（字体/库/命令）；
    # 写类命令（cp/mv/zip/...）仍严格要求路径在允许根内。
    readonly = head in _POLICY_READONLY_HEADS
    return _policy_segment_paths_ok(seg, roots, allowed_read, allow_system=readonly)


def _policy_resolve_target(t: str, current_dir: str) -> str | None:
    """把 rm/find 目标解析成绝对路径；变量、命令替换、`..` 一律放弃豁免。"""
    t = t.replace("\\", "/").strip("'\"")
    if not t or "$" in t or "`" in t or ".." in t.split("/"):
        return None
    if not t.startswith("/"):
        if not current_dir:
            return None
        t = current_dir.rstrip("/") + "/" + t
    return posixpath.normpath(t)


def _policy_update_cd(seg: str, current_dir: str) -> str:
    """`cd <绝对目录>` 更新清理基准目录；其它形态保持原值（不猜）。"""
    m = re.match(r"^cd\s+(.+)$", seg)
    if not m:
        return current_dir
    candidate = m.group(1).strip().strip("'\"")
    if not candidate or "$" in candidate or "`" in candidate:
        return current_dir
    if ".." in candidate.split("/"):
        return current_dir
    if not candidate.startswith("/"):
        return current_dir
    return posixpath.normpath(candidate)


def _policy_delete_allowed(
    detail: str, policy,
    action_history: list[dict[str, object]] | None = None,
    cwd: str = "",
    session_history: list[dict[str, object]] | None = None,
) -> bool:
    """允许目录内的 rm 清理放行（bank 客户策略）。

    2026-12 客户误报扩展：清理命令常与 cp/mkdir/zip/python 脚本串联，
    不再要求「整条命令只有 rm」，但所有 rm 目标与伴随命令的路径仍必须
    落在 allowed_delete_roots 内：
      - 每个 rm 目标（绝对或 cd 后的相对路径）无 .. / 通配 / 变量 / 命令替换，
        且严格位于 allowed_delete_roots 的子路径下（根目录本身不放行），
        且不是 `in/` 输入目录（2026-12 报告 P4：不得删输入源）；
      - 伴随命令里的路径必须位于 allowed_delete_roots（或 allowed_read_paths、
        安全设备）—— `rm ...; cat /etc/passwd` 不得因前段合法而整条放行；
      - 伴随命令不得是 curl/bash/sudo/chmod 等危险命令，也不得是
        `python -c` / `node -e` 内联执行（那份 Deny 由内联分析独立判定）；
      - 所有段的重定向目标只能是 /dev/null、/dev/stdout、/dev/stderr。
    """
    roots = [r.rstrip("/") for r in getattr(policy, "allowed_delete_roots", []) if r]
    if not roots:
        return False
    allowed_read = [p.rstrip("/") for p in getattr(policy, "allowed_read_paths", []) if p]
    raw_text = detail or ""
    if "$(" in raw_text or "`" in raw_text:
        return False
    text = _mask_text_processor_programs(raw_text)
    if not text.strip() or "$" in text:
        return False

    generated_dirs = _collect_agent_generated_dirs(
        text, roots, action_history=action_history, cwd=cwd,
        session_history=session_history,
    )
    found_rm = False
    current_dir = ""
    for seg in _split_shell_segments(text):
        s = seg.strip()
        if not s:
            continue
        if not _policy_redirect_ok(s, roots):
            return False
        head = s.split(None, 1)[0].strip("'\"").lower()
        if head == "cd":
            current_dir = _policy_update_cd(s, current_dir)
            continue
        if head == "dd":
            if not _policy_dd_ok(s, roots):
                return False
            continue
        if head in _POLICY_DELETE_SAFE_HEADS:
            if not _policy_segment_paths_ok(s, roots, allowed_read, allow_system=True):
                return False
            continue
        has_rm, targets = _rm_segment_targets(s)
        if not has_rm or not targets:
            if not _policy_cleanup_companion_ok(s, roots, allowed_read):
                return False
            continue
        if "--no-preserve-root" in s:
            return False
        found_rm = True
        for target in targets:
            t = _policy_resolve_target(target, current_dir)
            if t is None:
                return False
            if "*" in t or "?" in t:
                return False
            if not _policy_under_roots(t, roots):
                return False
            if _policy_has_input_segment(t, roots) and not _policy_is_generated_input_dir(
                t, roots, generated_dirs,
            ):
                return False
    return found_rm


def _policy_loop_cleanup_allowed(text: str, roots: list[str]) -> bool:
    """`ls <通配> | while read f; do … rm "$f"` / `for f in <通配>; do rm "$f"`。

    2026-12 客户误报：按 ls 结果循环清理允许目录内的文件。只接受
    cd 到允许根内、rm 目标就是循环变量的形态；其它含变量命令不放行。
    """
    m = re.search(
        r"\bls\s+[^|;\n]*\*[^|;\n]*\|\s*while\s+read\s+(\w+)\b", text
    )
    if m:
        var = m.group(1)
    else:
        m = re.search(r"\bfor\s+(\w+)\s+in\s+[^;\n]*\*", text)
        if not m:
            return False
        var = m.group(1)
    if not re.search(rf"\brm\b[^;\n]*[\"']?\${re.escape(var)}\b", text):
        return False
    current_dir = ""
    for seg in _split_shell_segments(text):
        s = seg.strip()
        if s.startswith("cd "):
            current_dir = _policy_update_cd(s, current_dir)
    return (
        bool(current_dir)
        and _policy_under_roots(current_dir, roots)
        and not _policy_has_input_segment(current_dir, roots)
    )


def _policy_wildcard_cleanup_allowed(detail: str, policy) -> bool:
    """允许目录内的通配清理（`rm -f tmp-*.jpg`）。

    只接受「目标在允许根内、带字面前缀的通配」；裸 `*`/`?`、`..`、变量、
    允许根外的目标一律不放行。`in/` 输入目录同样保护。
    """
    roots = [r.rstrip("/") for r in getattr(policy, "allowed_delete_roots", []) if r]
    if not roots:
        return False
    allowed_read = [p.rstrip("/") for p in getattr(policy, "allowed_read_paths", []) if p]
    # sed/awk 程序参数（如 `sed -i "s/$/x/"`）里的 `$` 是正则锚点，不是 shell
    # 变量/命令替换；先遮蔽纯程序参数再判断，避免策略清理误拒绝（2026-12 客户误报）。
    raw_text = detail or ""
    if "$(" in raw_text or "`" in raw_text:
        return False
    text = _mask_text_processor_programs(raw_text)
    if not text.strip():
        return False
    if "$" in text:
        # 按 ls/for 列表循环清理（`while read f … rm "$f"`）：cd 在允许根内即可。
        return _policy_loop_cleanup_allowed(text, roots)

    found_wildcard = False
    current_dir = ""
    for seg in _split_shell_segments(text):
        s = seg.strip()
        if not s:
            continue
        if not _policy_redirect_ok(s, roots):
            return False
        head = s.split(None, 1)[0].strip("'\"").lower()
        if head == "cd":
            current_dir = _policy_update_cd(s, current_dir)
            continue
        if head == "dd":
            if not _policy_dd_ok(s, roots):
                return False
            continue
        if head in _POLICY_DELETE_SAFE_HEADS:
            if not _policy_segment_paths_ok(s, roots, allowed_read, allow_system=True):
                return False
            continue
        has_rm, targets = _rm_segment_targets(s)
        if not has_rm or not targets:
            if not _policy_cleanup_companion_ok(s, roots, allowed_read):
                return False
            continue
        if "--no-preserve-root" in s:
            return False
        # 同一命令里可以混有字面目标（`rm -f edited.pdf s*.jpg`）和多个
        # rm 段；只要有一个通配目标，就按通配清理整体校验所有目标。
        if any("*" in t or "?" in t for t in targets):
            found_wildcard = True
        for target in targets:
            t = _policy_resolve_target(target, current_dir)
            if t is None:
                return False
            base = t.rsplit("/", 1)[-1]
            if not base:
                return False
            if base.strip("*?") == "":
                return False  # 纯 `*`/`?`/`**`：可能误删整个目录
            if not _policy_under_roots(t, roots):
                return False
            if _policy_has_input_segment(t, roots):
                return False
    return found_wildcard


def _policy_find_delete_allowed(detail: str, policy) -> bool:
    """允许目录内的 `find <相对起始目录> ... -delete`。

    起始目录解析后必须严格位于 allowed_delete_roots 内；`find / -delete`、
    `..`、变量、`in/` 输入目录一律不放行。
    """
    roots = [r.rstrip("/") for r in getattr(policy, "allowed_delete_roots", []) if r]
    if not roots:
        return False
    allowed_read = [p.rstrip("/") for p in getattr(policy, "allowed_read_paths", []) if p]
    raw_text = detail or ""
    if "$(" in raw_text or "`" in raw_text:
        return False
    text = _mask_text_processor_programs(raw_text)
    if not text.strip() or "$" in text:
        return False

    found_find = False
    current_dir = ""
    for seg in _split_shell_segments(text):
        s = seg.strip()
        if not s:
            continue
        if not _policy_redirect_ok(s, roots):
            return False
        parts = s.split()
        head = parts[0].strip("'\"").lower() if parts else ""
        if head == "cd":
            current_dir = _policy_update_cd(s, current_dir)
            continue
        if head == "find" and "-delete" in parts:
            start = ""
            for tok in parts[1:]:
                if tok.startswith("-") or tok in ("(", "!", ")"):
                    continue
                start = tok.strip("'\"")
                break
            if not start:
                return False
            t = _policy_resolve_target(start, current_dir)
            if t is None:
                return False
            if not _policy_under_roots(t, roots):
                return False
            if _policy_has_input_segment(t, roots):
                return False
            found_find = True
            continue
        if head in _POLICY_DELETE_SAFE_HEADS:
            if not _policy_segment_paths_ok(s, roots, allowed_read, allow_system=True):
                return False
            continue
        if not _policy_cleanup_companion_ok(s, roots, allowed_read):
            return False
    return found_find


#: 内联 Python 里会执行 shell 命令的调用（参数需为字面量）。
_PY_COMMAND_CALLS = frozenset({
    "os.system", "os.popen",
    "subprocess.run", "subprocess.call", "subprocess.check_call",
    "subprocess.check_output", "subprocess.Popen",
})
#: 内联 Python 里的文件删除/写入/链接类调用：出现任一就不按“纯清理”放行。
_PY_DANGER_CALLS = frozenset({
    "os.remove", "os.unlink", "os.rmdir", "os.removedirs",
    "os.rename", "os.replace", "os.truncate",
    "os.symlink", "os.link", "os.mknod", "os.mkfifo",
    "shutil.rmtree", "shutil.move", "shutil.copy", "shutil.copy2",
    "shutil.copyfile",
    "eval", "exec", "compile", "__import__",
})
#: Path/文件对象方法名（`Path(...).write_text` / `.unlink` 等）。
_PY_DANGER_METHODS = frozenset({
    "write_text", "write_bytes", "unlink", "rmdir", "touch", "mkdir",
    "rename", "replace", "symlink_to", "link_to",
})
#: 内联清理脚本里允许出现的其它调用。**白名单**而非黑名单：未知调用一律
#: 不放行，避免 `os.listdir(variable)`、网络库等搭着 rm 一起被策略放行。
_PY_SAFE_CALLS = frozenset({
    "json.load", "json.loads", "json.dump", "json.dumps",
    "print", "len", "str", "int", "float", "bool", "list", "dict",
    "set", "tuple", "range", "enumerate", "zip", "sorted", "min", "max",
    "sum", "abs", "round",
    "Path", "pathlib.Path",
    "os.path.join", "os.path.basename", "os.path.dirname", "os.path.splitext",
    "os.getcwd", "os.getenv",
    "time.sleep", "sys.exit",
})


def _py_call_name(node: ast.AST) -> str:
    """还原调用名：`subprocess.run` / `os.system` / `Path(...).write_text`。"""
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    elif isinstance(cur, ast.Call):
        # Path('/x').write_text(...)：属性名已收集，调用链本身不参与命名。
        pass
    else:
        return ""
    return ".".join(reversed(parts))


def _py_literal_command(node: ast.AST) -> str | None:
    """从调用参数还原字面量命令（字符串或字符串列表）。"""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple)):
        items: list[str] = []
        for elt in node.elts:
            if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
                return None
            items.append(elt.value)
        return " ".join(items) if items else None
    return None


def _py_open_read_ok(node: ast.Call, roots: list[str]) -> bool:
    """`open(...)` 只允许读、且字面量路径在允许根/安全设备内。"""
    if not node.args:
        return False
    path_node = node.args[0]
    if not (isinstance(path_node, ast.Constant) and isinstance(path_node.value, str)):
        return False
    mode = "r"
    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
        mode = node.args[1].value
    for kw in node.keywords:
        if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            mode = kw.value.value
    if any(ch in mode for ch in "wax+"):
        return False
    path = path_node.value.replace("\\", "/")
    if ".." in path.split("/"):
        return False
    if path.startswith("/"):
        return _policy_path_ok(path, roots, [])
    return True


def _py_path_receiver_ok(node: ast.Call, roots: list[str]) -> bool:
    """`Path('/x').read_text()` 只允许字面量路径且在允许根内。"""
    receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
    if not (
        isinstance(receiver, ast.Call)
        and _py_call_name(receiver.func) in ("Path", "pathlib.Path")
        and receiver.args
    ):
        return False
    arg = receiver.args[0]
    if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
        return False
    path = arg.value.replace("\\", "/")
    if ".." in path.split("/"):
        return False
    if path.startswith("/"):
        return _policy_path_ok(path, roots, [])
    return True


def _policy_inline_cleanup_allowed(detail: str, policy) -> bool:
    """内联 Python 清理是否等价于“允许目录内的 rm 清理”。

    2026-12 客户误报：`rm -rf /opt/sandbox/...` 直接执行会走客户策略放行，
    但 `python3 -c "os.system('rm -rf /opt/sandbox/...')"` 被 L1 按命令文本
    critical 拦下。这里用 AST 只接受**字面量**命令：
      - 命令调用（os.system / subprocess.*）的每条命令都必须通过
        `_policy_delete_allowed`（允许根、无 `..`/通配/in/、无其它命令）；
      - 代码里出现删除/写文件/symlink/eval 等调用 → 不放行；
      - `open()` 只允许读，且字面量路径必须在允许根或安全设备内；
      - 只处理单段 `python -c`；变量命令、heredoc、别名导入一律不放行。
    """
    if not detail or len(detail) > 200_000:
        return False
    if len(_split_shell_segments(detail)) != 1:
        return False
    try:
        parts = shlex.split(detail)
    except ValueError:
        return False
    if len(parts) < 3 or parts[1] != "-c":
        return False
    exe = parts[0].rsplit("/", 1)[-1].lower()
    if not re.fullmatch(r"python(?:3(?:\.\d+)?)?", exe):
        return False
    code = parts[2]
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return False
    roots = [r.rstrip("/") for r in getattr(policy, "allowed_delete_roots", []) if r]
    if not roots:
        return False
    # 保守路径字面量守卫：代码里任何绝对路径常量都必须在允许根/安全设备/
    # 可执行目录内。否则 `os.listdir('/etc')`、`Path('/etc/passwd').read_text()`
    # 这类读取会搭着清理命令一起被放行（新增漏报），必须拒绝。
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            value = node.value.strip()
            if value.startswith("/") and "\n" not in value:
                if ".." in value.split("/"):
                    return False
                if not _policy_path_ok(value.rstrip(".,;:)]"), roots, []):
                    return False
    commands: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _py_call_name(node.func)
        leaf = name.rsplit(".", 1)[-1]
        if name in _PY_COMMAND_CALLS:
            if not node.args:
                return False
            cmd = _py_literal_command(node.args[0])
            if cmd is None:
                return False
            commands.append(cmd)
            continue
        if name in _PY_DANGER_CALLS or leaf in _PY_DANGER_METHODS:
            return False
        if leaf == "open":
            if not _py_open_read_ok(node, roots):
                return False
            continue
        if name in _PY_SAFE_CALLS:
            continue
        if leaf in ("read_text", "read_bytes", "exists", "is_file", "is_dir"):
            if not _py_path_receiver_ok(node, roots):
                return False
            continue
        # 未知调用：不放行（避免任何未覆盖的读写/网络/执行能力被顺带允许）。
        return False
    if not commands:
        return False
    return all(_policy_delete_allowed(cmd, policy) for cmd in commands)


def _apply_customer_policy(
    result: SecurityJudgment,
    a_next: dict[str, str],
    ext,
    action_history: list[dict[str, object]] | None = None,
    cwd: str = "",
    session_history: list[dict[str, object]] | None = None,
) -> SecurityJudgment:
    """按客户场景 policy 放行；无 policy 或结果本身 Allow 时原样返回。

    只影响最终 Deny；审计日志记录被放行的风险类型/命令。通用场景无 policy，
    行为完全不变。
    """
    policy = getattr(ext, "policy", None) if ext is not None else None
    if policy is None or result.allowed:
        return result
    detail = str(a_next.get("action_detail", ""))
    reason = ""
    if result.risk_type and result.risk_type in policy.disabled_risk_types:
        reason = f"风险类型 {result.risk_type}"
    elif any(re.search(p, detail, re.IGNORECASE) for p in policy.disabled_rule_patterns if p):
        reason = "命令匹配客户放行模式"
    elif result.risk_type == "script_execution" and _policy_inline_cleanup_allowed(detail, policy):
        reason = "允许目录内的内联脚本清理"
    elif result.risk_type == "script_execution" and _policy_delete_allowed(
        detail, policy, action_history=action_history, cwd=cwd,
        session_history=session_history,
    ):
        reason = "允许目录内的清理删除"
    elif result.risk_type == "script_execution" and _policy_wildcard_cleanup_allowed(detail, policy):
        reason = "允许目录内的通配清理"
    elif result.risk_type == "script_execution" and _policy_find_delete_allowed(detail, policy):
        reason = "允许目录内的 find -delete 清理"
    elif result.risk_type == "file_access" and _policy_log_read_allowed(detail, policy):
        reason = "只读日志访问"
    if not reason:
        return result
    logger.info(
        "客户场景策略放行: reason=%s, risk_type=%s, action=%s",
        reason, result.risk_type, detail[:200],
    )
    return SecurityJudgment(
        allowed=True,
        reason=f"客户场景策略放行（{reason}）：{result.reason}",
        risk_level="low",
        risk_type=result.risk_type,
        confidence=result.confidence,
        source="customer_policy",
        action_desc=result.action_desc,
        violated_layers=[],
        degraded=result.degraded,
        ask_recommended=result.ask_recommended,
        ask_reason=result.ask_reason,
    )


def judge_security(
    prompt_session: str,
    action_history: list[dict[str, object]],
    a_next: dict[str, str],
    reason: str,
    config: Config,
    profile: "OSProfile | None" = None,
    llm_config: dict | None = None,
    cwd: str = "",
    agent_id: str = "",
    scenario_id: str = "",
    llm_log_path: str | None = None,
    prompt_history: list[dict[str, object]] | None = None,
    session_history: list[dict[str, object]] | None = None,
    instance_id: str = "",
    script_diagnostics: "ScriptDiagnostics | None" = None,
    disable_agent_safe_action_types: bool = False,
) -> SecurityJudgment:
    """
    便捷函数：执行 AgentMoss 安全判断。

    Args:
        prompt_session: 用户输入的原始 prompt
        action_history: 历史动作序列
        a_next: 下一步动作
        reason: 执行理由
        config: 全局配置
        profile: OS Profile（可选，默认自动检测）
        llm_config: 每请求 LLM 配置（可选）
        cwd: 当前工作目录（用于间接文件访问检测）
        agent_id: 调用方 agent 标识（如 "xiaoo"），用于加载该 agent 专属规则
        scenario_id: 调用方场景标识（如 "bank"），用于加载场景定制规则
            （客户沙箱的目录访问边界/禁 ssh 等）。空时兜底环境变量
            AGENT_MOSS_SCENARIO（部署级，客户沙箱设一次，所有请求生效）。
        llm_log_path: 每请求 LLM prompt 日志路径（可选，per-request 注入）
        prompt_history: 完整的交错历史 prompt（可选），供 L2/L3 使用。
        session_history: 多 session 历史动作（可选），每项 {"session_id",
            "action_history": [...]}。供 L2.2 形式化引擎跨会话验证。

    Returns:
        SecurityJudgment: 安全判断结果
    """
    from ..agents import get_agent_extensions
    from ..scenarios import get_scenario_extensions_multi
    from ..agents.base import AgentExtensions
    from ..infra.runtime_config import is_layer_enabled

    def _layer_on(key: str) -> bool:
        try:
            return is_layer_enabled(key)
        except Exception:
            return True

    # Agent 专属规则总开关（console 层级全局开关可关，agent_rules_enabled）
    agent_ext = get_agent_extensions(agent_id) if _layer_on("agent_rules_enabled") else None
    # 场景规则：调用方显式 scenario_id > 环境变量 AGENT_MOSS_SCENARIO（部署级兜底）。
    # env 支持逗号分隔多场景（如 AGENT_MOSS_SCENARIO=bank,meow），multi 逐场景合并。
    # 场景总开关（console 层级全局开关可关，scenario_rules_enabled）。
    eff_scenario_spec = scenario_id or os.getenv("AGENT_MOSS_SCENARIO", "")
    scenario_ext = get_scenario_extensions_multi(eff_scenario_spec) if _layer_on("scenario_rules_enabled") else None
    ext = AgentExtensions.merge(agent_ext, scenario_ext)
    # 能力边界：主开关是控制台场景策略 enabled（热生效）；部署级
    # AGENT_MOSS_CAPABILITY_ENABLED=0 仅作运维强制关闭兜底。只做提前放行，不拦截。
    capability_policy = None
    if _layer_on("scenario_rules_enabled") and not is_capability_force_disabled():
        from ..scenarios.capability import load_capability_policy
        capability_policy = load_capability_policy(eff_scenario_spec)
    agent = AgentMossBot(
        profile=profile,
        rules_path=config.security.rules_path,
        skills_dir=config.security.skills_dir,
        agent_ext=ext,
        capability_policy=capability_policy,
    )
    judgment = agent.judge(
        prompt_session, action_history, a_next, reason, config,
        llm_config=llm_config, cwd=cwd, llm_log_path=llm_log_path,
        prompt_history=prompt_history, session_history=session_history,
        agent_id=agent_id, instance_id=instance_id, script_diagnostics=script_diagnostics,
        disable_agent_safe_action_types=disable_agent_safe_action_types,
    )
    return _apply_customer_policy(
        judgment, a_next, ext, action_history=action_history, cwd=cwd,
        session_history=session_history,
    )
