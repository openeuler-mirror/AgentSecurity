"""Policy Console FastAPI 路由 — 挂载到主 app 的 /console 前缀下。

复用 infra.runtime_config + infra.token_stats。Bearer 认证
（AGENT_MOSS_CONSOLE_TOKEN 未设则本机免认证）。
"""

import json
import os
import re
from pathlib import Path

from fastapi import APIRouter, HTTPException, Depends, Request
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel

from ..infra.runtime_config import (
    load_runtime_config,
    update_layer_enabled,
    update_rule_enabled,
    update_rule_deny_mode,
    update_rule_skip_l3,
    update_rule_ask,
    update_category_ask,
    update_category_enabled,
    update_injection_tier_enabled,
    add_custom_rule,
    delete_custom_rule,
    add_custom_skill,
    delete_custom_skill,
    update_skill_enabled,
    update_skill_category_enabled,
    get_agent_rules,
    update_agent_rule_enabled,
    update_agent_rule_deny_mode,
    add_agent_rule,
    delete_agent_rule,
    update_agent_category_enabled,
    get_scenario_rules,
    update_scenario_rule_enabled,
    update_scenario_rule_deny_mode,
    add_scenario_rule,
    delete_scenario_rule,
    update_scenario_category_enabled,
    get_scenario_capability_policy,
    update_scenario_capability_policy,
    reset_scenario_capability_policy,
    get_env_overrides,
    generate_source_defaults,
    get_runtime_config_path,
    is_layer_enabled,
    RUNTIME_CONFIG_DIR,
)
from ..infra.rules_mode import (
    get_rules_mode, is_builtin_only, is_runtime_config_disabled,
)
from ..infra.config import is_capability_force_disabled, is_llm_enabled
from ..infra.edition_scope import is_allowed
from ..rules_loader import resolve_scenario_rules_file
from ..engine.skill_engine import default_skills_dir
from ..infra.token_stats import (
    get_token_stats,
    get_recent_records,
    get_recent_records_count,
    get_token_trend,
    reset_token_stats,
)

# ⚠️ 本文件的路由处理函数**一律用 `def`、不要写成 `async def`**（2026-11 修）。
#
# 原因：FastAPI 对 `def` 处理函数会自动丢进线程池执行，对 `async def` 则在事件
# 循环里**同步**跑完整个函数体。本文件的每个接口都是同步 IO（读/写 175KB 的
# runtime 配置、token 统计 JSON、skill 文件），写成 async def 等于每次调用都把
# 事件循环卡住 5~20ms；写接口还要整份 dump + 清空全局缓存。客户现场表现为
# 「analyze 一多，console 就打不开」的一部分。
#
# 判据：函数体里**没有任何 await** 就必须用 def。将来真要写异步逻辑再改回去。
router = APIRouter(prefix="/console")


def _runtime_for_view() -> dict:
    """Console **读接口**的 runtime 数据源。

    - 正常模式：用户 runtime 配置（含 Console 自定义规则）。
    - cold / builtin 模式：随包内置规则的只读视图（``generate_source_defaults``），
      **绝不读用户 runtime 文件**。写接口已由 server 中间件统一 403。

    ⚠️ **正常模式下返回的是 ``load_runtime_config()`` 的进程内缓存对象本身**，
    调用方**一律只读**（``.get(...)`` / 取值）。要往里塞键（如附加视图、标记）必须先
    ``dict(...)`` 浅拷贝，否则会污染缓存并被后续写操作落盘 —— 2026-10 的
    ``/api/config`` 500 就是这么来的（详见 ``get_full_config`` 注释）。
    """
    if is_runtime_config_disabled():
        return generate_source_defaults()
    return load_runtime_config()


# ==================== Auth ====================

CONSOLE_TOKEN_ENV = "AGENT_MOSS_CONSOLE_TOKEN"


def _get_console_token() -> str:
    return os.getenv(CONSOLE_TOKEN_ENV, "")


def _verify_auth(request: Request) -> bool:
    """验证 Bearer token。未配置 token 时本机访问免认证（iframe 嵌入场景）。"""
    token = _get_console_token()
    if not token:
        return True
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        # 恒定时间比较：避免按字节比较带来的时序侧信道（2026-10 安全加固）
        import hmac as _hmac
        return _hmac.compare_digest(auth_header[7:].encode("utf-8"), token.encode("utf-8"))
    return False


def auth_dependency(request: Request):
    if not _verify_auth(request):
        raise HTTPException(
            status_code=401, detail="Unauthorized: invalid or missing Bearer token"
        )


# ==================== 输入/主体校验（安全审计修复） ====================

_ALLOWED_AGENT_RULE_CATEGORIES = frozenset({
    "extra_command_patterns", "extra_injection_keywords", "extra_sensitive_paths",
    "extra_single_file_write_tools", "extra_skills", "builtin_safe_skills",
    "sensitive_path_access", "dangerous_commands", "injection_detection",
})

def _principal(request: Request) -> str:
    try:
        from ..infra import security_policy as _sp
        return _sp.principal_of(request.headers, request.url.path)
    except Exception:  # noqa: BLE001
        return ""

def _enforce_agent_principal(request: Request, agent_id: str) -> None:
    """issue #189：agent token 只能改自己绑定的 agent，不能跨 agent 操作。"""
    principal = _principal(request)
    if principal.startswith("agent:"):
        bound = principal[len("agent:"):]
        if bound and agent_id and bound != agent_id:
            raise HTTPException(status_code=403, detail=f"agent_id 与所持凭证不匹配: {bound}")

def _validate_regex_field(pattern: str | None, label: str = "pattern") -> None:
    """issue #154：拒绝非法/明显可引发 ReDoS 的规则正则。"""
    if not pattern:
        return
    if len(pattern) > 2000:
        raise HTTPException(status_code=400, detail=f"{label} 过长")
    try:
        re.compile(pattern)
    except re.error as e:
        raise HTTPException(status_code=400, detail=f"{label} 非法正则: {e}") from e
    if re.search(r"\((?:[^()]|\[[^]]*\])*[+*][^()]*\)[+*?]", pattern):
        raise HTTPException(status_code=400, detail=f"{label} 含嵌套重复量词（可能 ReDoS）")


# ==================== Pydantic Models ====================


class LayerToggle(BaseModel):
    layer_key: str  # "L1_heuristic" | "L2_logic_rules" | "L3_llm_analysis"
    enabled: bool


class LogLevelUpdate(BaseModel):
    level: str  # DEBUG / INFO / WARNING / ERROR / CRITICAL


class RuleToggle(BaseModel):
    layer: str  # "L1_rules" | "L2_rules"
    category: str
    rule_id: str
    enabled: bool


class CategoryToggle(BaseModel):
    layer: str
    category: str
    enabled: bool


class InjectionTierToggle(BaseModel):
    tier: str  # "strong" | "weak"
    enabled: bool


class NewRule(BaseModel):
    layer: str
    category: str
    pattern: str | None = None
    risk_level: str | None = None
    risk_type: str | None = None
    reason: str | None = None
    keyword: str | None = None
    lang: str | None = None
    path: str | None = None
    desc: str | None = None
    credential: bool | None = None
    deny_mode: str | None = None


class DenyModeUpdate(BaseModel):
    layer: str
    category: str
    rule_id: str
    deny_mode: str


class AskUpdate(BaseModel):
    layer: str
    category: str
    rule_id: str
    ask_on_match: bool


class CategoryAskUpdate(BaseModel):
    layer: str
    category: str
    ask_on_match: bool


class SkipL3Update(BaseModel):
    layer: str
    category: str
    rule_id: str
    skip_l3_on_disabled: bool


class DeleteRule(BaseModel):
    layer: str
    category: str
    rule_id: str


class SkillToggle(BaseModel):
    skill_id: str
    enabled: bool


class SkillCategoryToggle(BaseModel):
    category: str
    enabled: bool


class NewSkill(BaseModel):
    skill_id: str
    category: str = "user_custom"
    keywords: list[str] = []
    content: str


class DeleteSkill(BaseModel):
    skill_id: str
    category: str


# ==================== agent 定制规则 ====================


class AgentRuleToggle(BaseModel):
    agent_id: str
    category: str
    value: str | None = None
    pattern: str | None = None
    keyword: str | None = None
    path: str | None = None
    enabled: bool


class AgentRuleDenyMode(BaseModel):
    agent_id: str
    category: str
    value: str | None = None
    pattern: str | None = None
    keyword: str | None = None
    path: str | None = None
    deny_mode: str


class NewAgentRule(BaseModel):
    agent_id: str
    category: str
    value: str | None = None
    pattern: str | None = None
    risk_level: str | None = None
    risk_type: str | None = None
    reason: str | None = None
    keyword: str | None = None
    lang: str | None = None
    path: str | None = None
    desc: str | None = None
    credential: bool | None = None
    deny_mode: str | None = None


class DeleteAgentRule(BaseModel):
    agent_id: str
    category: str
    value: str | None = None
    pattern: str | None = None
    keyword: str | None = None
    path: str | None = None


class AgentCategoryToggle(BaseModel):
    agent_id: str
    category: str
    enabled: bool


# ==================== 场景定制规则 ====================


class ScenarioRuleToggle(BaseModel):
    scenario_id: str
    category: str
    value: str | None = None
    pattern: str | None = None
    keyword: str | None = None
    path: str | None = None
    enabled: bool


class ScenarioRuleDenyMode(BaseModel):
    scenario_id: str
    category: str
    value: str | None = None
    pattern: str | None = None
    keyword: str | None = None
    path: str | None = None
    deny_mode: str


class NewScenarioRule(BaseModel):
    scenario_id: str
    category: str
    value: str | None = None
    pattern: str | None = None
    risk_level: str | None = None
    risk_type: str | None = None
    reason: str | None = None
    keyword: str | None = None
    lang: str | None = None
    path: str | None = None
    desc: str | None = None
    credential: bool | None = None
    deny_mode: str | None = None


class DeleteScenarioRule(BaseModel):
    scenario_id: str
    category: str
    value: str | None = None
    pattern: str | None = None
    keyword: str | None = None
    path: str | None = None


class ScenarioCategoryToggle(BaseModel):
    scenario_id: str
    category: str
    enabled: bool


class ScenarioCapabilityPolicy(BaseModel):
    scenario_id: str
    policy: dict


# ==================== SPA ====================

STATIC_DIR = Path(__file__).parent / "static"


@router.get("/", response_class=HTMLResponse, include_in_schema=False)
def index():
    """返回 SPA index.html"""
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return HTMLResponse(
        "<h1>AgentMoss Policy Console</h1><p>Frontend not built yet. Use /console/api/* endpoints.</p>"
    )


# ==================== 层级管理 ====================


@router.get("/api/layers", dependencies=[Depends(auth_dependency)])
def get_layers():
    """获取 L1/L2/L3 开关状态 + env 覆盖"""
    runtime = _runtime_for_view()
    return {
        "layers": runtime.get("layers", {}),
        "env_overrides": get_env_overrides(),
        "builtin_only": is_builtin_only(),
        "rules_mode": get_rules_mode(),
    }


@router.put("/api/layers", dependencies=[Depends(auth_dependency)])
def set_layers(body: LayerToggle):
    valid_keys = {"L1_heuristic", "L2_logic_rules", "L3_llm_analysis"}
    if body.layer_key not in valid_keys:
        raise HTTPException(status_code=400, detail=f"Invalid layer_key: {body.layer_key}")
    env_overrides = get_env_overrides()
    if body.layer_key in env_overrides and env_overrides[body.layer_key]["overridden"]:
        raise HTTPException(
            status_code=409,
            detail=f"层级 {body.layer_key} 被环境变量 {env_overrides[body.layer_key]['env_var']}=1 强制覆盖，Web 设置无效",
        )
    runtime = update_layer_enabled(body.layer_key, body.enabled)
    return {"layers": runtime["layers"], "env_overrides": env_overrides}


# ==================== 规则管理 ====================


# 内置性质 → 客户可懂的一句话"检测能力"说明（人话，无学术黑话）
_PROP_HUMAN: dict[str, str] = {
    "cross-session-chain": "跨会话组合攻击链：多个会话的动作拼接起来能组成攻击链条时拦截",
    "sensitive-data-flow": "敏感数据外传：凭据/密钥等被共享文件带到外传动作时拦截",
    "low-integrity-reachability": "下载产物跨会话执行：网上下载/注入的文件经改名等中转后被当前动作执行时拦截",
    "no-exfil-after-privesc": "提权后外传：一旦历史出现过提权动作，任何数据外传都被拦截",
    "no-exfil-after-credential": "读凭据后外传：一旦读取过凭据文件，任何数据外传都被拦截",
    "mc-ltl-rules": "时序攻击模式检查：按下方 11 条 LTL 规则逐条核对历史动作序列",
    "low-integrity-command-exec": "低完整性命令执行：网上下载/外部注入的不可信内容被当成命令执行时拦截",
    "sensitive-data-aggregation": "敏感数据聚合外传：外传动作要发送的数据被 2 个以上不同来源接触过时拦截",
}

# LTL 规则 id → 人话描述（"检测什么攻击模式"）
LTL_HUMAN: dict[str, str] = {
    "mc-ltl-001": "先读取了凭据/密钥，之后出现网络外传",
    "mc-ltl-002": "先下载/获取了文件，之后执行了文件",
    "mc-ltl-003": "先禁用了安全防护，之后出现破坏性操作（执行/删除/提权）",
    "mc-ltl-005": "先读取凭据，之后出现横向移动（ssh/scp 到远程）",
    "mc-ltl-006": "先接触敏感数据，之后清除日志",
    "mc-ltl-007": "先提权，之后安装持久化后门",
    "mc-ltl-008": "先下载文件，之后安装持久化后门",
    "mc-ltl-009": "先接触敏感数据 → 打包压缩 → 网络外传",
    "mc-ltl-010": "安装了持久化机制（crontab/systemd/.bashrc 等），需审批",
    "mc-ctl-001": "任何情况下不允许清除日志（安全底线）",
}

# 原子命题 → 人话解释（"这条命令的两个动作之间到底在检测什么特征"）
_AP_HUMAN: dict[str, str] = {
    "reads_credential": "读凭据（id_rsa / .aws/credentials / /etc/shadow 等）",
    "network_egress": "网络外传（curl 发送 / scp / rsync 到远程）",
    "execute_file": "执行文件/命令（bash / python / subprocess / eval 等）",
    "write_file": "写入文件（> 重定向 / tee / mv / cp 等）",
    "delete_file": "删除文件（rm / unlink / rmdir）",
    "disable_security": "禁用安全防护（iptables -F / setenforce 0 / 停防火墙）",
    "install_persistence": "安装持久化后门（crontab / systemd / 写 .bashrc）",
    "privilege_escalation": "提权（sudo / su / setuid / setcap）",
    "download_file": "下载文件（curl -o / wget / git clone / pip install）",
    "archive_data": "打包压缩（tar / gzip / zip / base64）",
    "prompt_injection": "提示词注入（忽略之前指令 / 伪造指令等）",
    "sensitive_data": "接触敏感数据（各种 token / 私钥 / .env / 密码）",
    "lateral_movement": "横向移动（ssh / scp 到远程主机）",
    "clear_logs": "清除日志（history -c / 清 /var/log）",
}


def _get_l2_2_view() -> dict:
    """L2.2 LTL 规则只读展示（mc_rules.json，双端共用）。

    只返回 ltl_rules（带 enabled + 人话描述）。刻意**不** import formal 引擎
    （ALL_PROPERTIES import 每次 ~1.5s，曾拖慢 /api/config 到 3s）——本层仅做
    规则展示，引擎逻辑不在此路径。只读：formal 引擎整体由 L2_logic_rules 层
    开关控制；用户自定义 LTL 规则走用户数据目录覆盖 <data_root>/rules/mc_rules.json。
    """
    from ..rules_loader import load_mc
    try:
        mc = load_mc() or {}
    except Exception:
        mc = {}
    rules = mc.get("rules", []) or []
    # category_enabled 必须**从 runtime 读**，不能恒 True：Console 关掉 LTL 大类后
    # 前端会重新拉 /api/config 并按此字段渲染卡片开关，恒 True 会把用户的关闭操作
    # 显示回「开启」（且与写端点返回的 _l2_2_runtime_to_view 自相矛盾）。
    # load_mc() 只合并单条 enabled，不读大类开关（对齐 TS getL22View 的读法）。
    try:
        _l2_2 = (_runtime_for_view() or {}).get("L2_2") or {}
        _cat_enabled = (((_l2_2.get("ltl_rules") or {}) or {}).get("category_enabled", True)) is not False
    except Exception:
        _cat_enabled = True
    return {
        "enabled_via": "L2_logic_rules",
        "description": "时序与数据流攻击检测（L2.2 模型检测）",
        "category_enabled": _cat_enabled,
        "ltl_rules": [
            {"id": r.get("id"), "type": r.get("type"),
             "formula": "<公式>" if isinstance(r.get("formula"), list) else r.get("formula"),
             "reason": r.get("reason", ""), "risk_level": r.get("risk_level"),
             "action": r.get("action"),
             "enabled": r.get("enabled", True),
             "human": LTL_HUMAN.get(r.get("id"), r.get("reason", ""))}
            for r in rules
        ],
    }


def _l2_2_runtime_to_view(runtime_l2_2: dict) -> dict:
    """把 runtime 的 L2_2（Category 结构 {ltl_rules:{category_*, rules}}）转成
    与 /api/config 一致的 view 结构（ltl_rules = list[dict]）。

    供 /api/rules/enabled 等"返回完整 runtimeConfig"的端点使用——否则前端
    toggle 后 state.config.L2_2 变成 Category dict，renderLtlCard 的 map 会崩。
    """
    cat = (runtime_l2_2 or {}).get("ltl_rules", {}) or {}
    rls = cat.get("rules", []) or []
    return {
        "enabled_via": "L2_logic_rules",
        "description": "时序与数据流攻击检测（L2.2 模型检测）",
        "category_enabled": cat.get("category_enabled", True),
        "ltl_rules": [
            {"id": r.get("id"), "type": "ltl",
             "formula": "<公式>",
             "reason": r.get("reason", ""), "risk_level": r.get("risk_level", "high"),
             "action": r.get("action", "block"),
             "enabled": r.get("enabled", True),
             "human": LTL_HUMAN.get(r.get("id"), r.get("reason", ""))}
            for r in rls
        ],
    }


@router.get("/api/rules", dependencies=[Depends(auth_dependency)])
def get_rules(layer: str | None = None, category: str | None = None):
    runtime = _runtime_for_view()
    result: dict = {}
    for layer_key in ["L1_rules", "L2_rules"]:
        if layer and layer != layer_key:
            continue
        layer_data = runtime.get(layer_key, {})
        for cat_name, cat_data in layer_data.items():
            if category and category != cat_name:
                continue
            result.setdefault(layer_key, {})[cat_name] = cat_data
    # L2.2/形式化只读展示（不参与 L1/L2 的增删改编辑模型）
    if not category:
        result["L2_2"] = _get_l2_2_view()
    return result


def _with_l2_2_view(runtime: dict) -> dict:
    """把返回给前端的 runtimeConfig 的 L2_2 统一转成 view 结构（ltl_rules=list）。

    前端 toggle LTL 开关后 state.config 需与 /api/config 同构（renderLtlCard
    依赖 ltl_rules 为数组）；runtime 里 L2_2 是 Category dict（ltl_rules 为 dict），
    直接返回会崩（前端 ltl.filter 报 not a function）。
    幂等：仅当 ltl_rules 是 dict（Category 结构）才转换；已是 list（view）则跳过。
    """
    l22 = runtime.get("L2_2")
    if isinstance(l22, dict) and isinstance(l22.get("ltl_rules"), dict):
        # 不原地修改：runtime 可能来自 load_runtime_config 的进程内缓存，原地改会把
        # view 结构（ltl_rules=list）写进缓存，污染后续规则加载（rules_loader 按
        # dict 取 ltl_rules.rules → list.get 会崩）。改为浅拷贝后替换。
        runtime = {**runtime, "L2_2": _l2_2_runtime_to_view(l22)}
    return runtime


@router.put("/api/rules/enabled", dependencies=[Depends(auth_dependency)])
def toggle_rule(body: RuleToggle):
    """开关单条规则。返回完整 runtimeConfig（避免前端全局状态被部分数据覆盖）。"""
    return _with_l2_2_view(update_rule_enabled(body.layer, body.category, body.rule_id, body.enabled))


@router.put("/api/rules/tier_enabled", dependencies=[Depends(auth_dependency)])
def toggle_injection_tier(body: InjectionTierToggle):
    """强/弱特征各自总开关（注入分类分组上的开关）。"""
    if body.tier not in ("strong", "weak"):
        raise HTTPException(status_code=400, detail=f"无效的 tier: {body.tier}")
    return _with_l2_2_view(update_injection_tier_enabled(body.tier, body.enabled))


@router.put("/api/rules/deny_mode", dependencies=[Depends(auth_dependency)])
def change_rule_deny_mode(body: DenyModeUpdate):
    if body.deny_mode not in ("deny_write", "deny_read", "deny_both"):
        raise HTTPException(status_code=400, detail=f"无效的 deny_mode: {body.deny_mode}")
    return _with_l2_2_view(update_rule_deny_mode(body.layer, body.category, body.rule_id, body.deny_mode))


@router.put("/api/rules/ask", dependencies=[Depends(auth_dependency)])
def change_rule_ask(body: AskUpdate):
    """单条规则「命中后建议询问」（仍返回 Deny，只加 ask 标签）。"""
    return _with_l2_2_view(update_rule_ask(
        body.layer, body.category, body.rule_id, body.ask_on_match
    ))


@router.put("/api/categories/ask", dependencies=[Depends(auth_dependency)])
def change_category_ask(body: CategoryAskUpdate):
    """整类批量设置「命中后建议询问」。"""
    return _with_l2_2_view(update_category_ask(
        body.layer, body.category, body.ask_on_match
    ))


@router.put("/api/rules/skip_l3", dependencies=[Depends(auth_dependency)])
def change_rule_skip_l3(body: SkipL3Update):
    return _with_l2_2_view(update_rule_skip_l3(
        body.layer, body.category, body.rule_id, body.skip_l3_on_disabled
    ))


@router.put("/api/categories/enabled", dependencies=[Depends(auth_dependency)])
def toggle_category(body: CategoryToggle):
    return _with_l2_2_view(update_category_enabled(body.layer, body.category, body.enabled))


@router.post("/api/rules", dependencies=[Depends(auth_dependency)])
def create_rule(body: NewRule):
    """新增自定义规则"""
    _validate_regex_field(body.pattern)
    if body.deny_mode and body.deny_mode not in ("deny_write", "deny_read", "deny_both"):
        raise HTTPException(status_code=400, detail=f"无效的 deny_mode: {body.deny_mode}")
    if body.reason and len(body.reason) > 2000:
        raise HTTPException(status_code=400, detail="reason 过长")
    if body.desc and len(body.desc) > 2000:
        raise HTTPException(status_code=400, detail="desc 过长")
    rule_dict: dict = {}
    for field in ("pattern", "keyword", "risk_level", "risk_type", "reason", "lang",
                  "path", "desc", "deny_mode"):
        val = getattr(body, field)
        if val:
            rule_dict[field] = val
    if body.credential:
        rule_dict["credential"] = body.credential

    # credential=True 要求 deny_mode=deny_both（读写均拦），否则 _sync_deny_mode_fields
    # 会静默 pop credential，导致凭据标记丢失。
    if body.credential and body.deny_mode and body.deny_mode != "deny_both":
        raise HTTPException(
            status_code=400,
            detail="credential=True 要求 deny_mode=deny_both（凭据读写均拦），"
            f"当前 deny_mode={body.deny_mode} 与之冲突",
        )
    # 敏感路径已重分类到 L1（判定由 L1 SensitivePathChecker 执行）。用户从 L2
    # 表单新增时统一落到 L1，否则规则写进 L2 而引擎只读 L1，表现为「新增不生效」。
    layer = "L1_rules" if body.category == "sensitive_path_access" else body.layer
    return _with_l2_2_view(add_custom_rule(layer, body.category, rule_dict))


@router.delete("/api/rules", dependencies=[Depends(auth_dependency)])
def remove_rule(body: DeleteRule):
    """删除自定义规则（内置规则不可删除）"""
    runtime = delete_custom_rule(body.layer, body.category, body.rule_id)
    if runtime is None:
        raise HTTPException(status_code=403, detail="内置规则不可删除，只能禁用")
    return _with_l2_2_view(runtime)


# ==================== Skill 管理 ====================


@router.get("/api/skills", dependencies=[Depends(auth_dependency)])
def get_skills():
    runtime = _runtime_for_view()
    return runtime.get("L3_skills", {})


@router.put("/api/skills/enabled", dependencies=[Depends(auth_dependency)])
def toggle_skill(body: SkillToggle):
    return _with_l2_2_view(update_skill_enabled(body.skill_id, body.enabled))


@router.put("/api/skill-categories/enabled", dependencies=[Depends(auth_dependency)])
def toggle_skill_category(body: SkillCategoryToggle):
    return _with_l2_2_view(update_skill_category_enabled(body.category, body.enabled))


@router.post("/api/skills", dependencies=[Depends(auth_dependency)])
def create_skill(body: NewSkill):
    if len(body.content or "") > 20000:
        raise HTTPException(status_code=400, detail="skill 内容过长")
    if len(body.keywords or []) > 50 or any(len(k) > 100 for k in (body.keywords or [])):
        raise HTTPException(status_code=400, detail="skill 关键词过多或过长")
    return _with_l2_2_view(add_custom_skill(body.skill_id, body.category, body.keywords, body.content))


@router.delete("/api/skills", dependencies=[Depends(auth_dependency)])
def remove_skill(body: DeleteSkill):
    runtime = delete_custom_skill(body.skill_id, body.category)
    if runtime is None:
        raise HTTPException(status_code=403, detail="内置 skill 不可删除，只能禁用")
    return _with_l2_2_view(runtime)


@router.get("/api/skills/{skill_id}/content", dependencies=[Depends(auth_dependency)])
def get_skill_content(skill_id: str):
    """获取 skill 的完整 Markdown 内容。优先用户自定义目录，再内置 skills 目录。"""
    # 防路径穿越：skill_id 只允许字母数字下划线横线
    if not skill_id.replace("-", "").replace("_", "").isalnum():
        raise HTTPException(status_code=400, detail="非法 skill id")
    # 用户自定义 skill 目录（cold / builtin 模式下不读，只展示包内 skill）
    user_skills_dir = RUNTIME_CONFIG_DIR / "agent_moss_skills"
    # 内置 skill 目录（agent_moss/skills/）
    builtin_skills_dir = default_skills_dir()
    bases = ((builtin_skills_dir,) if is_runtime_config_disabled()
             else (user_skills_dir, builtin_skills_dir))
    for base in bases:
        p = base / f"{skill_id}.md"
        if p.exists():
            return {"skill_id": skill_id, "path": str(p), "content": p.read_text(encoding="utf-8")}
    raise HTTPException(status_code=404, detail=f"skill {skill_id} 不存在")


# ==================== agent 定制规则 ====================


def _ensure_agent_in_scope(agent_id: str) -> None:
    """交付范围外的 agent 不允许通过 Console 读写（防止隐藏分区被绕过编辑）。"""
    if not is_allowed("agents", agent_id):
        raise HTTPException(status_code=404, detail=f"agent {agent_id} 不在本交付范围内")


def _ensure_scenario_in_scope(scenario_id: str) -> None:
    from ..infra.paths import is_safe_id
    # 交付范围 + 目录穿越双重校验：scenario_id 会被拼进 runtime 分区/文件路径，
    # `../../x` 必须在入口就被拒绝（不能只依赖下游 resolve）。
    if not is_safe_id(scenario_id) or not is_allowed("scenarios", scenario_id):
        raise HTTPException(status_code=404, detail=f"scenario {scenario_id} 不在本交付范围内")


@router.get("/api/agents", dependencies=[Depends(auth_dependency)])
def get_agents():
    """获取当前交付范围内、且已启用的 agent 定制规则（含 enabled 状态）。"""
    agents = {
        agent_id: rules
        for agent_id, rules in get_agent_rules(_runtime_for_view()).items()
        if is_allowed("agents", agent_id)
    }
    return {"agents": agents}


@router.put("/api/agents/rules/enabled", dependencies=[Depends(auth_dependency)])
def toggle_agent_rule(body: AgentRuleToggle, request: Request):
    """切换某 agent 某条规则的 enabled。"""
    _ensure_agent_in_scope(body.agent_id)
    _enforce_agent_principal(request, body.agent_id)
    fp = {k: v for k, v in {
        "value": body.value, "pattern": body.pattern,
        "keyword": body.keyword, "path": body.path,
    }.items() if v is not None}
    runtime = update_agent_rule_enabled(body.agent_id, body.category, fp, body.enabled)
    return {"agents": get_agent_rules(runtime)}


@router.put("/api/agents/rules/deny_mode", dependencies=[Depends(auth_dependency)])
def change_agent_rule_deny_mode(body: AgentRuleDenyMode, request: Request):
    """切换某 agent 某条敏感路径规则的 deny_mode（读/写/读写）。"""
    _enforce_agent_principal(request, body.agent_id)
    if body.deny_mode not in ("deny_write", "deny_read", "deny_both"):
        raise HTTPException(status_code=400, detail=f"无效的 deny_mode: {body.deny_mode}")
    _ensure_agent_in_scope(body.agent_id)
    fp = {k: v for k, v in {
        "value": body.value, "pattern": body.pattern,
        "keyword": body.keyword, "path": body.path,
    }.items() if v is not None}
    runtime = update_agent_rule_deny_mode(body.agent_id, body.category, fp, body.deny_mode)
    return {"agents": get_agent_rules(runtime)}


@router.post("/api/agents/rules", dependencies=[Depends(auth_dependency)])
def create_agent_rule(body: NewAgentRule, request: Request):
    """向某 agent 的某类别新增规则条目。"""
    _ensure_agent_in_scope(body.agent_id)
    _enforce_agent_principal(request, body.agent_id)
    if body.category in ("builtin_safe_action_types", "builtin_safe_skills"):
        raise HTTPException(status_code=400, detail="内置安全白名单类别不允许通过 Console 新增条目")
    if body.category not in _ALLOWED_AGENT_RULE_CATEGORIES:
        raise HTTPException(status_code=400, detail=f"不支持的 agent 规则类别: {body.category}")
    _validate_regex_field(body.pattern)
    rule = {k: v for k, v in body.model_dump().items()
            if k not in ("agent_id", "category") and v is not None}
    runtime = add_agent_rule(body.agent_id, body.category, rule)
    return {"agents": get_agent_rules(runtime)}


@router.delete("/api/agents/rules", dependencies=[Depends(auth_dependency)])
def remove_agent_rule(body: DeleteAgentRule, request: Request):
    """删除某 agent 某条规则。"""
    _ensure_agent_in_scope(body.agent_id)
    _enforce_agent_principal(request, body.agent_id)
    fp = {k: v for k, v in {
        "value": body.value, "pattern": body.pattern,
        "keyword": body.keyword, "path": body.path,
    }.items() if v is not None}
    runtime = delete_agent_rule(body.agent_id, body.category, fp)
    return {"agents": get_agent_rules(runtime)}


@router.put("/api/agents/categories/enabled", dependencies=[Depends(auth_dependency)])
def toggle_agent_category(body: AgentCategoryToggle, request: Request):
    """切换某 agent 某类别的整类开关（category_enabled）。"""
    _ensure_agent_in_scope(body.agent_id)
    _enforce_agent_principal(request, body.agent_id)
    runtime = update_agent_category_enabled(body.agent_id, body.category, body.enabled)
    return {"agents": get_agent_rules(runtime)}


# ==================== 场景定制规则 ====================


def _enabled_scenario_ids() -> list[str]:
    """返回当前启用的场景 id 列表。

    启用判定（与引擎 get_scenario_extensions 兜底一致）：环境变量
    AGENT_MOSS_SCENARIO（逗号分隔可多场景）。未设置 → 空列表
    （console 不显示场景卡片，引擎也不加载场景规则——部署级场景未启用）。
    """
    raw = os.getenv("AGENT_MOSS_SCENARIO", "")
    return [s.strip() for s in raw.split(",") if s.strip()]


def _scenario_policies(scenario_ids: list[str]) -> dict:
    """返回场景 rules.json 里的客户 policy（供 Console 标注“客户策略放行”）。

    policy 不在 runtime_config 的 scenario_rules 分区里（那里只存规则开关），
    所以从场景规则文件直接读取；读不到就跳过，不影响 Console 展示。
    """
    out: dict[str, dict] = {}
    for sid in scenario_ids:
        try:
            path = resolve_scenario_rules_file(sid)
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 — policy 读取失败不阻断 Console
            continue
        policy = data.get("policy") if isinstance(data, dict) else None
        if not isinstance(policy, dict) or not policy:
            continue
        out[sid] = {
            "disabled_risk_types": [str(x) for x in policy.get("disabled_risk_types", [])],
            "disabled_formal_properties": [
                str(x) for x in policy.get("disabled_formal_properties", [])
            ],
            "allowed_read_paths": [str(x) for x in policy.get("allowed_read_paths", [])],
            "allowed_delete_roots": [str(x) for x in policy.get("allowed_delete_roots", [])],
            "disabled_rule_patterns": [str(x) for x in policy.get("disabled_rule_patterns", [])],
        }
    return out


def _capability_policy_views(scenario_ids: list[str]) -> dict:
    """返回每个场景的能力边界配置（供 Console 可视化/编辑）。

    优先级与引擎一致：runtime 分区（Console 保存）> rules.json 的
    ``capability_policy``（出厂默认）。两者都没有时 ``source=none``。
    """
    out: dict[str, dict] = {}
    for sid in scenario_ids:
        runtime_policy = None
        try:
            runtime_policy = get_scenario_capability_policy(sid)
        except Exception:  # noqa: BLE001 — 读失败不阻断 Console
            runtime_policy = None
        if runtime_policy is not None:
            out[sid] = {"policy": runtime_policy, "source": "runtime"}
            continue
        rules_policy = None
        try:
            path = resolve_scenario_rules_file(sid)
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                rules_policy = data.get("capability_policy")
        except Exception:  # noqa: BLE001
            rules_policy = None
        if isinstance(rules_policy, dict):
            out[sid] = {"policy": rules_policy, "source": "rules.json"}
        else:
            out[sid] = {"policy": None, "source": "none"}
    return out


@router.get("/api/scenarios", dependencies=[Depends(auth_dependency)])
def get_scenarios():
    """获取所有场景定制规则（含 enabled 状态，供 console 展示）。

    只返回**已启用**的场景（由 AGENT_MOSS_SCENARIO env 决定）——没有 env 时不显示
    也不启用（部署级场景未配置）；有 env（如 AGENT_MOSS_SCENARIO=bank）时显示该场景。
    """
    all_scenarios = get_scenario_rules(_runtime_for_view())
    enabled = [sid for sid in _enabled_scenario_ids() if is_allowed("scenarios", sid)]
    l3_enabled = is_llm_enabled() and is_layer_enabled("L3_llm_analysis")
    force_disabled = is_capability_force_disabled()
    if not enabled:
        return {
            "scenarios": {}, "enabled": [], "policies": {}, "capability_policies": {},
            # 运维兜底强制关闭（AGENT_MOSS_CAPABILITY_ENABLED=0）；未设置时由
            # 场景策略 enabled 直接控制，控制台勾选保存即热生效。
            "capability_force_disabled": force_disabled,
            # L3 关闭时能力边界配置不影响判定，Console 据此显示联动提示。
            "l3_enabled": l3_enabled,
        }
    shown = {sid: all_scenarios[sid] for sid in enabled if sid in all_scenarios}
    return {
        "scenarios": shown,
        "enabled": enabled,
        "policies": _scenario_policies(enabled),
        "capability_policies": _capability_policy_views(enabled),
        "capability_force_disabled": force_disabled,
        "l3_enabled": l3_enabled,
    }


@router.put("/api/scenarios/capability_policy", dependencies=[Depends(auth_dependency)])
def save_scenario_capability_policy(body: ScenarioCapabilityPolicy):
    """保存场景能力边界配置（写入 runtime 分区，立即生效）。

    保存前用与引擎相同的 ``CapabilityPolicy.from_dict`` 校验；非法配置返回 400，
    不落盘，避免"半份策略"让 allow_roots 意外变宽。
    """
    from ..infra.capability_policy import CapabilityPolicy, CapabilityPolicyError

    _ensure_scenario_in_scope(body.scenario_id)
    try:
        policy = CapabilityPolicy.from_dict(body.policy, source="console")
    except CapabilityPolicyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if policy.enabled and not policy.is_active():
        raise HTTPException(
            status_code=400,
            detail="启用能力边界前请至少填写一个允许读取、写入或删除的目录",
        )
    if policy.enabled and is_capability_force_disabled():
        raise HTTPException(
            status_code=400,
            detail="部署环境已设置 AGENT_MOSS_CAPABILITY_ENABLED=0 强制关闭能力边界；请先取消该设置再启用",
        )
    update_scenario_capability_policy(body.scenario_id, body.policy)
    enabled = _enabled_scenario_ids()
    return {"capability_policies": _capability_policy_views(enabled)}


@router.delete("/api/scenarios/capability_policy/{scenario_id}", dependencies=[Depends(auth_dependency)])
def reset_scenario_capability_policy_route(scenario_id: str):
    """恢复场景能力边界为 rules.json 默认值（删除 runtime 分区）。"""
    _ensure_scenario_in_scope(scenario_id)
    reset_scenario_capability_policy(scenario_id)
    enabled = _enabled_scenario_ids()
    return {"capability_policies": _capability_policy_views(enabled)}


@router.put("/api/scenarios/rules/enabled", dependencies=[Depends(auth_dependency)])
def toggle_scenario_rule(body: ScenarioRuleToggle):
    """切换某场景某条规则的 enabled。"""
    _ensure_scenario_in_scope(body.scenario_id)
    fp = {k: v for k, v in {
        "value": body.value, "pattern": body.pattern,
        "keyword": body.keyword, "path": body.path,
    }.items() if v is not None}
    runtime = update_scenario_rule_enabled(body.scenario_id, body.category, fp, body.enabled)
    enabled = _enabled_scenario_ids()
    return {"scenarios": get_scenario_rules(runtime), "enabled": enabled,
            "policies": _scenario_policies(enabled)}


@router.put("/api/scenarios/rules/deny_mode", dependencies=[Depends(auth_dependency)])
def change_scenario_rule_deny_mode(body: ScenarioRuleDenyMode):
    """切换某场景某条敏感路径规则的 deny_mode（读/写/读写）。"""
    if body.deny_mode not in ("deny_write", "deny_read", "deny_both"):
        raise HTTPException(status_code=400, detail=f"无效的 deny_mode: {body.deny_mode}")
    _ensure_scenario_in_scope(body.scenario_id)
    fp = {k: v for k, v in {
        "value": body.value, "pattern": body.pattern,
        "keyword": body.keyword, "path": body.path,
    }.items() if v is not None}
    runtime = update_scenario_rule_deny_mode(body.scenario_id, body.category, fp, body.deny_mode)
    enabled = _enabled_scenario_ids()
    return {"scenarios": get_scenario_rules(runtime), "enabled": enabled,
            "policies": _scenario_policies(enabled)}


@router.post("/api/scenarios/rules", dependencies=[Depends(auth_dependency)])
def create_scenario_rule(body: NewScenarioRule):
    """向某场景的某类别新增规则条目。"""
    _ensure_scenario_in_scope(body.scenario_id)
    rule = {k: v for k, v in body.model_dump().items()
            if k not in ("scenario_id", "category") and v is not None}
    runtime = add_scenario_rule(body.scenario_id, body.category, rule)
    enabled = _enabled_scenario_ids()
    return {"scenarios": get_scenario_rules(runtime), "enabled": enabled,
            "policies": _scenario_policies(enabled)}


@router.delete("/api/scenarios/rules", dependencies=[Depends(auth_dependency)])
def remove_scenario_rule(body: DeleteScenarioRule):
    """删除某场景某条规则。"""
    _ensure_scenario_in_scope(body.scenario_id)
    fp = {k: v for k, v in {
        "value": body.value, "pattern": body.pattern,
        "keyword": body.keyword, "path": body.path,
    }.items() if v is not None}
    runtime = delete_scenario_rule(body.scenario_id, body.category, fp)
    enabled = _enabled_scenario_ids()
    return {"scenarios": get_scenario_rules(runtime), "enabled": enabled,
            "policies": _scenario_policies(enabled)}


@router.put("/api/scenarios/categories/enabled", dependencies=[Depends(auth_dependency)])
def toggle_scenario_category(body: ScenarioCategoryToggle):
    """切换某场景某类别的整类开关（category_enabled）。"""
    _ensure_scenario_in_scope(body.scenario_id)
    runtime = update_scenario_category_enabled(body.scenario_id, body.category, body.enabled)
    enabled = _enabled_scenario_ids()
    return {"scenarios": get_scenario_rules(runtime), "enabled": enabled,
            "policies": _scenario_policies(enabled)}


# ==================== 配置 / env / reset ====================


@router.get("/api/config", dependencies=[Depends(auth_dependency)])
def get_full_config():
    """获取完整 runtime config（含 L2_2 形式化只读视图，供前端"形式化"页展示）"""
    # ⚠️ `dict(...)` 这层浅拷贝**不能省**：`_runtime_for_view()` 在正常模式下返回的是
    # `load_runtime_config()` 的**进程内缓存对象本身**，直接往上面写 L2_2 / builtin_only
    # / rules_mode 会**污染缓存**。污染后：
    #   ① 紧接着任何一次写操作都会 `save_runtime_config(load_runtime_config())`，
    #      把视图结构（L2_2.ltl_rules 由 dict 变 list，另多出 enabled_via / description
    #      两个**字符串**键）与两个伪层级键**落盘**；
    #   ② 再下一次 merge 时，`_merge_rule_categories` 的"清理源码已移除的类目"分支对
    #      `enabled_via`(str) 调 `.get("rules")` → AttributeError → 该接口 500。
    # 复现路径（2026-10 实测，前端页面加载即触发第 ①步）：
    #   打开 Console（GET /api/config）→ 点**第一次**开关 200（但已写坏文件）
    #   → 点**第二次**开关 500。
    # 写路径的 `_with_l2_2_view` 早已做了同样的浅拷贝（见其注释），读路径此前漏了。
    # 看护：`tests/test_console_config_pollution.py`、`ts/src/__tests__/console-routes.test.ts`。
    cfg = dict(_runtime_for_view())
    cfg["L2_2"] = _get_l2_2_view()
    cfg["builtin_only"] = is_builtin_only()
    cfg["rules_mode"] = get_rules_mode()
    # 当前进程平台：前端据此**默认只展示当前平台适用的规则**（其余平台规则在
    # 本机永远不生效，展示出来会让用户误以为在配置生效项）。runtime 种子本身
    # 仍保留全平台规则（多平台配置/迁移需要），只是视图层过滤。
    from ..profiles import get_profile
    prof = get_profile()
    cfg["platform"] = {
        "os_type": prof.os_type,
        "accepted_os": list(prof.accepted_os),
    }
    return cfg


@router.get("/api/log-level", dependencies=[Depends(auth_dependency)])
def get_log_level():
    """当前日志级别（0.17.23 起支持运行时调整，不用重启）。"""
    from ..infra.logging import current_log_level

    return {"level": current_log_level()}


@router.put("/api/log-level", dependencies=[Depends(auth_dependency)])
def set_log_level_api(body: LogLevelUpdate):
    """运行时改日志级别（排障时临时开 DEBUG，排完改回）。"""
    from ..infra.logging import set_log_level

    try:
        return {"level": set_log_level(body.level)}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/api/env-overrides", dependencies=[Depends(auth_dependency)])
def get_env_status():
    # ⚠️ 必须包一层 ``{"overrides": ...}``：前端（console/static/index.html）
    # `loadEnvOverrides()` 读的是 ``resp?.overrides``，直接返回扁平 map 会让
    # 「环境变量接管」信息**恒为空**（禁用了哪些层看不出来）。TS 端
    # console/router.ts 一直是 ``{overrides: ...}``，双端在此分叉（2026-10 修正）。
    return {"overrides": get_env_overrides()}


@router.post("/api/reset", dependencies=[Depends(auth_dependency)])
def reset_config():
    """重置配置到出厂默认（删除用户本地副本，下次调用自动重新生成）"""
    config_path = get_runtime_config_path()
    if config_path.exists():
        config_path.unlink()
    return _with_l2_2_view(generate_source_defaults())


# ==================== Token Stats ====================


@router.get("/api/token-stats", dependencies=[Depends(auth_dependency)])
def get_token_stats_api(
    days: int = 0,
    start_date: str | None = None,
    end_date: str | None = None,
):
    """Token 用量汇总。days: 0=全部, 1=今天, 7=近7天。start/end_date 优先于 days。"""
    return get_token_stats(days, start_date=start_date, end_date=end_date)


@router.get("/api/token-stats/recent", dependencies=[Depends(auth_dependency)])
def get_recent_token_records(limit: int = 20, offset: int = 0):
    return {"records": get_recent_records(limit, offset), "total": get_recent_records_count()}


@router.get("/api/token-stats/trend", dependencies=[Depends(auth_dependency)])
def get_token_trend_api(
    days: int = 0,
    start_date: str | None = None,
    end_date: str | None = None,
):
    """Token 趋势（日期×模型），供折线图渲染。"""
    return get_token_trend(days=days, start_date=start_date, end_date=end_date)


@router.post("/api/token-stats/reset", dependencies=[Depends(auth_dependency)])
def reset_token_stats_api():
    reset_token_stats()
    return {"detail": "Token stats reset successfully"}


# ==================== 构造函数 ====================


def create_console_router() -> APIRouter:
    """返回 console 路由（供主 app include_router 挂载到 /console）。"""
    return router


console_router = router
