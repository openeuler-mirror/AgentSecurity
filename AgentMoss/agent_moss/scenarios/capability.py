"""场景能力策略加载（``scenarios/<id>/rules.json`` 的 ``capability_policy`` 字段）。

加载优先级（与场景检测规则一致）：
1. runtime config 的 ``scenario_capability_policy[<id>]``（Console 保存的）；
2. ``rules.json`` 顶层的 ``capability_policy``（出厂默认）；
3. 都没有 → 不生效（能力边界保持关闭）。

默认关闭；控制台场景策略的 ``enabled`` 即主开关，部署级
``AGENT_MOSS_CAPABILITY_ENABLED=0`` 仅作运维强制关闭兜底。
配置非法时整份忽略并告警（fail-safe：退回原有 L1/L2/L3 流程），
绝不做"半份策略生效"——那会让 allow_roots 意外变宽。
"""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path

from ..infra.capability_policy import CapabilityPolicy, CapabilityPolicyError
from ..infra.paths import is_safe_id

logger = logging.getLogger(__name__)

#: scenario_id → (来源指纹, 策略 | None)
_cache: dict[str, tuple[tuple, CapabilityPolicy | None]] = {}
_lock = threading.Lock()
_CACHE_MAX = 64


def load_capability_policy(scenario_spec: str) -> CapabilityPolicy | None:
    """按场景标识加载能力策略。

    Args:
        scenario_spec: 单个场景 id，或逗号分隔的多个（与 ``AGENT_MOSS_SCENARIO``
            的多场景写法一致）。按顺序取第一个配置了能力策略的场景。

    Returns:
        解析成功的 :class:`CapabilityPolicy`；未配置/配置非法时返回 ``None``。
    """
    if not scenario_spec:
        return None
    for raw in scenario_spec.split(","):
        scenario_id = raw.strip()
        if not scenario_id:
            continue
        policy = _load_one(scenario_id)
        if policy is not None:
            return policy
    return None


def _load_one(scenario_id: str) -> CapabilityPolicy | None:
    if not is_safe_id(scenario_id):
        logger.warning("非法 scenario_id 已忽略能力策略: %.120r", scenario_id)
        return None
    from ..infra.edition_scope import is_allowed
    if not is_allowed("scenarios", scenario_id):
        return None

    fingerprint = _fingerprint(scenario_id)
    with _lock:
        cached = _cache.get(scenario_id)
        if cached is not None and cached[0] == fingerprint:
            return cached[1]
        if len(_cache) >= _CACHE_MAX:
            _cache.clear()

    policy = _load_runtime_policy(scenario_id)
    if policy is None:
        policy = _load_rules_file_policy(scenario_id)

    with _lock:
        _cache[scenario_id] = (fingerprint, policy)
    return policy


def _fingerprint(scenario_id: str) -> tuple:
    """缓存指纹：runtime 文件 + rules.json 任一变化都重新加载。"""
    try:
        from ..infra.runtime_config import get_rule_source_fingerprint
        runtime_fp = get_rule_source_fingerprint()
    except Exception:  # noqa: BLE001
        runtime_fp = ("unknown",)
    rules_file = _resolve_rules_file(scenario_id)
    rules_fp: tuple = ("absent",)
    if rules_file is not None:
        try:
            stat = rules_file.stat()
            rules_fp = (str(rules_file), stat.st_mtime_ns, stat.st_size)
        except OSError:
            pass
    return (runtime_fp, rules_fp)


def _load_runtime_policy(scenario_id: str) -> CapabilityPolicy | None:
    """Console 保存的策略优先；未保存过返回 None。"""
    try:
        from ..infra.runtime_config import get_scenario_capability_policy
        raw = get_scenario_capability_policy(scenario_id)
    except Exception:  # noqa: BLE001
        return None
    if raw is None:
        return None
    try:
        return CapabilityPolicy.from_dict(raw, source=f"runtime:{scenario_id}")
    except CapabilityPolicyError as exc:
        logger.warning(
            "场景能力策略（runtime）配置非法，已整份忽略（%s）: %s", scenario_id, exc,
        )
        return None


def _load_rules_file_policy(scenario_id: str) -> CapabilityPolicy | None:
    rules_file = _resolve_rules_file(scenario_id)
    if rules_file is None:
        return None
    try:
        with open(rules_file, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        logger.warning("读取场景能力策略失败（%s）: %s", scenario_id, exc)
        return None
    raw = data.get("capability_policy") if isinstance(data, dict) else None
    if raw is None:
        return None
    try:
        return CapabilityPolicy.from_dict(raw, source=f"scenario:{scenario_id}")
    except CapabilityPolicyError as exc:
        logger.warning(
            "场景能力策略配置非法，已整份忽略（%s）: %s", scenario_id, exc,
        )
        return None


def _resolve_rules_file(scenario_id: str) -> Path | None:
    try:
        from ..rules_loader import resolve_scenario_rules_file
        path = resolve_scenario_rules_file(scenario_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning("解析场景规则文件失败（%s）: %s", scenario_id, exc)
        return None
    return path if path.exists() else None


def clear_cache() -> None:
    """清空缓存（测试/配置热更新用）。"""
    with _lock:
        _cache.clear()
