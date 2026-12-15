"""能力边界求值器：组合各检查项，判断动作能否跳过 L3。"""

from __future__ import annotations

from ...infra.capability_policy import CapabilityPolicy
from .checks import (
    _check_credentials, _check_determinism, _check_network, _check_paths,
    _check_persistence, _check_persistence_files, _check_privilege,
    _check_protected, _check_symlinks,
)
from .models import CapabilityDecision
from .scripts import _check_scripts
from .targets import extract_targets

_CHECKS = (
    _check_determinism,
    _check_credentials,
    _check_persistence_files,
    _check_scripts,
    _check_network,
    _check_privilege,
    _check_persistence,
    _check_protected,
    _check_paths,
    _check_symlinks,
)


class CapabilityEvaluator:
    """按一份策略求值一个动作。无状态、线程安全。"""

    def __init__(self, policy: CapabilityPolicy):
        self._policy = policy

    @property
    def policy(self) -> CapabilityPolicy:
        return self._policy

    def evaluate(self, action_type: str, action_detail: str, cwd: str = "") -> CapabilityDecision:
        if not self._policy.is_active():
            return CapabilityDecision(False, "能力策略未启用或未授权任何路径")

        targets = extract_targets(action_type, action_detail, cwd)
        evidence = targets.to_evidence()
        for check in _CHECKS:
            result = check(targets, self._policy)
            if not result.passed:
                evidence["failed_check"] = check.__name__
                evidence["status"] = result.status
                return CapabilityDecision(False, result.reason, evidence)
        return CapabilityDecision(True, "所有能力项均在授权范围内", evidence)
