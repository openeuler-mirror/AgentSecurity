"""能力边界（Capability Policy）引擎。

分层：models（数据）/ constants（常量）/ targets（解析）/ checks（Tier 0）/
scripts（Tier 1）/ evaluator（组合）。对外只暴露下列稳定 API。
"""

from .evaluator import CapabilityEvaluator
from .models import ActionTargets, CapabilityDecision, CheckResult, PathIntent
from .targets import extract_targets

__all__ = [
    "ActionTargets", "CapabilityDecision", "CapabilityEvaluator",
    "CheckResult", "PathIntent", "extract_targets",
]
