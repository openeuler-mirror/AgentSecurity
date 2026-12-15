"""能力边界数据模型：解析目标、检查结果、对外结论。"""

from __future__ import annotations

from dataclasses import dataclass, field

from ...infra.capability_policy import CapabilityPolicy


@dataclass(frozen=True)
class CheckResult:
    """单项能力检查结果。``status`` ∈ {"allow", "fail", "unknown"}。"""

    status: str
    reason: str = ""

    @property
    def passed(self) -> bool:
        return self.status == "allow"


_CHECK_ALLOW = CheckResult("allow")


@dataclass(frozen=True)
class PathIntent:
    """一个待检查的路径及其动作意图。"""

    raw: str
    resolved: str | None
    intent: str  # "read" | "write" | "delete"
    unknown_reason: str = ""


@dataclass
class ActionTargets:
    """从 ``action_type + action_detail`` 解析出的全部动作目标。"""

    action_type: str
    cwd: str = ""
    paths: list[PathIntent] = field(default_factory=list)
    network_targets: list[str] = field(default_factory=list)
    privilege_ops: list[str] = field(default_factory=list)
    persistence_ops: list[str] = field(default_factory=list)
    #: 可静态检查的内联脚本（Tier 1a：python -c）。
    scripts: list[str] = field(default_factory=list)
    #: 可静态检查的脚本文件（Tier 1c：python x.py，检查时读取）。
    script_files: list[str] = field(default_factory=list)
    #: 裸相对操作数（无 `/` 前缀，可能是相对文件名；按 cwd 解析）。
    relative_operands: list[str] = field(default_factory=list)
    #: 无法确定性解析的原因；非空即整体不放行。
    unknown_reasons: list[str] = field(default_factory=list)

    def to_evidence(self) -> dict:
        return {
            "action_type": self.action_type,
            "paths": [
                {"raw": p.raw, "resolved": p.resolved, "intent": p.intent}
                for p in self.paths
            ],
            "network": list(self.network_targets),
            "privilege": list(self.privilege_ops),
            "persistence": list(self.persistence_ops),
            "scripts": [script[:200] for script in self.scripts],
            "script_files": list(self.script_files),
            "relative_operands": list(self.relative_operands),
            "unknown": list(self.unknown_reasons),
        }


@dataclass(frozen=True)
class CapabilityDecision:
    """能力边界结论。``allowed=False`` 只表示"不跳过 L3"，不表示拒绝。"""

    allowed: bool
    reason: str
    evidence: dict = field(default_factory=dict)



def _roots_for_intent(policy: CapabilityPolicy, intent: str) -> tuple[str, ...]:
    filesystem = policy.filesystem
    if intent == "read":
        return filesystem.read
    if intent == "write":
        return filesystem.write
    if intent == "delete":
        return filesystem.delete
    return ()

