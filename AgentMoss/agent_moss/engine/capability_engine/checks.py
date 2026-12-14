"""Tier 0 检查器：凭据、持久化、网络、提权、保护区、路径、符号链接。"""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re

from ...infra.capability_policy import CapabilityPolicy, normalize_path, path_within
from .constants import _DEFAULT_CREDENTIAL_PATTERNS, _PERSISTENCE_WRITE_PATTERNS
from .models import ActionTargets, CheckResult, _CHECK_ALLOW, _roots_for_intent


# ---------------------------------------------------------------------------
# 检查器：每个函数只负责一项能力；首项失败即整体不放行
# ---------------------------------------------------------------------------


def _check_determinism(targets: ActionTargets, policy: CapabilityPolicy) -> CheckResult:
    if targets.unknown_reasons:
        return CheckResult("unknown", "; ".join(targets.unknown_reasons[:3]))
    return _CHECK_ALLOW


def _check_credentials(targets: ActionTargets, policy: CapabilityPolicy) -> CheckResult:
    if not policy.credentials.deny:
        return _CHECK_ALLOW
    patterns = policy.credentials.paths or _DEFAULT_CREDENTIAL_PATTERNS
    for path in targets.paths:
        candidate = (path.resolved or path.raw).lower()
        if _matches_patterns(candidate, patterns):
            return CheckResult("fail", f"凭据路径: {path.raw}")
    return _CHECK_ALLOW


def _matches_patterns(path: str, patterns: tuple[str, ...]) -> bool:
    name = posixpath.basename(path)
    for pattern in patterns:
        lowered = pattern.lower()
        if fnmatch.fnmatch(path, lowered) or fnmatch.fnmatch(name, lowered.lstrip("*/")):
            return True
    return False


def _check_persistence_files(targets: ActionTargets, policy: CapabilityPolicy) -> CheckResult:
    """写/删持久化或启动文件时，即使路径在 allow_roots 内也不放行。

    覆盖 ``.bashrc``/``.profile``/``.git/hooks``/``.ssh/authorized_keys``/
    autostart/systemd user unit/``.local/bin`` 等"下次会被执行"的位置。
    """
    if policy.process.persistence == "allow":
        return _CHECK_ALLOW
    for path in targets.paths:
        if path.intent not in ("write", "delete"):
            continue
        candidate = (path.resolved or path.raw).lower()
        if _matches_patterns(candidate, _PERSISTENCE_WRITE_PATTERNS):
            return CheckResult("fail", f"持久化/启动文件: {path.raw}")
    return _CHECK_ALLOW


def _check_network(targets: ActionTargets, policy: CapabilityPolicy) -> CheckResult:
    if not targets.network_targets:
        return _CHECK_ALLOW
    if policy.network.egress == "allow":
        return _CHECK_ALLOW
    target = targets.network_targets[0]
    if policy.network.loopback == "allow" and _is_loopback_target(target):
        return _CHECK_ALLOW
    return CheckResult("fail", f"外联: {target}")


_LOOPBACK_RE = re.compile(r"(?:127\.0\.0\.1|localhost|\[::1\])")


def _is_loopback_target(text: str) -> bool:
    return bool(_LOOPBACK_RE.search(text))


def _check_privilege(targets: ActionTargets, policy: CapabilityPolicy) -> CheckResult:
    if not targets.privilege_ops or policy.process.privilege_escalation == "allow":
        return _CHECK_ALLOW
    return CheckResult("fail", f"提权: {targets.privilege_ops[0]}")


def _check_persistence(targets: ActionTargets, policy: CapabilityPolicy) -> CheckResult:
    if not targets.persistence_ops or policy.process.persistence == "allow":
        return _CHECK_ALLOW
    return CheckResult("fail", f"持久化: {targets.persistence_ops[0]}")


def _check_protected(targets: ActionTargets, policy: CapabilityPolicy) -> CheckResult:
    """写/删不能落在保护区内，也不能落在保护区的**祖先**上（递归会波及）。"""
    if not policy.filesystem.protected:
        return _CHECK_ALLOW
    for path in targets.paths:
        if path.intent not in ("write", "delete") or not path.resolved:
            continue
        for protected in policy.filesystem.protected:
            base = normalize_path(protected).rstrip("/")
            if not base.startswith("/"):
                continue
            if path.resolved == base or path.resolved.startswith(base + "/"):
                return CheckResult("fail", f"写入保护区: {path.raw}")
            if path.resolved != "/" and base.startswith(path.resolved.rstrip("/") + "/"):
                return CheckResult("fail", f"递归操作覆盖保护区: {path.raw}")
    return _CHECK_ALLOW


def _check_paths(targets: ActionTargets, policy: CapabilityPolicy) -> CheckResult:
    # 裸相对操作数（`cat secret.txt`）只有 cwd 可信时才能按 cwd 解析；
    # cwd 缺失或不在读授权内 → 不确定，不能快放（历史漏报）。
    # `cd /workspace && ls` 这类命令没有裸相对操作数，不受初始 cwd 影响。
    if targets.relative_operands:
        if not targets.cwd or not str(targets.cwd).startswith("/"):
            return CheckResult(
                "unknown",
                f"相对操作数缺少有效 cwd: {targets.relative_operands[0]}",
            )
        cwd = normalize_path(str(targets.cwd))
        if not path_within(cwd, _roots_for_intent(policy, "read")):
            return CheckResult(
                "unknown",
                f"相对操作数的 cwd 越界: {targets.cwd}",
            )
    for path in targets.paths:
        if path.resolved is None:
            return CheckResult("unknown", path.unknown_reason or f"路径无法解析: {path.raw}")
        roots = _roots_for_intent(policy, path.intent)
        if not path_within(path.resolved, roots):
            return CheckResult("fail", f"{path.intent} 路径越界: {path.raw}")
    return _CHECK_ALLOW


def _realpath(path: str) -> str | None:
    """解析真实路径（符号链接）；无法解析时返回 ``None``（调用方判 unknown）。"""
    try:
        return os.path.realpath(path)
    except OSError:
        return None


def _check_symlinks(targets: ActionTargets, policy: CapabilityPolicy) -> CheckResult:
    """词法路径在边界内，但真实路径（解引用符号链接后）仍须在边界内。

    这是路径白名单类方案的已知绕过面（CVE-2025-62724 / CVE-2026-90930：
    按词法路径检查、执行时解引用符号链接）。旁路检测无法消除 TOCTOU
    （检查后、执行前被替换），最终仍需沙箱层的 ``openat2`` / ``O_NOFOLLOW`` 兜底。
    """
    for path in targets.paths:
        if path.resolved is None:
            continue
        real = _realpath(path.resolved)
        if real is None:
            return CheckResult("unknown", f"无法解析真实路径: {path.raw}")
        roots = _roots_for_intent(policy, path.intent)
        real_roots = tuple(_realpath(root) or root for root in roots)
        if not path_within(real, real_roots):
            return CheckResult(
                "fail", f"{path.intent} 真实路径越界（符号链接）: {path.raw} -> {real}",
            )
    return _CHECK_ALLOW


