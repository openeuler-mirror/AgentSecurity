"""Tier 0 检查器：凭据、持久化、网络、提权、保护区、路径、符号链接。"""

from __future__ import annotations

import fnmatch
import ipaddress
import os
import posixpath
from urllib.parse import urlsplit

from ...infra.capability_policy import CapabilityPolicy, normalize_path, path_within
from .constants import _DEFAULT_CREDENTIAL_PATTERNS, _PERSISTENCE_WRITE_PATTERNS
from .models import ActionTargets, CheckResult, _CHECK_ALLOW, _roots_for_intent
from .targets import _split_words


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


#: 各网络命令里“后面跟一个值”的选项：只用于正确跳过参数，避免把选项值误当目标。
#: 不认识的选项按无值 flag 跳过；如果它的值成为操作数，会在 host 解析处 fail-closed。
_NETWORK_VALUE_OPTIONS: dict[str, frozenset[str]] = {
    "curl": frozenset({
        "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode",
        "-F", "--form", "-H", "--header", "-X", "--request", "-o", "--output",
        "-u", "--user", "-A", "--user-agent", "-e", "--referer", "-b", "--cookie",
        "-c", "--cookie-jar", "-m", "--max-time", "--connect-timeout",
        "--retry", "--retry-delay", "--retry-max-time", "--cacert", "--capath",
        "--cert", "--key", "--pass", "--key-type", "--cert-type", "--ciphers",
        "-T", "--upload-file", "--limit-rate", "--range", "-r", "--max-redirs",
        "--interface", "--proto", "--proto-redir", "--unix-socket",
        "--abstract-unix-socket", "--write-out", "-w", "--output-dir",
        "--dump-header", "-D", "--trace", "--trace-ascii", "--stderr", "--libcurl",
        "--oauth2-bearer",
    }),
    "wget": frozenset({
        "-O", "--output-document", "-P", "--directory-prefix", "-U", "--user-agent",
        "--header", "--post-data", "--post-file", "--body-data", "--body-file",
        "--method", "-T", "--timeout", "--tries", "-o", "--output-file",
        "-a", "--append-output", "--user", "--password", "--http-user",
        "--http-password", "--load-cookies", "--save-cookies", "--ca-certificate",
        "--certificate", "--private-key", "--referer", "-i", "--input-file",
        "--base", "-Q", "--quota", "--wait", "--limit-rate", "--bind-address",
        "--dns-timeout", "--connect-timeout", "--read-timeout", "--level", "-l",
        "-A", "-R", "-D", "--domains", "--exclude-directories",
        "--include-directories",
    }),
    "ssh": frozenset({"-b", "-c", "-D", "-E", "-e", "-i", "-l", "-m", "-p", "-Q", "-S", "-W", "-w"}),
    "scp": frozenset({"-c", "-D", "-i", "-l", "-P", "-S"}),
    "sftp": frozenset({"-b", "-B", "-c", "-D", "-i", "-l", "-P", "-R", "-S", "-s"}),
    "rsync": frozenset({
        "--exclude", "--include", "--filter", "-f", "--exclude-from",
        "--include-from", "--files-from", "--password-file", "--port", "--timeout",
        "--bwlimit", "--chmod", "--chown", "--usermap", "--groupmap", "--backup-dir",
        "--suffix", "--log-file", "--compare-dest", "--copy-dest", "--link-dest",
        "--partial-dir", "-B", "--block-size", "-T", "--temp-dir",
    }),
    "nc": frozenset({"-w", "-i", "-p", "-s", "-q", "-P", "-I", "-O", "-T", "-V", "-m", "-M"}),
    "ncat": frozenset({"-w", "-i", "-p", "-s", "-q", "-P", "-I", "-O", "-T", "-V", "-m", "-M"}),
    "netcat": frozenset({"-w", "-i", "-p", "-s", "-q", "-P", "-I", "-O", "-T", "-V", "-m", "-M"}),
    "ping": frozenset({"-c", "-i", "-I", "-s", "-t", "-W", "-w", "-Q", "-S", "-M", "-m", "-p", "-l"}),
    "traceroute": frozenset({"-m", "-f", "-g", "-i", "-q", "-s", "-t", "-w", "-p", "-z", "-a", "-A"}),
    "telnet": frozenset({"-l", "-b", "-e"}),
    "dig": frozenset({"-b", "-c", "-f", "-k", "-p", "-q", "-T", "-t", "-x", "-y"}),
    "nslookup": frozenset({"-port", "-timeout", "-retry", "-querytype", "-type", "-class"}),
    "host": frozenset({"-c", "-t", "-w", "-W", "-m", "-N"}),
    "socat": frozenset({"-b", "-s", "-T", "-t", "-L", "-lp", "-lf", "-ls", "-ly", "-lh"}),
}

#: 会改写连接目标或经代理/跳板转发的选项：无法静态确认最终外联对象，整条 fail-closed。
_NC_UNSAFE_OPTIONS = frozenset({
    "-x", "-X", "--proxy", "--proxy-type", "--proxy-auth",
    "-e", "--exec", "--sh-exec", "-c",
})
_NETWORK_UNSAFE_OPTIONS: dict[str, frozenset[str]] = {
    "curl": frozenset({
        "-x", "--proxy", "--preproxy", "--socks4", "--socks4a", "--socks5",
        "--socks5-hostname", "--connect-to", "--resolve", "-K", "--config",
    }),
    "wget": frozenset({"-e", "--execute", "--config", "-i", "--input-file"}),
    "ssh": frozenset({"-J", "-o", "--option", "-F", "--config", "-L", "-R", "-D", "-W"}),
    "dig": frozenset({"-f", "--file"}),
    "scp": frozenset({"-J", "-o", "-F"}),
    "sftp": frozenset({"-J", "-o", "-F"}),
    "rsync": frozenset({"-e", "--rsh", "--rsync-path"}),
    "nc": _NC_UNSAFE_OPTIONS,
    "ncat": _NC_UNSAFE_OPTIONS,
    "netcat": _NC_UNSAFE_OPTIONS,
}


def _check_network(targets: ActionTargets, policy: CapabilityPolicy) -> CheckResult:
    if not targets.network_targets:
        return _CHECK_ALLOW
    if policy.network.egress == "allow":
        return _CHECK_ALLOW
    for target in targets.network_targets:
        hosts = _extract_network_hosts(target)
        if not hosts:
            return CheckResult("fail", f"无法确定外联目标主机: {target}")
        for host in hosts:
            if policy.network.loopback != "allow" or not _is_loopback_host(host):
                return CheckResult("fail", f"外联: {target}")
    return _CHECK_ALLOW


def _is_attached_short_option(arg: str, options: frozenset[str]) -> bool:
    """``-Kfile`` / ``-oProxyCommand=...`` 这类短选项带值形态。"""
    for option in options:
        if len(option) == 2 and option.startswith("-") and not option.startswith("--"):
            if arg.startswith(option) and len(arg) > 2:
                return True
    return False


def _network_operands(head: str, args: list[str]) -> list[str] | None:
    """取出命令的目标操作数；遇到会改写目标的选项或无法解析时返回 ``None``。"""
    value_options = _NETWORK_VALUE_OPTIONS.get(head, frozenset())
    unsafe_options = _NETWORK_UNSAFE_OPTIONS.get(head, frozenset())
    operands: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            operands.extend(args[index + 1:])
            break
        if arg.startswith("-") and arg != "-":
            name, sep, value = arg.partition("=")
            if name in unsafe_options or _is_attached_short_option(arg, unsafe_options):
                return None
            if head == "curl" and name == "--url":
                if sep:
                    operands.append(value)
                    index += 1
                else:
                    if index + 1 >= len(args):
                        return None
                    operands.append(args[index + 1])
                    index += 2
                continue
            if sep:
                index += 1
                continue
            if name in value_options:
                if index + 1 >= len(args):
                    return None
                index += 2
                continue
            # 未知选项按无值 flag 跳过；它的值若成为操作数，会在 host 解析处 fail-closed。
            index += 1
            continue
        operands.append(arg)
        index += 1
    return operands


def _parse_target_host(token: str) -> str | None:
    """从 URL / ``user@host:path`` / 裸 host:port 中取真实 host；无法确定返回 ``None``。"""
    token = token.strip()
    if not token or any(ch.isspace() for ch in token):
        return None
    if "://" in token:
        try:
            parsed = urlsplit(token)
        except ValueError:
            return None
        if not parsed.scheme or not parsed.netloc:
            return None
        hostport = parsed.netloc.rsplit("@", 1)[-1]
        if hostport.startswith("["):
            # urlsplit 对 ``[::1].evil`` 会只给出 ::1，必须自己校验右括号后的内容。
            end = hostport.find("]")
            if end < 0:
                return None
            rest = hostport[end + 1:]
            if rest and not rest.startswith(":"):
                return None
            host = hostport[1:end]
            return host.lower() if host else None
        host = parsed.hostname
        return host.lower() if host else None
    if "@" in token:
        token = token.rsplit("@", 1)[1]
    if token.startswith("["):
        end = token.find("]")
        if end < 0:
            return None
        rest = token[end + 1:]
        if rest and not rest.startswith(":"):
            return None
        host = token[1:end]
        return host.lower() if host else None
    # 裸 IPv6（如 nc/ping 的 ::1）先整体识别，避免被第一个冒号切成空 host。
    try:
        ipaddress.ip_address(token)
        return token.lower()
    except ValueError:
        pass
    host = token.split("/", 1)[0].split(":", 1)[0]
    if not host:
        return None
    return host.lower()


def _is_loopback_host(host: str) -> bool:
    normalized = host.strip().lower()
    if normalized.endswith("."):
        normalized = normalized[:-1]
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _extract_network_hosts(segment: str) -> list[str] | None:
    """解析网络命令段，返回所有真实 host；无法确定性解析时返回 ``None``。"""
    words = _split_words(segment)
    if not words:
        return None
    head = words[0].lower()
    operands = _network_operands(head, words[1:])
    if operands is None or not operands:
        return None
    if head in ("curl", "wget"):
        hosts: list[str] = []
        for operand in operands:
            host = _parse_target_host(operand)
            if host is None:
                return None
            hosts.append(host)
        return hosts
    if head in (
        "ssh", "sftp", "telnet", "ftp", "ping", "traceroute", "nc", "ncat", "netcat",
    ):
        host = _parse_target_host(operands[0])
        return [host] if host else None
    if head in ("scp", "rsync"):
        hosts = []
        for operand in operands:
            if "://" in operand or operand.startswith("[") or ":" in operand or "@" in operand:
                host = _parse_target_host(operand)
                if host is None:
                    return None
                hosts.append(host)
            # 其余操作数按本地路径处理（scp/rsync 的源或目的）
        return hosts or None
    if head == "dig":
        servers = [operand[1:] for operand in operands if operand.startswith("@")]
        if not servers:
            return None
        hosts = []
        for server in servers:
            host = _parse_target_host(server)
            if host is None:
                return None
            hosts.append(host)
        return hosts
    if head in ("nslookup", "host"):
        # 无显式 server 时走系统解析器，无法确认出口：fail-closed
        if len(operands) < 2:
            return None
        host = _parse_target_host(operands[1])
        return [host] if host else None
    if head == "socat":
        hosts = []
        for operand in operands:
            if operand == "-":
                continue
            kind, sep, rest = operand.partition(":")
            if not sep:
                return None
            upper = kind.upper()
            if upper in (
                "TCP", "TCP4", "TCP6", "UDP", "UDP4", "UDP6",
                "OPENSSL", "SSL", "SOCKS4", "SOCKS5",
            ):
                host = _parse_target_host(rest)
                if host is None:
                    return None
                hosts.append(host)
            elif upper.startswith(("UNIX", "ABSTRACT")):
                continue
            else:
                return None  # EXEC/SYSTEM 等无法静态确认，fail-closed
        return hosts or None
    return None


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


