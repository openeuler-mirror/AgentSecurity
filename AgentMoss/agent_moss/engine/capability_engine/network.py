"""网络命令选项/操作数的静态解析（能力边界 Tier 0）。

目标：只放行能确定性确认「所有外联目标都是回环」且不涉及代理/跳板/转发
/从文件读取目标/改写目标的网络命令；同时把命令引用或写入的本地文件纳入
路径检查。

遇到无法确定性解析的写法（短选项聚合、长选项缩写、未知带值选项等）
一律返回 ``None``，由调用方 fail-closed（退回原有 L1/L2/L3，不做 Deny）。
"""

from __future__ import annotations

from dataclasses import dataclass

from .constants import _NETWORK_COMMANDS


#: 各网络命令里“后面跟一个值”的选项：用于正确跳过参数，避免把选项值误当目标。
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
        "--netrc-file",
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
    "scp": frozenset({"-J", "-o", "-F", "-S"}),
    "sftp": frozenset({"-J", "-o", "-F", "-S", "-b", "--batchfile"}),
    "rsync": frozenset({"-e", "--rsh", "--rsync-path"}),
    "nc": _NC_UNSAFE_OPTIONS,
    "ncat": _NC_UNSAFE_OPTIONS,
    "netcat": _NC_UNSAFE_OPTIONS,
}

#: 直接提供目标的选项（值本身是待检查的外联目标，不是跳过参数）。
_TARGET_OPTIONS: dict[str, frozenset[str]] = {
    "curl": frozenset({"--url"}),
}

#: 命令引用的本地文件选项：option -> (intent, mode)。
#: mode: plain 直接路径；curl_data 允许 @file；curl_form 允许 name=@file / name=<file；
#: curl_cookie 无 '=' 时按 cookie 文件路径处理。
_NETWORK_PATH_OPTIONS: dict[str, dict[str, tuple[str, str]]] = {
    "curl": {
        "-T": ("read", "plain"), "--upload-file": ("read", "plain"),
        "-d": ("read", "curl_data"), "--data": ("read", "curl_data"),
        "--data-binary": ("read", "curl_data"), "--data-urlencode": ("read", "curl_data"),
        "-F": ("read", "curl_form"), "--form": ("read", "curl_form"),
        "-b": ("read", "curl_cookie"), "--cookie": ("read", "curl_cookie"),
        "--cacert": ("read", "plain"), "--capath": ("read", "plain"),
        "--cert": ("read", "plain"), "--key": ("read", "plain"),
        "--netrc-file": ("read", "plain"),
        "-o": ("write", "plain"), "--output": ("write", "plain"),
        "-D": ("write", "plain"), "--dump-header": ("write", "plain"),
        "-c": ("write", "plain"), "--cookie-jar": ("write", "plain"),
        "--trace": ("write", "plain"), "--trace-ascii": ("write", "plain"),
        "--stderr": ("write", "plain"), "--libcurl": ("write", "plain"),
        "--output-dir": ("write", "plain"),
    },
    "wget": {
        "--post-file": ("read", "plain"), "--body-file": ("read", "plain"),
        "--load-cookies": ("read", "plain"), "--ca-certificate": ("read", "plain"),
        "--certificate": ("read", "plain"), "--private-key": ("read", "plain"),
        "-O": ("write", "plain"), "--output-document": ("write", "plain"),
        "-o": ("write", "plain"), "--output-file": ("write", "plain"),
        "-a": ("write", "plain"), "--append-output": ("write", "plain"),
        "-P": ("write", "plain"), "--directory-prefix": ("write", "plain"),
        "--save-cookies": ("write", "plain"),
    },
    "ssh": {"-i": ("read", "plain"), "-E": ("write", "plain")},
    "scp": {"-i": ("read", "plain")},
    "sftp": {"-i": ("read", "plain")},
    "rsync": {
        "--exclude-from": ("read", "plain"), "--include-from": ("read", "plain"),
        "--files-from": ("read", "plain"), "--password-file": ("read", "plain"),
        "--compare-dest": ("read", "plain"), "--copy-dest": ("read", "plain"),
        "--link-dest": ("read", "plain"),
        "--log-file": ("write", "plain"), "--backup-dir": ("write", "plain"),
        "--partial-dir": ("write", "plain"), "-T": ("write", "plain"),
        "--temp-dir": ("write", "plain"),
    },
    "dig": {"-k": ("read", "plain")},
}


@dataclass(frozen=True)
class NetworkParse:
    """静态解析结果；``path_refs`` 为 (raw_path, intent) 列表。"""

    head: str
    operands: tuple[str, ...]
    path_refs: tuple[tuple[str, str], ...]


def is_remote_operand(operand: str) -> bool:
    """scp/rsync 操作数是否指向远端（否则视为本地路径）。"""
    return (
        "://" in operand
        or operand.startswith("[")
        or ":" in operand
        or "@" in operand
    )


def split_words(segment: str) -> list[str]:
    """引号感知的简单分词（不处理转义，遇到未闭合引号返回原文）。"""
    words: list[str] = []
    buf: list[str] = []
    quote = ""
    for ch in segment:
        if quote:
            if ch == quote:
                quote = ""
            else:
                buf.append(ch)
        elif ch in ("'", '"'):
            quote = ch
        elif ch.isspace():
            if buf:
                words.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
    if quote:
        return [segment]
    if buf:
        words.append("".join(buf))
    return words


def _option_category(head: str, option: str) -> str | None:
    if option in _NETWORK_UNSAFE_OPTIONS.get(head, frozenset()):
        return "unsafe"
    if option in _NETWORK_PATH_OPTIONS.get(head, {}):
        return "path"
    if option in _TARGET_OPTIONS.get(head, frozenset()):
        return "target"
    if option in _NETWORK_VALUE_OPTIONS.get(head, frozenset()):
        return "value"
    return None


def _resolve_long_option(head: str, name: str, has_sep: bool) -> tuple[str, str]:
    """解析长选项（含 GNU getopt_long 的无歧义前缀缩写）。

    前缀匹配到 unsafe 或跨类别歧义时按 unsafe 处理；未知带 ``=value``
    选项无法确认是否会改写目标，也按 unsafe fail-closed。
    """
    unsafe = _NETWORK_UNSAFE_OPTIONS.get(head, frozenset())
    paths = _NETWORK_PATH_OPTIONS.get(head, {})
    targets = _TARGET_OPTIONS.get(head, frozenset())
    values = _NETWORK_VALUE_OPTIONS.get(head, frozenset())

    if name in unsafe:
        return ("unsafe", name)
    if name in paths:
        return ("path", name)
    if name in targets:
        return ("target", name)
    if name in values:
        return ("value", name)

    known: set[str] = set()
    for group in (unsafe, targets, values):
        known.update(opt for opt in group if opt.startswith("--"))
    known.update(opt for opt in paths if opt.startswith("--"))
    matches = sorted(opt for opt in known if opt.startswith(name))
    if matches:
        categories = {_option_category(head, opt) for opt in matches}
        if len(categories) != 1:
            return ("unsafe", name)
        category = next(iter(categories))
        if category in ("value",):
            return ("value", matches[0])
        if category in ("target", "path"):
            if len(matches) != 1:
                return ("unsafe", name)
            return (category, matches[0])
        return ("unsafe", matches[0])
    if has_sep:
        return ("unsafe", name)
    return ("flag", name)


def _clean_path(raw: str) -> str:
    return raw.strip().strip("'\"")


def _ignored_path(raw: str, intent: str) -> bool:
    if raw in ("", "-", "/dev/null", "/dev/stdin"):
        return True
    if intent == "write" and raw in ("/dev/stdout", "/dev/stderr"):
        return True
    return False


def _extract_option_paths(
    head: str, option: str, value: str,
) -> list[tuple[str, str]] | None:
    """从选项值中提取本地文件路径；返回 None 表示写法无法确定性解析。"""
    intent, mode = _NETWORK_PATH_OPTIONS[head][option]
    if mode == "plain":
        raw = _clean_path(value)
        if not raw:
            return None
        if _ignored_path(raw, intent):
            return []
        return [(raw, intent)]
    if mode == "curl_data":
        raw = None
        if value.startswith("@"):
            raw = value[1:]
        elif option == "--data-urlencode" and "@" in value:
            prefix, _, rest = value.partition("@")
            if "=" not in prefix:
                raw = rest
        if raw is None:
            return []
        raw = _clean_path(raw)
        if not raw:
            return None
        if _ignored_path(raw, "read"):
            return []
        return [(raw, "read")]
    if mode == "curl_form":
        marker_pos = -1
        eq = value.find("=")
        if eq >= 0:
            after = value[eq + 1:]
            if after.startswith(("@", "<")):
                marker_pos = eq + 1
        elif value.startswith(("@", "<")):
            marker_pos = 0
        if marker_pos < 0:
            return []
        raw = value[marker_pos + 1:]
        semi = raw.find(";")
        if semi >= 0:
            raw = raw[:semi]
        raw = _clean_path(raw)
        if not raw:
            return None
        if _ignored_path(raw, "read"):
            return []
        return [(raw, "read")]
    if mode == "curl_cookie":
        if "=" in value:
            return []
        raw = value[1:] if value.startswith("@") else value
        raw = _clean_path(raw)
        if not raw:
            return None
        if _ignored_path(raw, "read"):
            return []
        return [(raw, "read")]
    return []


def parse_network_command(segment: str) -> NetworkParse | None:
    """解析网络命令段；不安全/无法确定性解析时返回 None（fail-closed）。"""
    words = split_words(segment)
    if not words:
        return None
    head = words[0].lower()
    if head not in _NETWORK_COMMANDS:
        return None
    args = words[1:]

    value_options = _NETWORK_VALUE_OPTIONS.get(head, frozenset())
    unsafe_options = _NETWORK_UNSAFE_OPTIONS.get(head, frozenset())
    path_options = _NETWORK_PATH_OPTIONS.get(head, {})
    target_options = _TARGET_OPTIONS.get(head, frozenset())

    operands: list[str] = []
    path_refs: list[tuple[str, str]] = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            operands.extend(args[index + 1:])
            break
        if arg.startswith("--"):
            name, sep, value = arg.partition("=")
            category, canonical = _resolve_long_option(head, name, bool(sep))
            if category == "unsafe":
                return None
            if category == "flag":
                index += 1
                continue
            if sep:
                index += 1
            else:
                if index + 1 >= len(args):
                    return None
                value = args[index + 1]
                index += 2
            if category == "target":
                operands.append(value)
            elif category == "path":
                refs = _extract_option_paths(head, canonical, value)
                if refs is None:
                    return None
                path_refs.extend(refs)
            # category == "value": 值已消费，不登记为路径/目标
            continue
        if arg.startswith("-") and arg != "-":
            body = arg[1:]
            pos = 0
            consumed_token = False
            while pos < len(body):
                option = "-" + body[pos]
                if option in unsafe_options:
                    return None
                if option in path_options:
                    rest = body[pos + 1:]
                    if rest:
                        value = rest
                        index += 1
                    else:
                        if index + 1 >= len(args):
                            return None
                        value = args[index + 1]
                        index += 2
                    refs = _extract_option_paths(head, option, value)
                    if refs is None:
                        return None
                    path_refs.extend(refs)
                    consumed_token = True
                    break
                if option in value_options:
                    rest = body[pos + 1:]
                    if rest:
                        index += 1
                    else:
                        if index + 1 >= len(args):
                            return None
                        index += 2
                    consumed_token = True
                    break
                pos += 1
            if not consumed_token:
                index += 1
            continue
        operands.append(arg)
        index += 1

    # scp/rsync 的本地操作数同样纳入路径检查（远端操作数由 host 检查负责）。
    if head in ("scp", "rsync") and operands:
        if any(is_remote_operand(op) for op in operands):
            last = len(operands) - 1
            for i, operand in enumerate(operands):
                if is_remote_operand(operand):
                    continue
                path_refs.append((operand, "write" if i == last else "read"))

    return NetworkParse(head, tuple(operands), tuple(path_refs))
