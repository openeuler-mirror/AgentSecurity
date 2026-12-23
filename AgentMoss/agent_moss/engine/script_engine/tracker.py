"""脚本分析引擎 — RecursiveTracker

跨脚本调用链的递归追踪。独立于语言（消费 IR 的 calls[]）：
- 深度预算（默认 14，可配置），替代旧版固定 max_depth=3。
- 循环检测按当前 DFS 路径，扫描去重按路径、参数和工作目录。
- **跨脚本参数传递**：每个子脚本用自己的调用参数(args[])做分支感知，
  不再透传入口参数（修复旧版 `bash child.sh backup` 仍误报的 bug）。
- 字节/节点预算，防内存爆炸（保持峰值 RSS 与现状持平）。

与 coordinator 的契约：
- command_scanner: CommandPatternScanner，对每节点 reachable_content 做内联 L1
  扫描（high/critical 短路）。
- 返回 ScriptChainAnalysisResult（兼容现有 ScriptNode 结构）。
"""

import logging
import os
from pathlib import Path

from ..types import ScriptChainAnalysisResult, ScriptNode
from .backends.base import LanguageBackend
from .backends.python_backend import PythonBackend
from .backends.shell_backend import ShellBackend
from .ir import WorkingDirectory, scan_fingerprint

logger = logging.getLogger(__name__)

#: 语言后端注册表：按脚本文件扩展名分派。加新语言 = 在此注册 + 新建 backend。
_BACKENDS: dict[str, LanguageBackend] = {
    ".py": PythonBackend(),
}
_DEFAULT_BACKEND = ShellBackend()


def _pick_backend(path_str: str) -> LanguageBackend:
    """按脚本文件扩展名选择语言后端（缺省 shell）。"""
    lower = path_str.lower()
    for ext, backend in _BACKENDS.items():
        if lower.endswith(ext):
            return backend
    return _DEFAULT_BACKEND

#: 主脚本默认深度预算（14 层足够覆盖真实脚本链，超过触发预算告警）
DEFAULT_MAX_DEPTH = 14
#: 总节点数上限（防花式链巨大化）
DEFAULT_MAX_NODES = 64
#: 单文件大小上限（保持 2MB）
def _max_file_size_from_env() -> int:
    """脚本内容扫描的单文件大小上限（默认 2MB）。

    超过上限的脚本**不再静默放行**，而是按「无法分析 ⇒ 不可信」fail-closed
    （见 coordinator 的 L1.2）。确有大脚本需要放行的客户可用本环境变量放宽，
    但放宽意味着更大的未扫描面，需自行评估。
    """
    raw = os.getenv("AGENT_MOSS_SCRIPT_MAX_FILE_SIZE", "").strip()
    if raw:
        try:
            v = int(raw)
            if v > 0:
                return v
        except ValueError:
            pass
    return 2 * 1024 * 1024


DEFAULT_MAX_FILE_SIZE = _max_file_size_from_env()
#: 所有文件累计大小上限
DEFAULT_MAX_TOTAL_SIZE = 8 * 1024 * 1024
_MAX_LOG_PATH_CHARS = 256
DIAGNOSTIC_NODE_LIMIT = 8
DIAGNOSTIC_CHILD_LIMIT = 4


def _resolve_path(p: str, base_dir: Path) -> str:
    """解析脚本路径：~展开 + 相对按 base_dir。"""
    path = Path(p).expanduser()
    if not path.is_absolute():
        path = base_dir / path
    return str(path.resolve())


def _read_script(path_str: str, max_file_size: int) -> tuple[str, int, int, str]:
    """读取脚本内容。返回 (content, lines, size, error)。"""
    try:
        path = Path(path_str)
        if not path.exists():
            return "", 0, 0, f"脚本不存在: {path_str}"
        if not path.is_file():
            return "", 0, 0, f"不是文件: {path_str}"
        size = path.stat().st_size
        if size > max_file_size:
            return "", 0, size, f"脚本文件过大 ({size} bytes)，跳过读取"
        content = path.read_text(encoding="utf-8", errors="ignore")
        return content, (content.count("\n") + 1 if content else 0), size, ""
    except Exception as e:
        return "", 0, 0, f"读取脚本失败: {e}"


_LEVEL_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _scan_sensitive_segments(content: str, checker):
    """按 shell 段跑敏感路径检查，取最高风险命中。

    逐段判定读写方向：整段脚本一起判会让“脚本里某处有 > 写入”把别处的
    `cat /etc/hosts` 也判成写，引入误报。

    大脚本（近 2000 行）逐段跑 113 条路径规则会拖慢请求，先用合并的
    “路径字面量前缀”正则做廉价预筛：段里连任何一个路径前缀都没有，就不
    可能命中（预筛只会多跑、不会漏跑）。
    """
    if checker is None or not content:
        return None
    import re
    try:
        paths = [getattr(sp, "path", "") for sp in checker._get_sensitive_paths()]
    except Exception:
        paths = []
    prefixes_by_first_char: dict[str, list[str]] = {}
    for raw in paths:
        prefix = raw.split("(", 1)[0].strip()
        if prefix:
            prefixes_by_first_char.setdefault(prefix[0], []).append(re.escape(prefix[1:]))
    prefilter = None
    if prefixes_by_first_char:
        try:
            # Factor the first literal so a nonmatching character rejects the
            # whole group. Only the existence of a match is used below.
            alternatives = (
                re.escape(first) + "(?:" + "|".join(tails) + ")"
                for first, tails in prefixes_by_first_char.items()
            )
            prefilter = re.compile("|".join(alternatives), re.IGNORECASE)
        except Exception:
            prefilter = None

    # Every candidate is a literal substring. An absent prefix in the full
    # content also rules out a match in every trimmed segment.
    # issue #8：路径混淆（//、/./、引号）先归一再预筛，否则 `/etc//sudoers`
    # 不匹配 `/etc/sudoers` 前缀而被廉价预筛跳过（漏报）。
    try:
        from ..heuristic import _normalize_path_segments
    except Exception:  # noqa: BLE001
        _normalize_path_segments = None
    norm_content = (
        _normalize_path_segments(content, fold_quotes=True)
        if _normalize_path_segments is not None else content
    )
    if prefilter is not None and prefilter.search(norm_content) is None:
        return None

    best = None
    for seg in re.split(r"&&|\|\||;|\n", content):
        seg = seg.strip()
        if not seg:
            continue
        if prefilter is not None and prefilter.search(seg) is None:
            if _normalize_path_segments is None:
                continue
            if prefilter.search(_normalize_path_segments(seg, fold_quotes=True)) is None:
                continue
        try:
            r = checker.check({"action_type": "bash", "action_detail": seg})
        except Exception:
            continue
        if r.hit and (best is None or _LEVEL_RANK.get(r.risk_level, 0) > _LEVEL_RANK.get(best.risk_level, 0)):
            best = r
    return best


class RecursiveTracker:
    """驱动脚本调用链递归追踪。"""

    def __init__(
        self,
        command_scanner=None,
        max_depth: int = DEFAULT_MAX_DEPTH,
        max_nodes: int = DEFAULT_MAX_NODES,
        max_file_size: int = DEFAULT_MAX_FILE_SIZE,
        max_total_size: int = DEFAULT_MAX_TOTAL_SIZE,
        stop_on_critical: bool = True,
        *,
        diagnostics: dict | None = None,
        sensitive_checker=None,
        content_resolver=None,
    ):
        self._scanner = command_scanner
        # 脚本内容兜底：本进程读不到沙箱文件时，用会话历史 write_file 的正文。
        # 只在 _read_script 失败后调用，磁盘上的真实文件始终优先。
        self._content_resolver = content_resolver
        # 敏感路径检查（与 command_scanner 并列）。脚本内容里的 `/etc/shadow`、
        # `rm -rf ~/.ssh/id_rsa` 属于“路径本身敏感”，不在危险命令正则里；
        # 不接入会让脚本内联扫描漏掉这些凭据访问（危险命令里的重复裸路径删除后暴露）。
        # 未显式传入时按 scanner 的 profile 自动构造 —— 直接 new RecursiveTracker(...)
        # 的调用方（测试/内部工具）也不能漏这一层。
        if sensitive_checker is None and command_scanner is not None:
            prof = getattr(command_scanner, "_profile", None)
            if prof is not None:
                try:
                    from ..heuristic import SensitivePathChecker
                    sensitive_checker = SensitivePathChecker(prof)
                except Exception:
                    sensitive_checker = None
        self._sensitive_checker = sensitive_checker
        self._stop_on_critical = stop_on_critical
        self._max_depth = max_depth
        self._max_nodes = max_nodes
        self._max_file_size = max_file_size
        self._max_total_size = max_total_size
        self._result = ScriptChainAnalysisResult()
        self._visiting: set[str] = set()   # 当前 DFS 路径（循环检测）
        self._visited: dict[str, set[tuple[bool, tuple[str, ...] | None, Path | None, bool]]] = {}
        self._diagnostics = diagnostics
        self._diagnostic_nodes: list[dict] = []
        self._budget_skips = {"depth": 0, "nodes": 0, "total_bytes": 0}

    def track(
        self, entry_path: str, entry_args: list[str] | None, cwd: str | WorkingDirectory = "", *,
        args_known: bool = True, follow_process_cwd: bool = False,
    ) -> ScriptChainAnalysisResult:
        """从入口脚本开始追踪调用链。"""
        process_cwd = None if cwd is WorkingDirectory.UNKNOWN else Path(cwd or ".").absolute()
        if process_cwd is None and not Path(entry_path).is_absolute():
            return self._result
        resolved = _resolve_path(entry_path, process_cwd or Path("/"))
        self._result.entry_path = resolved
        self._visit_script(
            resolved, depth=0, process_cwd=process_cwd, args=entry_args, args_known=args_known,
            follow_process_cwd=follow_process_cwd,
        )

        # 汇总
        result = self._result
        nodes = result.nodes
        result.has_critical = any(
            n.l1_risk_level == "critical" or n.l2_risk_level == "critical" or n.keyword_risk_level == "critical"
            for n in nodes
        ) or result.has_critical
        result.has_high = any(
            n.l1_risk_level in ("high", "critical") or n.l2_risk_level in ("high", "critical") or n.keyword_risk_level in ("high", "critical")
            for n in nodes
        )
        result.first_hit_node = next(
            (n for n in nodes if n.l1_hit or n.l2_hit or n.is_suspicious), None
        )
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug(
                "脚本递归追踪汇总: nodes=%d deepest_depth=%s total_size_bytes=%d "
                "max_depth_reached=%s max_nodes_reached=%s max_size_reached=%s",
                len(nodes), max((node.depth for node in nodes), default=None), result.total_size,
                result.max_depth_reached, result.max_nodes_reached, result.max_size_reached,
            )
        if self._diagnostics is not None:
            self._diagnostics.update(
                nodes=self._diagnostic_nodes,
                node_count=len(nodes),
                omitted_nodes=len(nodes) - len(self._diagnostic_nodes),
                max_visited_depth=max((node.depth for node in nodes), default=0),
                total_bytes=result.total_size,
                budget_skips=self._budget_skips,
                limits={
                    "depth": self._max_depth,
                    "nodes": self._max_nodes,
                    "file_bytes": self._max_file_size,
                    "total_bytes": self._max_total_size,
                },
            )
        return result

    def _visit_script(
        self,
        path_str: str,
        depth: int,
        process_cwd: Path | None,
        args: list[str] | None,
        *,
        is_import: bool = False,
        args_known: bool = True,
        follow_process_cwd: bool = False,
    ) -> None:
        """递归处理单个脚本节点及其子脚本。"""
        path_str = str(Path(path_str).resolve())

        # 依赖包入口（`./node_modules/.bin/agent-browser`）是已安装工具，
        # 不是 agent 写的脚本：不递归读取其打包文件（实测 23MB），也不因
        # “无法静态分析” fail-closed（2026-12 模拟误报）。包本身的供应链
        # 风险由 L1/L2 的 supply_chain 规则承担。
        if "/node_modules/" in path_str.replace("\\", "/"):
            return

        # 循环检测
        if path_str in self._visiting:
            logger.debug("检测到调用循环，跳过: %s", path_str)
            return
        if not args_known:
            args = None
        invocation = (args_known, tuple(args) if args is not None else None, process_cwd, follow_process_cwd)
        seen = self._visited.get(path_str)
        # 不能因为“是 import”就跳过：同一脚本可能先以带参直接调用扫描过，
        # import 时以无参上下文执行，sys.argv 分支可能完全不同（会漏掉危险分支）。
        if seen is not None and invocation in seen:
            return

        # 预算
        if depth > self._max_depth:
            if self._diagnostics is not None:
                self._budget_skips["depth"] += 1
            if not self._result.max_depth_reached:
                self._result.max_depth_reached = True
                # 长路径保留文件名；控制字符转义后再交给日志器，保持单行。
                log_path = path_str
                if len(log_path) > _MAX_LOG_PATH_CHARS:
                    log_path = "…" + log_path[-(_MAX_LOG_PATH_CHARS - 1):]
                logger.info(
                    "递归深度触达上限: depth=%d max_depth=%d skipped_path=%s",
                    depth, self._max_depth, repr(log_path),
                )
            return
        if len(self._result.nodes) >= self._max_nodes:
            if self._diagnostics is not None:
                self._budget_skips["nodes"] += 1
            if not self._result.max_nodes_reached:
                self._result.max_nodes_reached = True
                logger.info("节点数触达上限: nodes=%d max_nodes=%d", len(self._result.nodes), self._max_nodes)
            return
        if self._result.total_size >= self._max_total_size:
            if self._diagnostics is not None:
                self._budget_skips["total_bytes"] += 1
            if not self._result.max_size_reached:
                self._result.max_size_reached = True
                logger.info(
                    "累计大小触达上限: total_size_bytes=%d max_total_size_bytes=%d",
                    self._result.total_size, self._max_total_size,
                )
            return

        self._visiting.add(path_str)
        self._visited.setdefault(path_str, set()).add(invocation)

        details = None
        if self._diagnostics is not None and len(self._diagnostic_nodes) < DIAGNOSTIC_NODE_LIMIT:
            details = {"depth": depth}
            self._diagnostic_nodes.append(details)

        content, lines, size, error = _read_script(path_str, self._max_file_size)
        content_source = ""
        if error and self._content_resolver is not None:
            # 本进程文件系统读不到（沙箱在另一侧）时，回退到本会话 write_file
            # 的完整正文；大小上限与磁盘读取一致，超限仍按不可分析处理。
            try:
                virtual = self._content_resolver(path_str)
            except Exception:  # noqa: BLE001 — 兜底解析失败不改变原判定
                virtual = None
            if virtual is not None:
                virtual_size = len(virtual.encode("utf-8", "ignore"))
                if virtual_size > self._max_file_size:
                    error = f"脚本文件过大 ({virtual_size} bytes)，跳过读取"
                    content, lines, size = "", 0, virtual_size
                else:
                    content = virtual
                    lines = content.count("\n") + 1 if content else 0
                    size = virtual_size
                    error = ""
                    content_source = "history_write"
        if error:
            # unanalyzable 只在**「文件过大」**时置位 —— 那才是"我们主动不读"的情况，
            # 不能当安全放行（实测：把 rm -rf / 的脚本用注释撑到 2MB 就绕过内容扫描）。
            # 读取失败、文件不存在或目标不是文件，均保留各自的诊断信息。
            _unanalyzable = error.startswith("脚本文件过大")
            node = ScriptNode(script_path=path_str, depth=depth, error=error, file_size=size,
                              line_count=lines, unanalyzable=_unanalyzable,
                              content_source=content_source)
            self._result.nodes.append(node)
            if details is not None:
                details.update(read_status="file_size_limit" if _unanalyzable else "read_error", file_bytes=size)
            self._visiting.discard(path_str)
            return

        self._result.total_size += size
        self._result.total_lines += lines

        # 解析 IR（按语言分派 backend）
        backend = _pick_backend(path_str)
        if type(backend) is ShellBackend:
            ir = backend.parse(content, args, args_known=args_known, diagnostics=details, process_cwd=process_cwd)
        elif not args_known:
            ir = backend.parse(content, None, args_known=False, diagnostics=details)
        elif details is not None and type(backend) in (ShellBackend, PythonBackend):
            ir = backend.parse(content, args, diagnostics=details)
        else:
            ir = backend.parse(content, args)

        node = ScriptNode(
            script_path=path_str,
            raw_content=content,
            preprocessed_content=ir.reachable_content,
            line_count=lines,
            file_size=size,
            depth=depth,
            content_source=content_source,
        )
        self._result.nodes.append(node)
        self._result.total_nodes = len(self._result.nodes)

        if details is not None:
            from ...infra.script_diagnostics import capture_reachable_content

            scan_bytes, scan_sha256 = scan_fingerprint(ir.reachable_content)
            details.update(
                language=ir.language,
                control_flow_resolved=ir.control_flow_resolved,
                file_bytes=size,
                scan_bytes=scan_bytes,
                scan_sha256=scan_sha256,
                child_count=len(ir.calls),
                child_arg_counts=[len(call.args) for call in ir.calls[:DIAGNOSTIC_CHILD_LIMIT]],
                inline_l1_scan=False,
            )
            capture_reachable_content(details, content, ir.reachable_content)

        # Inline L1（内联扫描 reachable_content）
        if self._scanner is not None and ir.reachable_content:
            from ..heuristic import script_language_context
            _tok = script_language_context.set(getattr(ir, "language", "shell"))
            try:
                l1 = self._scanner.scan(ir.reachable_content)
            finally:
                script_language_context.reset(_tok)
            sp = _scan_sensitive_segments(ir.reachable_content, self._sensitive_checker)
            if sp is not None and (
                not l1.hit or _LEVEL_RANK.get(sp.risk_level, 0) > _LEVEL_RANK.get(l1.risk_level, 0)
            ):
                l1 = sp
            if details is not None:
                details.update(inline_l1_scan=True, inline_l1_hit=l1.hit)
            if l1.hit:
                node.l1_hit = True
                node.l1_risk_level = l1.risk_level
                node.l1_risk_type = l1.risk_type
                node.l1_reason = l1.reason
                node.l1_matched_patterns = l1.matched_patterns
                node.l1_ask_reason = getattr(l1, "ask_reason", "")
                logger.info(
                    "脚本 L1 命中: path=%s depth=%d risk=%s reason=%s",
                    path_str, depth, l1.risk_level, l1.reason,
                )
                if l1.risk_level == "critical":
                    self._result.has_critical = True
                    if self._result.first_hit_node is None:
                        self._result.first_hit_node = node
                    if self._stop_on_critical:
                        self._visiting.discard(path_str)
                        return

        # 子脚本调用（IR.calls，含参数）→ 递归
        child_paths: list[str] = []
        for call in ir.calls:
            child_cwd = process_cwd
            path_base = Path(path_str).parent
            if call.launch_cwd is WorkingDirectory.UNKNOWN:
                child_cwd = None
            elif call.launch_cwd is not None:
                directory = Path(call.launch_cwd)
                if directory.is_absolute():
                    child_cwd = directory
                elif process_cwd is not None:
                    child_cwd = process_cwd / directory
            explicit_cwd = call.launch_cwd is not None or follow_process_cwd
            if call.launch_cwd is not None or (follow_process_cwd and not call.is_import):
                if child_cwd is not None:
                    path_base = child_cwd
                elif not Path(call.path).expanduser().is_absolute():
                    continue
            child = _resolve_path(call.path, path_base)
            child_paths.append(child)
            self._visit_script(
                path_str=child,
                depth=depth + 1,
                process_cwd=child_cwd,
                args=call.args,  # 关键：子脚本用自己的调用参数
                is_import=call.is_import,
                args_known=call.args_known,
                follow_process_cwd=explicit_cwd,
            )
            if self._stop_on_critical and self._result.has_critical:
                break
        node.child_paths = child_paths

        self._visiting.discard(path_str)
