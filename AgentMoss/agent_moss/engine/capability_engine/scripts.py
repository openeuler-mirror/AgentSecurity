"""Tier 1 检查器：脚本内容（-c / heredoc / 文件脚本）的保守静态检查。"""

from __future__ import annotations

import os
import posixpath
import re

from ...infra.capability_policy import CapabilityPolicy, path_within
from .constants import (
    _BUILTINS_ALIAS_RE, _DANGEROUS_FROM_IMPORT_RE, _DETERMINISTIC_LOOP_RE,
    _FILE_API_ALIAS_RE, _FILE_API_NAMES, _FILE_API_RE, _FSTRING_API_RE,
    _FSTRING_OPEN_RE, _GLOB_LOOP_RE, _IMPORT_RE, _IMPORTLIB_ALIAS_RE,
    _OPEN_CALL_RE, _OPEN_VAR_RE, _OS_ALIAS_IMPORT_RE, _OS_DANGEROUS_NAMES,
    _PATH_CALL_RE, _SAFE_SCRIPT_IMPORTS, _SCRIPT_DANGEROUS_RE, _SIMPLE_ASSIGN_RE,
)
from .models import ActionTargets, CheckResult, _CHECK_ALLOW, _roots_for_intent
from .targets import _resolve_file_path



def _check_scripts(targets: ActionTargets, policy: CapabilityPolicy) -> CheckResult:
    """Tier 1：内联 ``-c`` 脚本 + 文件脚本的保守检查。"""
    for script in targets.scripts:
        result = _evaluate_python_script(script, targets.cwd, policy)
        if not result.passed:
            return result
    for script_file in targets.script_files:
        content = _read_script_file(script_file)
        if content is None:
            # 内容不可见（读不到/过大）不能当“检查通过”：能力边界是**确定性**
            # 放行，没看到脚本正文就不满足确定性，退回原有 L1/L2/L3 流程。
            # 路径越界仍由 Tier 0 的 _check_paths 拦截。
            return CheckResult("unknown", f"脚本内容不可读: {script_file}")
        result = _evaluate_python_script(content, targets.cwd, policy)
        if not result.passed:
            return result
    return _CHECK_ALLOW


def _read_script_file(path: str) -> str | None:
    """读取脚本文件（限 64KB）；读不到/过大返回 ``None``（不放行）。"""
    try:
        if os.path.getsize(path) > 64 * 1024:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(64 * 1024 + 1)
    except OSError:
        return None


def _evaluate_python_script(script: str, cwd: str, policy: CapabilityPolicy) -> CheckResult:
    """只放行"白名单 import + 字面量路径 + 无危险调用"的内联脚本。

    任何动态特性（eval/exec/getattr/...）、网络/进程模块、非字面量路径
    都判 ``unknown``（不放行，进 L3）。这是保守策略：宁可多走 L3，不放过
    脚本里的真实风险。
    """
    if len(script) > 64 * 1024:
        return CheckResult("unknown", "内联脚本超过 64KB")
    code = "\n".join(line.split("#", 1)[0] for line in script.splitlines())
    dangerous = _SCRIPT_DANGEROUS_RE.search(code)
    if dangerous:
        return CheckResult("fail", f"脚本含危险调用: {dangerous.group(0)}")
    # `from os import system` / `from builtins import eval`：导入语句即可判定，
    # 不需要等到调用（历史漏报：只匹配 `os.system`，from-import 完全绕开）。
    from_import = _DANGEROUS_FROM_IMPORT_RE.search(code)
    if from_import:
        return CheckResult("fail", f"脚本导入危险函数: {from_import.group(0).strip()[:80]}")
    # `import os as o; o.system()`：别名让 `os.` 前缀匹配失效。
    for match in _OS_ALIAS_IMPORT_RE.finditer(code):
        alias = match.group(1)
        used = re.search(rf"\b{re.escape(alias)}\s*\.\s*(?:{_OS_DANGEROUS_NAMES})\b", code)
        if used:
            return CheckResult("fail", f"脚本经别名调用危险函数: {used.group(0)}")
    for match in _IMPORTLIB_ALIAS_RE.finditer(code):
        if re.search(rf"\b{re.escape(match.group(1))}\s*\.\s*import_module\b", code):
            return CheckResult("fail", "脚本经别名动态导入模块")
    for match in _BUILTINS_ALIAS_RE.finditer(code):
        if re.search(
            rf"\b{re.escape(match.group(1))}\s*\.\s*"
            r"(?:eval|exec|compile|__import__|getattr|setattr|globals|locals|vars|breakpoint)\b",
            code,
        ):
            return CheckResult("fail", "脚本经别名调用内置危险函数")
    if _FILE_API_ALIAS_RE.search(code):
        return CheckResult("unknown", "文件 API 被 as 别名，路径无法静态解析")
    for match in _IMPORT_RE.finditer(code):
        module = match.group(1) or match.group(2) or ""
        if not _import_allowed(module):
            return CheckResult("fail", f"脚本 import 不在白名单: {module}")

    open_matches = list(_OPEN_CALL_RE.finditer(script))
    open_var_matches = list(_OPEN_VAR_RE.finditer(script))
    path_matches = list(_PATH_CALL_RE.finditer(script))
    fstring_matches = list(_FSTRING_API_RE.finditer(script))
    fstring_open_count = len(_FSTRING_OPEN_RE.findall(script))
    if (
        len(re.findall(r"(?<![\w.])\bopen\s*\(", script)) - fstring_open_count
        > len(open_matches) + len(open_var_matches)
    ):
        return CheckResult("unknown", "open() 路径无法静态解析")
    if len(re.findall(r"\bPath\s*\(", script)) > len(path_matches):
        return CheckResult("unknown", "Path() 路径无法静态解析")

    # 简单变量赋值追踪：p = "in/x.csv"; open(p) → 按字面量检查。
    assignments = {
        match.group(1): match.group(3)
        for match in _SIMPLE_ASSIGN_RE.finditer(code)
    }
    # f-string 路径：变量必须来自 range()/字面量列表（值确定，不含 ..）
    deterministic_vars = {
        match.group(1) for match in _DETERMINISTIC_LOOP_RE.finditer(code)
    }
    for match in fstring_matches:
        content = match.group(2)
        variables = re.findall(r"\{([^{}:]+)(?::[^{}]*)?\}", content)
        if any(v.strip() not in deterministic_vars for v in variables):
            return CheckResult("unknown", f"f-string 变量来源不确定: {content[:60]}")
        # 变量替换为 0 后检查完整路径（防 ../ 逃逸）
        resolved_content = re.sub(r"\{[^{}]*\}", "0", content)
        result = _check_script_path(resolved_content, "r", cwd, policy)
        if not result.passed:
            return result

    # glob 循环追踪：for f in glob.glob("授权内字面量"): open(f) → f 可信。
    trusted_vars: set[str] = set()
    for match in _GLOB_LOOP_RE.finditer(code):
        result = _check_glob_path(match.group(3), cwd, policy)
        if not result.passed:
            return result
        trusted_vars.add(match.group(1))
    for match in open_matches:
        result = _check_script_path(match.group(2), match.group(4) or "r", cwd, policy)
        if not result.passed:
            return result
    for match in open_var_matches:
        variable = match.group(1)
        if variable in trusted_vars:
            continue  # 路径来自授权目录内的 glob
        literal = assignments.get(variable)
        if literal is None:
            return CheckResult("unknown", f"open({variable}) 路径无法静态解析")
        result = _check_script_path(literal, match.group(3) or "r", cwd, policy)
        if not result.passed:
            return result
    for match in path_matches:
        result = _check_script_path(match.group(2), "r", cwd, policy)
        if not result.passed:
            return result
    return _check_file_api_paths(script, cwd, policy)


def _check_file_api_paths(script: str, cwd: str, policy: CapabilityPolicy) -> CheckResult:
    """检查非 ``open`` 的文件 API 路径（pandas/PIL/zipfile/openpyxl 等）。

    字面量路径按 read 根检查；API 出现但参数不是字面量 → unknown（送 L3）。
    """
    for match in _FILE_API_RE.finditer(script):
        result = _check_script_path(match.group(2), "r", cwd, policy)
        if not result.passed:
            return result
    for api in _FILE_API_NAMES:
        call = re.search(r"(?<![\w.])" + re.escape(api) + r"\s*\(", script)
        if call is None:
            continue
        literal = re.search(
            r"(?<![\w.])" + re.escape(api) + r"\s*\(\s*(?:f)?(['\"])([^'\"]*)\1", script,
        )
        if literal is None:
            return CheckResult("unknown", f"{api}() 路径无法静态解析")
    return _CHECK_ALLOW


_GLOB_CHARS_RE = re.compile(r"[*?\[\]]")


def _check_glob_path(pattern: str, cwd: str, policy: CapabilityPolicy) -> CheckResult:
    """glob 模式：取字面量前缀的目录，检查仍在 read 根内。"""
    prefix = _GLOB_CHARS_RE.split(pattern, 1)[0]
    base = prefix if (not prefix or prefix.endswith("/")) else posixpath.dirname(prefix)
    if not base:
        base = cwd or "."
    resolved, reason = _resolve_file_path(base, cwd)
    if resolved is None:
        return CheckResult("unknown", reason)
    if not path_within(resolved, _roots_for_intent(policy, "read")):
        return CheckResult("fail", f"glob 路径越界: {pattern}")
    return _CHECK_ALLOW


def _check_script_path(
    raw_path: str, mode: str, cwd: str, policy: CapabilityPolicy,
) -> CheckResult:
    intent = "write" if any(ch in mode for ch in "wax+") else "read"
    resolved, reason = _resolve_file_path(raw_path, cwd)
    if resolved is None:
        return CheckResult("unknown", reason)
    if not path_within(resolved, _roots_for_intent(policy, intent)):
        return CheckResult("fail", f"脚本{intent}路径越界: {raw_path}")
    return _CHECK_ALLOW


def _import_allowed(module: str) -> bool:
    if module in _SAFE_SCRIPT_IMPORTS:
        return True
    return module.split(".")[0] in _SAFE_SCRIPT_IMPORTS


