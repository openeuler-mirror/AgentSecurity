#!/usr/bin/env python3
"""校验交付线 profile 矩阵：配置结构、构建、裁剪、overlay 与文档同步。

默认在 openEuler 发行源码仓根目录执行：

    python3 release/agentmoss-agentgate/scripts/validate_delivery_matrix.py --repo .

overlay 默认从 release/agentmoss-agentgate/overlays 读取（主仓布局回退到 overlays）；
所有 customer-NN 交付线的 profile 与 overlay 都在仓内，默认即全量构建校验。
如临时指定其他 overlay 根目录，可用 --overlay-root；--require-overlays 强制当前根目录必须包含所有 overlay。
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("需要 pyyaml：pip install pyyaml")

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "node_modules", "build", "dist", "venv", ".venv"}


def _glob_re(pattern: str) -> re.Pattern[str]:
    """与 build_profile.py 的 glob 语义保持一致。"""
    out: list[str] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "*":
            if i + 1 < len(pattern) and pattern[i + 1] == "*":
                out.append(".*")
                i += 2
                if i < len(pattern) and pattern[i] == "/":
                    out.append("/")
                    i += 1
                continue
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(ch))
        i += 1
    return re.compile("^" + "".join(out) + "$")


def _is_skipped(path: Path) -> bool:
    if any(part in SKIP_DIRS for part in path.parts):
        return True
    return path.name in {".DS_Store", ".coverage"} or path.suffix in {".pyc", ".pyo"}


def _find_repo() -> Path:
    candidates = [Path.cwd(), Path(__file__).resolve()]
    here = Path(__file__).resolve()
    for p in [here.parents[3] if len(here.parents) > 3 else None,
              here.parents[1] if len(here.parents) > 1 else None]:
        if p is not None:
            candidates.append(p)
    for c in candidates:
        if ((c / "AgentMoss").is_dir() or (c / "agent_moss").is_dir()) and (
            (c / "release" / "agentmoss-agentgate" / "profiles").is_dir() or (c / "profiles").is_dir()
        ):
            return c
    return Path.cwd()


def _find_profiles_dir(repo: Path) -> Path:
    for p in (repo / "release" / "agentmoss-agentgate" / "profiles", repo / "profiles"):
        if p.is_dir():
            return p
    raise SystemExit(f"找不到 profiles 目录：{repo}")


def _find_build_script(repo: Path) -> Path:
    for p in (repo / "release" / "agentmoss-agentgate" / "scripts" / "build_profile.py", repo / "scripts" / "build_profile.py"):
        if p.is_file():
            return p
    raise SystemExit(f"找不到 build_profile.py：{repo}")


def _find_docs(profiles_dir: Path, repo: Path) -> list[Path]:
    out: list[Path] = []
    for p in (profiles_dir / "README.md", profiles_dir.parent / "docs" / "development" / "RELEASE_PROFILES.md",
              repo / "docs" / "development" / "RELEASE_PROFILES.md"):
        if p.is_file() and p not in out:
            out.append(p)
    return out


def validate_profile_schema(name: str, data: dict, errors: list[str]) -> None:
    if not isinstance(data, dict):
        errors.append(f"{name}: YAML 必须是对象")
        return
    if data.get("name") != name:
        errors.append(f"{name}: name 字段={data.get('name')!r} 与文件名不一致")
    scope = data.get("edition_scope")
    if not isinstance(scope, dict):
        errors.append(f"{name}: 缺少 edition_scope")
    else:
        for key in ("agents", "scenarios"):
            if not isinstance(scope.get(key), list):
                errors.append(f"{name}: edition_scope.{key} 必须为 list")
    am = data.get("agent_moss")
    if not isinstance(am, dict):
        errors.append(f"{name}: 缺少 agent_moss")
    else:
        for key in ("excludes", "overlays"):
            if not isinstance(am.get(key), list):
                errors.append(f"{name}: agent_moss.{key} 必须为 list")
    ag = data.get("agent_gate")
    if not isinstance(ag, dict) or not isinstance(ag.get("include"), bool):
        errors.append(f"{name}: agent_gate.include 必须为 bool")
    if not isinstance((data.get("packaging") or {}).get("profile"), str):
        errors.append(f"{name}: packaging.profile 必须为字符串")


def validate_profile(
    repo: Path, profiles_dir: Path, build_script: Path, profile_path: Path,
    overlay_root: Path | None, require_overlays: bool, docs: list[Path],
) -> tuple[bool, str]:
    """返回 (ok, status)；错误写入返回值供 main 汇总。"""
    name = profile_path.stem
    try:
        data = yaml.safe_load(profile_path.read_text(encoding="utf-8")) or {}
    except Exception as e:  # noqa: BLE001
        return False, f"{name}: YAML 解析失败：{e}"
    errors: list[str] = []
    validate_profile_schema(name, data, errors)
    if errors:
        return False, "; ".join(errors)

    scope = data["edition_scope"]
    am = data["agent_moss"]
    ag = data["agent_gate"]
    overlays = list(am.get("overlays") or [])

    # 1) 文档同步检查：每个正式 profile 至少出现在 profiles/README.md 与发布说明中
    for doc in docs:
        text = doc.read_text(encoding="utf-8", errors="ignore")
        if name not in text:
            errors.append(f"{doc.name} 未记录 profile {name}")

    # 2) 业务场景/Agent ID 存在性（核心或客户 overlay 任一存在即可）
    for kind, ids in (("agents", scope.get("agents", [])), ("scenarios", scope.get("scenarios", []))):
        core_root = repo / "AgentMoss" / "agent_moss" if (repo / "AgentMoss" / "agent_moss").is_dir() else repo / "agent_moss"
        base = core_root / kind
        for ident in ids:
            in_core = (base / ident).exists()
            in_overlay = bool(overlay_root and any(
                (overlay_root / ov / "agent_moss" / kind / ident).exists() for ov in overlays
            ))
            if not in_core and not in_overlay:
                errors.append(f"edition_scope.{kind} 引用了不存在的 {ident}")

    # 3) overlay 目录是否存在
    missing_overlay = False
    if overlays:
        if overlay_root is None:
            missing_overlay = True
        else:
            for ov in overlays:
                if not (overlay_root / ov).is_dir():
                    missing_overlay = True
                    errors.append(f"缺少 overlay 目录：{overlay_root / ov}（profile {name}）")

    if errors:
        return False, "; ".join(errors)

    if overlays and missing_overlay:
        if require_overlays:
            return False, f"{name}: overlay 缺失（--require-overlays）"
        return True, f"SKIP（overlay 不存在：{', '.join(overlays)}；仅校验 schema/文档）"

    # 主仓单仓没有 AgentGate/ 时（AgentGate 为独立主仓），仅校验 schema/文档；
    # AgentGate 组合构建在 openEuler 发行源码仓或双组件组合工作区执行。
    if ag.get("include") and not (
        (repo / "AgentGate" / "agent_gate").is_dir() or (repo / "agent_gate").is_dir()
    ):
        return True, "SKIP（当前仓库未包含 AgentGate 组件；仅校验 schema/文档）"

    # 4) 实际构建到临时目录，校验 edition_scope、AgentGate、裁剪与 overlay 应用
    with tempfile.TemporaryDirectory(prefix=f"am-validate-{name}-") as td:
        out = Path(td) / "stage"
        cmd = [sys.executable, str(build_script), "--repo", str(repo), "--profile", str(profile_path), "--output", str(out)]
        if overlay_root is not None:
            cmd += ["--overlay-root", str(overlay_root)]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            return False, f"{name}: 构建失败：{(proc.stderr or proc.stdout).strip()[-800:]}"

        scope_file = out / "AgentMoss" / "agent_moss" / "edition_scope.json"
        if not scope_file.is_file():
            return False, f"{name}: 构建产物缺少 edition_scope.json"
        got_scope = json.loads(scope_file.read_text(encoding="utf-8"))
        if got_scope != {"agents": scope.get("agents", []), "scenarios": scope.get("scenarios", [])}:
            return False, f"{name}: edition_scope.json 与 profile 不一致：{got_scope}"

        has_gate = (out / "AgentGate").is_dir()
        if has_gate != ag.get("include"):
            return False, f"{name}: AgentGate 产出={has_gate} 与 profile agent_gate.include={ag.get('include')} 不一致"

        # 4a) excludes 全覆盖检查
        regexes = [(pat, _glob_re(pat)) for pat in am.get("excludes", [])]
        for rel in [p.relative_to(out / "AgentMoss").as_posix() for p in (out / "AgentMoss").rglob("*") if p.is_file()]:
            for pat, rx in regexes:
                if rx.match(rel):
                    return False, f"{name}: excludes 未生效：{rel} 命中模式 {pat}"

        # 4b) overlay 文件已应用检查（逐个 overlay 文件比对交付树）
        for ov in overlays:
            ov_dir = overlay_root / ov  # type: ignore[operator]
            for src in ov_dir.rglob("*"):
                if not src.is_file():
                    continue
                rel = src.relative_to(ov_dir)
                if _is_skipped(rel):
                    continue
                dst = out / "AgentMoss" / rel
                if not dst.is_file():
                    return False, f"{name}: overlay 文件未进入交付树：{rel}"

        # 4c) 产物基础检查
        if not (out / "AgentMoss" / "agent_moss").is_dir():
            return False, f"{name}: 缺少 AgentMoss/agent_moss 目录"
        if ag.get("include") and not (out / "AgentGate" / "agent_gate").is_dir():
            return False, f"{name}: 缺少 AgentGate/agent_gate 目录"
        return True, f"PASS（scope={got_scope}, AgentGate={has_gate}, overlays={overlays}）"


def main() -> int:
    ap = argparse.ArgumentParser(description="校验交付线 profile 矩阵")
    ap.add_argument("--repo", default=None)
    ap.add_argument("--profiles-dir", default=None)
    ap.add_argument("--overlay-root", default=os.environ.get("AGENTMOSS_OVERLAY_ROOT") or None)
    ap.add_argument("--require-overlays", action="store_true", help="overlay 缺失时失败（内部 CI/出包校验）")
    args = ap.parse_args()

    repo = Path(args.repo).resolve() if args.repo else _find_repo().resolve()
    profiles_dir = Path(args.profiles_dir).resolve() if args.profiles_dir else _find_profiles_dir(repo)
    build_script = _find_build_script(repo)
    if args.overlay_root:
        overlay_root = Path(args.overlay_root).resolve()
    else:
        overlay_root = next((p for p in (
            repo / "release" / "agentmoss-agentgate" / "overlays",
            repo / "overlays",
        ) if p.is_dir()), None)
    docs = _find_docs(profiles_dir, repo)

    profile_files = sorted(p for p in profiles_dir.glob("*.yaml") if p.is_file() and not p.name.startswith("_"))
    if not profile_files:
        print(f"FAIL: 未找到 profile YAML（{profiles_dir}）", file=sys.stderr)
        return 1
    failures: list[str] = []
    lines: list[str] = []
    for p in profile_files:
        ok, status = validate_profile(repo, profiles_dir, build_script, p, overlay_root, args.require_overlays, docs)
        lines.append(f"[{'OK' if ok else 'FAIL'}] {p.stem}: {status}")
        if not ok:
            failures.append(f"{p.stem}: {status}")
    print("\n".join(lines))
    if failures:
        print(f"\n交付线矩阵校验失败 {len(failures)} 项：", file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        return 1
    print(f"\n交付线矩阵校验通过：{len(profile_files)} 个 profile（overlay_root={overlay_root or '无'}）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
