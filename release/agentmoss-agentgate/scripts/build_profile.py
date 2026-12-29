#!/usr/bin/env python3
"""按 profiles/<name>.yaml 合成对应版本的交付树。

共享核心只有一份，不同交付版本的差异通过两层表达：

- profiles/*.yaml：发布配置（启用哪些 agent/scenario、包含哪些组件、排除哪些文件、
  叠加哪些 overlay、交付形态）；
- overlays/<name>/：需要叠加到该版本的差异内容（例如客户 bank 策略与客户专属测试）。

用法（在 openEuler 发行源码仓或主仓根目录执行）：

    # openEuler 发行源码仓：发布资产与客户 overlay 统一收拢在 release/agentmoss-agentgate/ 下
    python3 release/agentmoss-agentgate/scripts/build_profile.py --repo ~/gitcode/AgentSecurity \
        --profile customer-01-agent-server \
        --output /tmp/agentmoss-staging

    # 主仓：路径去掉 release/agentmoss-agentgate/ 前缀
    python3 scripts/build_profile.py --repo . --profile host-xiaoo --output /tmp/agentmoss-staging

输出目录结构：

    <output>/
      AgentMoss/...          # 精确到交付树
      AgentGate/...          # profile 声明包含 AgentGate 时才生成
      profile.json           # 本次构建使用的 profile 摘要

脚本只读源仓，不修改源仓工作区；输出目录必须为空或不存在。
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import shutil
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("需要 pyyaml：pip install pyyaml")

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
    "venv",
    "node_modules",
    "build",
    "dist",
    "out",
}
SKIP_FILES = {".DS_Store", ".coverage"}
SKIP_SUFFIXES = (".pyc", ".pyo")

# 主仓根目录 -> 交付树：只复制这些顶层条目（docs 单独取 docs/delivery）
BASELINE_DELIVERY_ENTRIES = [
    "agent_moss",
    "config",
    "tests",
    "integrations",
    "perf-kit",
    "pyproject.toml",
    "MANIFEST.in",
    "LICENSE",
    "README.md",
    "requirements.txt",
    "pytest.ini",
    ".gitignore",
]
BASELINE_DELIVERY_SCRIPTS = [
    "agent_moss.service",
    "benchmark_cases.py",
    "benchmark_corpus.py",
    "e2e_rules_dir_venv.py",
    "gen_parity_corpus.py",
    "gen_rules_template.py",
    "install.sh",
    "migrate_token_stats.sh",
    "perf_doctor.py",
    "audit_deps.sh",
    "bench_analyze.py",
    "diagnose.sh",
    "soak_test.py",
]


def glob_re(pattern: str) -> re.Pattern[str]:
    """支持 ** / * / ? 的仓库相对路径匹配（与 sync_scenario.py 口径一致）。"""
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


def should_skip(rel: str) -> bool:
    parts = rel.split("/")
    if any(part in SKIP_DIRS for part in parts):
        return True
    name = parts[-1]
    if name in SKIP_FILES or name.endswith(SKIP_SUFFIXES):
        return True
    return False


def copy_tree(src: Path, dst: Path) -> int:
    count = 0
    for path in sorted(src.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(src).as_posix()
        if should_skip(rel):
            continue
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
        count += 1
    return count


def find_layout(repo: Path) -> tuple[Path, Path | None, str]:
    """返回 (agent_moss 源根, agent_gate 源根, layout 名称)。"""
    if (repo / "AgentMoss" / "agent_moss").is_dir():
        gate = repo / "AgentGate" if (repo / "AgentGate" / "agent_gate").is_dir() else None
        return repo / "AgentMoss", gate, "scene"
    if (repo / "agent_moss").is_dir():
        gate = None
        if (repo / "AgentGate" / "agent_gate").is_dir():
            gate = repo / "AgentGate"
        elif (repo / "agent_gate").is_dir():
            gate = repo
        return repo, gate, "baseline"
    raise SystemExit(f"未识别的仓库布局：{repo}")


def copy_agent_moss(source_root: Path, layout: str, dst: Path) -> int:
    dst.mkdir(parents=True, exist_ok=True)
    if layout == "scene":
        return copy_tree(source_root, dst)
    total = 0
    for name in BASELINE_DELIVERY_ENTRIES:
        src = source_root / name
        if not src.exists():
            continue
        if src.is_file():
            shutil.copy2(src, dst / name)
            total += 1
        else:
            total += copy_tree(src, dst / name)
    delivery_docs = source_root / "docs" / "delivery"
    if delivery_docs.is_dir():
        total += copy_tree(delivery_docs, dst / "docs")
    scripts_src = source_root / "scripts"
    for name in BASELINE_DELIVERY_SCRIPTS:
        p = scripts_src / name
        if p.is_file():
            (dst / "scripts").mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dst / "scripts" / name)
            total += 1
    return total


def apply_excludes(root: Path, patterns: list[str]) -> int:
    regexes = [glob_re(p) for p in patterns]
    removed = 0
    # 先收集文件，避免边遍历边删导致跳过条目
    for path in sorted(root.rglob("*"), reverse=True):
        rel = path.relative_to(root).as_posix()
        if any(rx.match(rel) for rx in regexes):
            if path.is_file() or path.is_symlink():
                path.unlink()
                removed += 1
            elif path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
    # 清理排除后留下的空目录，避免交付树残留空壳目录
    for path in sorted(root.rglob("*"), reverse=True):
        if path.is_dir() and not any(path.iterdir()):
            path.rmdir()
    return removed


def apply_overlay(overlay_dir: Path, dst: Path) -> int:
    if not overlay_dir.is_dir():
        raise SystemExit(f"overlay 不存在：{overlay_dir}")
    copied = 0
    for path in sorted(overlay_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(overlay_dir).as_posix()
        if should_skip(rel):
            continue
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
        copied += 1
    return copied


def load_profile(repo: Path, name_or_path: str) -> tuple[dict, str]:
    candidate = Path(name_or_path)
    if candidate.is_file():
        path = candidate
    else:
        candidates = [
            repo / "profiles" / f"{name_or_path}.yaml",
            repo / "release" / "agentmoss-agentgate" / "profiles" / f"{name_or_path}.yaml",
            repo / "profiles" / name_or_path,
            repo / "release" / "agentmoss-agentgate" / "profiles" / name_or_path,
        ]
        path = next((c for c in candidates if c.is_file()), candidates[0])
    if not path.is_file():
        raise SystemExit(f"找不到 profile：{name_or_path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not data.get("name"):
        data["name"] = path.stem
    return data, path.resolve().as_posix()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="按 profile 合成交付树")
    ap.add_argument("--repo", default=".", help="仓库根目录（基线或 openEuler 仓）")
    ap.add_argument("--profile", required=True, help="profile 名称或 YAML 路径")
    ap.add_argument("--output", required=True, help="输出目录（必须为空或不存在）")
    ap.add_argument(
        "--overlay-root",
        default=None,
        help="overlay 根目录（默认自动识别：openEuler 为 release/agentmoss-agentgate/overlays，主仓为 overlays）",
    )
    args = ap.parse_args(argv)

    repo = Path(args.repo).expanduser().resolve()
    output = Path(args.output).expanduser().resolve()
    if output.exists() and any(output.iterdir()):
        raise SystemExit(f"输出目录必须为空：{output}")
    output.mkdir(parents=True, exist_ok=True)

    profile, profile_path = load_profile(repo, args.profile)
    source_root, gate_root, layout = find_layout(repo)
    if args.overlay_root:
        overlay_root = Path(args.overlay_root).expanduser().resolve()
    else:
        # openEuler 发行源码仓：overlay 与模板收拢在 release/agentmoss-agentgate/overlays/；
        # 主仓：overlay 在根目录 overlays/。
        for candidate in (repo / "release" / "agentmoss-agentgate" / "overlays", repo / "overlays"):
            if candidate.is_dir():
                overlay_root = candidate
                break
        else:
            overlay_root = repo / "overlays"

    moss_cfg = profile.get("agent_moss") or {}
    gate_cfg = profile.get("agent_gate") or {}

    stats: dict[str, int] = {}
    staged_moss = output / "AgentMoss"
    stats["agent_moss_files"] = copy_agent_moss(source_root, layout, staged_moss)
    stats["excluded_files"] = apply_excludes(staged_moss, list(moss_cfg.get("excludes") or []))

    overlay_count = 0
    for name in moss_cfg.get("overlays") or []:
        overlay_count += apply_overlay(overlay_root / name, staged_moss)
    stats["overlay_files"] = overlay_count

    scope = profile.get("edition_scope") or {}
    scope_data = {
        "agents": list(scope.get("agents") or []),
        "scenarios": list(scope.get("scenarios") or []),
    }
    scope_path = staged_moss / "agent_moss" / "edition_scope.json"
    scope_path.parent.mkdir(parents=True, exist_ok=True)
    scope_path.write_text(
        json.dumps(scope_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    if gate_cfg.get("include"):
        if gate_root is None:
            raise SystemExit("profile 要求包含 AgentGate，但仓库中未找到 AgentGate/")
        staged_gate = output / "AgentGate"
        stats["agent_gate_files"] = copy_tree(gate_root, staged_gate)
        gate_meta = staged_gate / ".sync-meta.json"
        if gate_meta.exists():
            gate_meta.unlink()

    meta = {
        "profile": profile.get("name"),
        "profile_path": profile_path,
        "edition_scope": scope_data,
        "agent_gate": bool(gate_cfg.get("include")),
        "packaging": profile.get("packaging") or {},
        "stats": stats,
    }
    (output / "profile.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"profile={profile.get('name')} layout={layout} output={output}")
    print(
        "AgentMoss: {agent_moss_files} 文件，排除 {excluded_files}，overlay {overlay_files}".format(
            **stats
        )
        + (f"；AgentGate: {stats.get('agent_gate_files')} 文件" if gate_cfg.get("include") else "")
    )
    print(f"edition_scope: {scope_data}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
