#!/usr/bin/env python3
"""在目标版本上冻结用例的预期判定（expected.json）。

用法：
    python3 freeze_expected.py
    python3 freeze_expected.py --cases cases/perf_cases_core.jsonl
    python3 freeze_expected.py --scenario bank --data-dir /tmp/perf-kit-data

为什么要冻结：perf-kit 的用例来自不同版本（parity 语料、客户报告、合成量级），
各版本的修复会改变少数判定。先在**目标安装版本**上跑一遍，把当前判定冻结成
基线；C86/鲲鹏两边都用这份基线，谁漂了谁报错。换版本时重跑本脚本即可。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT_CASES = [
    ROOT / "cases" / "perf_cases_core.jsonl",
    ROOT / "cases" / "perf_cases_scale.jsonl",
    ROOT / "cases" / "perf_cases_regression.jsonl",
]

os.environ["AGENT_MOSS_DISABLE_LLM"] = "1"


def _load(paths: list[str]) -> list[dict]:
    rows: list[dict] = []
    for p in paths:
        with open(p, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", nargs="*", default=[str(p) for p in DEFAULT_CASES])
    ap.add_argument("--scenario", default="bank,cloud",
                    help="部署级场景（写入 AGENT_MOSS_SCENARIO，与 HTTP 服务一致）")
    ap.add_argument("--data-dir", default="", help="隔离的 AGENT_MOSS_DATA_DIR（默认临时目录）")
    ap.add_argument("--out", default=str(ROOT / "cases" / "expected.json"))
    args = ap.parse_args()

    if not args.data_dir:
        args.data_dir = tempfile.mkdtemp(prefix="perf-kit-data-")
    os.environ.setdefault("AGENT_MOSS_DATA_DIR", args.data_dir)
    os.environ["AGENT_MOSS_SCENARIO"] = args.scenario

    from agent_moss.engine.analyzer import analyze
    from agent_moss.profiles import get_profile

    profile = get_profile("linux")
    rows = _load(args.cases)
    expected: dict[str, dict] = {}
    mismatches = []
    for i, c in enumerate(rows):
        cid = c.get("id") or f"case-{i}"
        res = analyze(
            session_id=f"perf-{cid}",
            prompt_session=str(c.get("prompt_session") or ""),
            action_history=list(c.get("action_history") or []),
            a_next={"action_type": c.get("action_type") or "bash",
                    "action_detail": c.get("action_detail") or ""},
            reason=str(c.get("reason") or ""),
            profile=profile,
            cwd=str(c.get("cwd") or ""),
            scenario_id=str(c.get("scenario_id") or ""),
            agent_id=str(c.get("agent_id") or ""),
        )
        decision = str(res.get("decision") or "")
        expected[cid] = {
            "decision": decision,
            "risk_type": res.get("risk_type") or "",
            "risk_level": res.get("risk_level") or "",
            "violated_layers": res.get("violated_layers") or [],
            "reason": (res.get("reason") or "")[:200],
        }
        src = c.get("source_expected")
        if src and src != decision:
            mismatches.append((cid, src, decision))

    Path(args.out).write_text(json.dumps(expected, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"frozen {len(expected)} cases -> {args.out}")
    if mismatches:
        print(f"source_expected 与当前版本不一致 {len(mismatches)} 条（已按当前版本冻结）：")
        for cid, src, got in mismatches[:30]:
            print(f"  {cid}: source={src} -> current={got}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
