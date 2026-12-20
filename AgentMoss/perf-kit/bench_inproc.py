#!/usr/bin/env python3
"""纯引擎 L1+L2 压测：不经过 HTTP / AgentGate，直接调 analyze。

用途：
- 对比 C86 / 鲲鹏的**引擎本身**成本（排除 Web 框架、网络、Gate 噪声）；
- 按 core / scale / regression 分套件看 p50/p95/p99；
- 同时校验判定与 expected.json 一致（功能不漂移）。

用法：
    python3 bench_inproc.py
    python3 bench_inproc.py --repeat 5 --limit 100
    python3 bench_inproc.py --cases cases/perf_cases_scale.jsonl --json-out results/inproc.json

注意：默认 AGENT_MOSS_DISABLE_LLM=1（只测 L1+L2）；默认用临时数据目录隔离
runtime config；要看客户实际 runtime 配置时传 --data-dir 指向客户数据目录。
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT_CASES = [
    ROOT / "cases" / "perf_cases_core.jsonl",
    ROOT / "cases" / "perf_cases_scale.jsonl",
    ROOT / "cases" / "perf_cases_regression.jsonl",
]


def _load(paths: list[str]) -> list[dict]:
    rows: list[dict] = []
    for p in paths:
        with open(p, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
    return rows


def _pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    xs = sorted(vals)
    i = min(len(xs) - 1, max(0, int(len(xs) * p) - 1))
    return xs[i]


def _summarize(records: list[dict], key: str) -> list[dict]:
    groups: dict[str, list[float]] = defaultdict(list)
    for r in records:
        groups[str(r.get(key) or "")].append(float(r["latency_ms"]))
    out = []
    for k in sorted(groups):
        vals = groups[k]
        out.append({
            "group": k,
            "n": len(vals),
            "p50_ms": round(_pct(vals, 0.50), 2),
            "p95_ms": round(_pct(vals, 0.95), 2),
            "p99_ms": round(_pct(vals, 0.99), 2),
            "max_ms": round(max(vals), 2),
        })
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", nargs="*", default=[str(p) for p in DEFAULT_CASES])
    ap.add_argument("--expected", default=str(ROOT / "cases" / "expected.json"))
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--warmup", type=int, default=1)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--scenario", default="bank,cloud",
                    help="部署级场景（AGENT_MOSS_SCENARIO），须与 HTTP 服务一致")
    ap.add_argument("--data-dir", default="")
    ap.add_argument("--json-out", default="")
    ap.add_argument("--no-verify", action="store_true")
    args = ap.parse_args()

    os.environ["AGENT_MOSS_DISABLE_LLM"] = "1"
    if not args.data_dir:
        args.data_dir = tempfile.mkdtemp(prefix="perf-kit-data-")
    os.environ.setdefault("AGENT_MOSS_DATA_DIR", args.data_dir)
    os.environ["AGENT_MOSS_SCENARIO"] = args.scenario

    import agent_moss
    from agent_moss.engine.analyzer import analyze
    from agent_moss.profiles import get_profile

    profile = get_profile("linux")
    cases = _load(args.cases)
    if args.limit:
        cases = cases[: args.limit]
    expected = {}
    if os.path.exists(args.expected):
        expected = json.loads(Path(args.expected).read_text(encoding="utf-8"))

    print(f"cases={len(cases)} repeat={args.repeat} warmup={args.warmup} "
          f"agent_moss={getattr(agent_moss, '__version__', '?')} python={platform.python_version()}")
    print(f"data_dir={args.data_dir} scenario={args.scenario} llm=disabled")

    counter = {"n": 0}

    def run_one(c: dict) -> tuple[str, str, float]:
        counter["n"] += 1
        t0 = time.perf_counter()
        res = analyze(
            session_id=f"perf-{c.get('id')}-{counter['n']}",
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
        return (str(res.get("decision") or ""), str(res.get("risk_type") or ""),
                (time.perf_counter() - t0) * 1000)

    # warmup
    for _ in range(max(0, args.warmup)):
        for c in cases:
            run_one(c)

    records: list[dict] = []
    mismatches: list[dict] = []
    for rep in range(args.repeat):
        for c in cases:
            decision, risk_type, ms = run_one(c)
            cid = c.get("id")
            records.append({
                "id": cid, "suite": c.get("suite"), "dim": c.get("dim"),
                "level": c.get("level"), "source": c.get("source"),
                "decision": decision, "risk_type": risk_type,
                "latency_ms": round(ms, 3), "repeat": rep,
            })
            exp = expected.get(cid)
            if exp and not args.no_verify:
                bad = exp.get("decision") != decision
                if not bad and exp.get("risk_type") and risk_type:
                    bad = exp["risk_type"] != risk_type
                if bad:
                    mismatches.append({"id": cid, "expected": exp.get("decision"),
                                       "actual": decision,
                                       "expected_risk_type": exp.get("risk_type"),
                                       "actual_risk_type": risk_type,
                                       "repeat": rep})

    # 每个 case 取重复中位数，避免单次抖动；分组合计用原始值
    by_case: dict[str, list[float]] = defaultdict(list)
    for r in records:
        by_case[r["id"]].append(r["latency_ms"])
    case_med = {k: statistics.median(v) for k, v in by_case.items()}
    case_meta = {c.get("id"): c for c in cases}
    case_rows = []
    for cid, med in sorted(case_med.items(), key=lambda kv: -kv[1]):
        c = case_meta.get(cid, {})
        case_rows.append({
            "id": cid, "suite": c.get("suite"), "dim": c.get("dim"),
            "level": c.get("level"), "source": c.get("source"),
            "median_ms": round(med, 3), "decision": expected.get(cid, {}).get("decision", ""),
        })

    summary = {
        "by_suite": _summarize(records, "suite"),
        "by_dim": _summarize(records, "dim"),
        "by_source": _summarize(records, "source"),
    }
    # 量级曲线：dim × level，直接看“同一规则、不同输入量”的成本
    groups: dict[tuple[str, object], list[float]] = defaultdict(list)
    for r in records:
        if r.get("dim"):
            groups[(str(r["dim"]), r.get("level"))].append(float(r["latency_ms"]))
    scaling = []
    for (dim, level), vals in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1] or 0)):
        scaling.append({
            "dim": dim, "level": level, "n": len(vals),
            "p50_ms": round(_pct(vals, 0.50), 2),
            "p95_ms": round(_pct(vals, 0.95), 2),
            "max_ms": round(max(vals), 2),
        })
    print("\n== 按套件 ==")
    for row in summary["by_suite"]:
        print(f"{row['group']:12} n={row['n']:6} p50={row['p50_ms']:8.2f} "
              f"p95={row['p95_ms']:8.2f} p99={row['p99_ms']:8.2f} max={row['max_ms']:8.2f}")
    print("\n== 按量级维度 ==")
    for row in summary["by_dim"]:
        print(f"{row['group']:20} n={row['n']:6} p50={row['p50_ms']:8.2f} "
              f"p95={row['p95_ms']:8.2f} p99={row['p99_ms']:8.2f} max={row['max_ms']:8.2f}")
    print("\n== 量级曲线（同一规则，不同输入量）==")
    last_dim = None
    for row in scaling:
        if row["dim"] != last_dim:
            print(f"-- {row['dim']}")
            last_dim = row["dim"]
        print(f"   level={str(row['level']):>8} n={row['n']:4} "
              f"p50={row['p50_ms']:9.2f} p95={row['p95_ms']:9.2f} max={row['max_ms']:9.2f}")

    print("\n== 最慢 15 个用例（重复中位数）==")
    for row in case_rows[:15]:
        print(f"{row['median_ms']:10.2f}ms  {row['suite']:10} {row['dim']:18} "
              f"level={row['level']!s:>6}  {row['id']}")

    print(f"\n判定校验: {'跳过' if args.no_verify else ('通过' if not mismatches else '失败')} "
          f"mismatches={len(mismatches)}")
    if mismatches:
        for m in mismatches[:30]:
            print(f"  {m['id']}: expected={m['expected']}/{m.get('expected_risk_type')} "
                  f"actual={m['actual']}/{m.get('actual_risk_type')} repeat={m['repeat']}")

    out = {
        "meta": {
            "agent_moss_version": getattr(agent_moss, "__version__", ""),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "scenario": args.scenario,
            "repeat": args.repeat,
            "warmup": args.warmup,
            "cases": len(cases),
            "llm": "disabled",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        },
        "summary": summary,
        "scaling": scaling,
        "slowest": case_rows[:50],
        "mismatches": mismatches,
        "records": records,
    }
    if args.json_out:
        Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_out).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"json -> {args.json_out}")
    return 1 if mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())
