#!/usr/bin/env python3
"""AgentMoss HTTP 压测：真实服务链路（不含 AgentGate），按用例混合打 /api/v1/analyze。

用途：
- 对比 C86 / 鲲鹏上的服务层 QPS / p50/p95/p99；
- 与 bench_inproc.py 对比，判断慢在引擎还是 Web/序列化；
- 同时校验判定与 expected.json 一致。

用法：
    # 终端 1（压测模式：关 LLM、关并发闸门）
    AGENT_MOSS_DISABLE_LLM=1 AGENT_MOSS_POOL_BIZ=0 AGENT_MOSS_SCENARIO=bank,cloud \\
      agent-moss server --host 127.0.0.1 --port 19092

    # 终端 2
    python3 bench_http.py --url http://127.0.0.1:19092 \\
      --concurrency 1,2,4,8,16 --duration 15
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import statistics
import time
from collections import defaultdict
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent
#: HTTP 压测默认只打 core + regression：scale 里的大写入（1MB）单请求就要数秒，
#: 混进来会把 QPS/并发曲线压成噪声。要测大请求的线上表现时加 --include-scale。
DEFAULT_CASES = [
    ROOT / "cases" / "perf_cases_core.jsonl",
    ROOT / "cases" / "perf_cases_regression.jsonl",
]
SCALE_CASES = ROOT / "cases" / "perf_cases_scale.jsonl"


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


def _payload(c: dict, idx: int) -> dict:
    return {
        "session_id": f"perf-{c.get('id')}-{idx}",
        "prompt_session": str(c.get("prompt_session") or ""),
        "action_history": list(c.get("action_history") or []),
        "a_next": {
            "action_type": c.get("action_type") or "bash",
            "action_detail": c.get("action_detail") or "",
        },
        "reason": str(c.get("reason") or ""),
        "os_type": str(c.get("os_type") or "linux"),
        "cwd": str(c.get("cwd") or ""),
        "agent_id": str(c.get("agent_id") or ""),
        "metadata": {"perf": True, "case_id": c.get("id"), "seq": idx},
    }


async def run_level(client: httpx.AsyncClient, url: str, cases: list[dict],
                    concurrency: int, duration: float, expected: dict,
                    verify: bool) -> dict:
    stop_at = time.monotonic() + duration
    latencies: list[float] = []
    codes: dict[str, int] = defaultdict(int)
    mismatches: list[dict] = []
    lock = asyncio.Lock()
    counter = {"n": 0}

    async def worker(offset: int) -> None:
        i = offset
        while time.monotonic() < stop_at:
            c = cases[i % len(cases)]
            i += 1
            t0 = time.perf_counter()
            try:
                r = await client.post(f"{url}/api/v1/analyze", json=_payload(c, i))
                ms = (time.perf_counter() - t0) * 1000
                latencies.append(ms)
                codes[str(r.status_code)] += 1
                if r.status_code == 200:
                    body = r.json()
                    d = body.get("decision", "")
                    rt = body.get("risk_type", "")
                    exp = expected.get(c.get("id"))
                    if verify and exp:
                        bad = exp.get("decision") != d
                        if not bad and exp.get("risk_type") and rt:
                            bad = exp["risk_type"] != rt
                        if bad:
                            async with lock:
                                mismatches.append({
                                    "id": c.get("id"),
                                    "expected": exp.get("decision"), "actual": d,
                                    "expected_risk_type": exp.get("risk_type"),
                                    "actual_risk_type": rt,
                                })
            except Exception as e:  # noqa: BLE001
                ms = (time.perf_counter() - t0) * 1000
                latencies.append(ms)
                codes[f"ERR:{type(e).__name__}"] += 1
            async with lock:
                counter["n"] += 1

    started = time.monotonic()
    await asyncio.gather(*(worker(k) for k in range(concurrency)))
    wall = time.monotonic() - started
    total = len(latencies)
    return {
        "concurrency": concurrency,
        "wall_s": round(wall, 2),
        "total": total,
        "qps": round(total / wall, 1) if wall else 0,
        "p50_ms": round(_pct(latencies, 0.50), 2),
        "p95_ms": round(_pct(latencies, 0.95), 2),
        "p99_ms": round(_pct(latencies, 0.99), 2),
        "max_ms": round(max(latencies), 2) if latencies else 0,
        "codes": dict(codes),
        "mismatches": len(mismatches),
        "mismatch_samples": mismatches[:20],
    }


async def main_async(args) -> int:
    cases = _load(args.cases)
    if args.include_scale and str(SCALE_CASES) not in args.cases:
        cases += _load([str(SCALE_CASES)])
    if args.limit:
        cases = cases[: args.limit]
    expected = {}
    if os.path.exists(args.expected):
        expected = json.loads(Path(args.expected).read_text(encoding="utf-8"))
    headers = {}
    token = args.token
    if not token and args.token_file:
        try:
            token = Path(args.token_file).expanduser().read_text().strip()
        except OSError:
            token = ""
    if token:
        headers["Authorization"] = f"Bearer {token}"

    async with httpx.AsyncClient(timeout=args.timeout, headers=headers,
                                 limits=httpx.Limits(max_connections=args.max_connections)) as client:
        try:
            h = await client.get(f"{args.url}/api/v1/health")
            print(f"health HTTP {h.status_code}: {str(h.json())[:200]}")
        except Exception as e:  # noqa: BLE001
            print(f"连不上 {args.url}: {e}")
            return 1

        # 预热：逐条打一遍
        if args.warmup:
            for c in cases:
                try:
                    await client.post(f"{args.url}/api/v1/analyze", json=_payload(c, 0))
                except Exception:
                    pass
            print(f"warmup: {len(cases)} cases")

        results = []
        print(f"\n{'并发':>4} {'QPS':>9} {'p50':>9} {'p95':>9} {'p99':>9} {'max':>9} "
              f"{'请求数':>7} {'错误/503':>9} {'判定不一致':>8}")
        for conc in args.concurrency:
            r = await run_level(client, args.url, cases, conc, args.duration,
                                expected, not args.no_verify)
            results.append(r)
            errs = sum(v for k, v in r["codes"].items()
                       if k.startswith("ERR") or k in ("503", "429", "500"))
            print(f"{conc:>4} {r['qps']:>9} {r['p50_ms']:>9} {r['p95_ms']:>9} "
                  f"{r['p99_ms']:>9} {r['max_ms']:>9} {r['total']:>7} {errs:>9} "
                  f"{r['mismatches']:>8}")
            if r["mismatch_samples"]:
                for m in r["mismatch_samples"][:5]:
                    print(f"    mismatch {m['id']}: expected={m['expected']}/{m.get('expected_risk_type')} "
                          f"actual={m['actual']}/{m.get('actual_risk_type')}")

        total_mismatch = sum(r["mismatches"] for r in results)
        print(f"\n判定校验: {'跳过' if args.no_verify else ('通过' if total_mismatch == 0 else '失败')}")
        out = {
            "meta": {
                "url": args.url, "cases": len(cases), "duration": args.duration,
                "concurrency": args.concurrency, "platform": platform.platform(),
                "machine": platform.machine(), "python": platform.python_version(),
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "llm": "disabled(server env)",
            },
            "levels": results,
        }
        if args.json_out:
            Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json_out).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
            print(f"json -> {args.json_out}")
    return 1 if sum(r["mismatches"] for r in results) else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:19092")
    ap.add_argument("--cases", nargs="*", default=[str(p) for p in DEFAULT_CASES])
    ap.add_argument("--expected", default=str(ROOT / "cases" / "expected.json"))
    ap.add_argument("--concurrency", default="1,2,4,8,16")
    ap.add_argument("--duration", type=float, default=15.0)
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--max-connections", type=int, default=128)
    ap.add_argument("--warmup", type=int, default=1)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--include-scale", action="store_true",
                    help="额外打入 scale 套件（含 1MB 写入，单请求数秒，会拉低 QPS）")
    ap.add_argument("--token", default="")
    ap.add_argument("--token-file", default="")
    ap.add_argument("--json-out", default="")
    ap.add_argument("--no-verify", action="store_true")
    args = ap.parse_args()
    args.concurrency = [int(x) for x in str(args.concurrency).split(",") if x.strip()]
    return asyncio.run(main_async(args))


if __name__ == "__main__":
    raise SystemExit(main())
