#!/usr/bin/env python3
"""对比两份 perf 结果（C86 vs 鲲鹏，或 修复前 vs 修复后）。

用法：
    python3 compare_perf.py results/c86_inproc.json results/kunpeng_inproc.json
    python3 compare_perf.py results/c86_http.json results/kunpeng_http.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def _load(p: str) -> dict:
    return json.loads(Path(p).read_text(encoding="utf-8"))


def _fmt(v: float) -> str:
    return f"{v:.2f}"


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    a, b = _load(sys.argv[1]), _load(sys.argv[2])
    la, lb = a.get("meta", {}).get("machine", "A"), b.get("meta", {}).get("machine", "B")
    print(f"A={la}  B={lb}")

    if "levels" in a and "levels" in b:
        print(f"{'并发':>4} {'A QPS':>9} {'B QPS':>9} {'QPS比':>7} "
              f"{'A p95':>9} {'B p95':>9} {'p95比':>7}")
        bm = {x["concurrency"]: x for x in b["levels"]}
        for x in a["levels"]:
            y = bm.get(x["concurrency"])
            if not y:
                continue
            print(f"{x['concurrency']:>4} {x['qps']:>9} {y['qps']:>9} "
                  f"{y['qps']/max(x['qps'], 1e-9):>7.2f} "
                  f"{x['p95_ms']:>9} {y['p95_ms']:>9} "
                  f"{y['p95_ms']/max(x['p95_ms'], 1e-9):>7.2f}")
        return 0

    # inproc：按 suite / dim 对比
    for key in ("by_suite", "by_dim"):
        sa = {r["group"]: r for r in a.get("summary", {}).get(key, [])}
        sb = {r["group"]: r for r in b.get("summary", {}).get(key, [])}
        if not sa or not sb:
            continue
        print(f"\n== {key} ==")
        print(f"{'group':22} {'A p50':>9} {'B p50':>9} {'A p95':>9} {'B p95':>9} {'p95比':>7}")
        for g in sorted(set(sa) & set(sb)):
            x, y = sa[g], sb[g]
            print(f"{g:22} {x['p50_ms']:>9} {y['p50_ms']:>9} "
                  f"{x['p95_ms']:>9} {y['p95_ms']:>9} "
                  f"{y['p95_ms']/max(x['p95_ms'], 1e-9):>7.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
