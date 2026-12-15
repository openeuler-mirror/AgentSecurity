#!/usr/bin/env python3
"""perf_doctor.py — AgentMoss 现场性能/误报健康检查（只读，标准库）。

目标：客户现场一条命令回答：
- 实际生效的并发/超时配置与 CPU 默认值是否匹配？
- 请求耗时多少，慢在 L3、排队，还是 L2.2 形式化？
- L3 实际调用占比、失败/熔断/跳过情况；
- Deny 的风险类型分布（误报排查的入口，不做逐条定性）。

只读：不重启服务、不改配置、不写 DB、不读全量日志；只查本机 SQLite 和
localhost health 接口，不上传任何数据。

用法：
    python3 perf_doctor.py
    python3 perf_doctor.py --since 1d --sample-seconds 10
    python3 perf_doctor.py --db /path/agent_gate.db --log /path/agentmoss.log
    python3 perf_doctor.py --json
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import sqlite3
import statistics
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCRIPT_VERSION = "1.2"
HEALTH_PORTS = tuple(range(9090, 9100))


def eprint(*args) -> None:
    print(*args, file=sys.stderr)


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def parse_since(value: str) -> str:
    if not value or value.lower() in ("all", "0"):
        return ""
    value = value.strip()
    m = re.fullmatch(r"(\d+)\s*([dh])", value, re.I)
    if m:
        n = int(m.group(1))
        delta = timedelta(hours=n) if m.group(2).lower() == "h" else timedelta(days=n)
        return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%d %H:%M:%S")
    return value


def fmt_ms(value) -> str:
    if value is None:
        return "—"
    return f"{float(value):.1f} ms"


def fmt_sec(value) -> str:
    """毫秒 → 「X.X 秒」，给负责人看的总结用。"""
    if value is None:
        return "—"
    return f"{float(value) / 1000:.1f} 秒"


def pct(part: int, total: int) -> str:
    if total <= 0:
        return "—"
    # 两位小数，避免 15612/15616 被四舍五入成看起来矛盾的 100.0%
    return f"{part / total * 100:.2f}%"


def percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * q))))
    return float(ordered[idx])


def _proc_info(pid: int) -> tuple[list[str], dict[str, str], str]:
    argv: list[str] = []
    env: dict[str, str] = {}
    cwd = ""
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        argv = [x.decode("utf-8", "replace") for x in raw if x]
    except OSError:
        pass
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
        for item in raw:
            if b"=" in item:
                k, v = item.split(b"=", 1)
                env[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
    except OSError:
        pass
    try:
        cwd = os.readlink(f"/proc/{pid}/cwd")
    except OSError:
        pass
    return argv, env, cwd


def _ps_lines() -> list[tuple[int, str]]:
    try:
        out = subprocess.check_output(
            ["ps", "-eo", "pid,args"], text=True, errors="replace", timeout=5
        )
    except (OSError, subprocess.SubprocessError):
        return []
    rows: list[tuple[int, str]] = []
    for line in out.splitlines()[1:]:
        m = re.match(r"\s*(\d+)\s+(.*)", line)
        if m:
            rows.append((int(m.group(1)), m.group(2)))
    return rows


def find_process(pattern: str) -> tuple[int | None, list[str], dict[str, str], str]:
    me = os.getpid()
    for pid, args in _ps_lines():
        if pid == me or "perf_doctor" in args:
            continue
        if re.search(pattern, args, re.I):
            argv, env, cwd = _proc_info(pid)
            return pid, argv, env, cwd
    return None, [], {}, ""


def _arg_value(argv: list[str], *names: str) -> str:
    for i, arg in enumerate(argv):
        for name in names:
            if arg == name and i + 1 < len(argv):
                return argv[i + 1]
            if arg.startswith(name + "="):
                return arg.split("=", 1)[1]
    return ""


def _valid_db(path: Path) -> bool:
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=3)
        con.execute("SELECT 1 FROM tool_calls LIMIT 1")
        con.close()
        return True
    except Exception:
        return False


def find_db(explicit: str, gate_args: list[str], gate_env: dict[str, str], gate_cwd: str) -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    for key in ("AGENT_GATE_STORAGE_DB_PATH", "AGENT_GATE_DB", "AGENT_GATE_DATABASE"):
        if gate_env.get(key):
            candidates.append(Path(gate_env[key]).expanduser())
    db_arg = _arg_value(gate_args, "--db-path", "--db_path")
    if db_arg:
        candidates.append(Path(db_arg).expanduser())
    data = gate_env.get("AGENT_GATE_DATA_DIR", "")
    if data:
        candidates += [Path(data).expanduser() / "agent_gate.db", Path(data).expanduser() / "gate.db"]
    if gate_cwd:
        candidates += [
            Path(gate_cwd) / "data" / "gate" / "gate.db",
            Path(gate_cwd) / "agent_gate.db",
            Path(gate_cwd) / "gate.db",
        ]
    home = Path.home()
    candidates += [
        home / ".config" / "agentgate" / "agent_gate.db",
        home / ".config" / "agentgate" / "gate.db",
        home / ".agentgate" / "agent_gate.db",
        home / ".agentgate" / "gate.db",
        Path("/var/lib/agentgate/agent_gate.db"),
        Path("/var/lib/agentgate/gate.db"),
        Path("/opt/agentgate/data/agent_gate.db"),
    ]
    seen: set[Path] = set()
    for p in candidates:
        try:
            p = p.resolve()
        except OSError:
            continue
        if p in seen:
            continue
        seen.add(p)
        if p.is_file() and _valid_db(p):
            return p
    return None


def health_snapshot(port: int) -> dict | None:
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/api/v1/health", timeout=1.0
        ) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8", "replace"))
            if isinstance(data, dict):
                data["_port"] = port
                return data
    except Exception:
        return None
    return None


def find_health(env: dict[str, str], argv: list[str]) -> tuple[int | None, dict | None]:
    port_arg = _arg_value(argv, "--port")
    ports: list[int] = []
    for v in (env.get("AGENT_MOSS_ACTUAL_PORT"), env.get("AGENT_MOSS_PORT"), port_arg):
        try:
            if v:
                ports.append(int(v))
        except ValueError:
            pass
    ports += [p for p in HEALTH_PORTS if p not in ports]
    for port in ports:
        snap = health_snapshot(port)
        if snap:
            return port, snap
    return None, None


def sample_health(port: int, seconds: int) -> list[dict]:
    samples: list[dict] = []
    if not port or seconds <= 0:
        return samples
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        snap = health_snapshot(port)
        if snap:
            metrics = snap.get("metrics") or {}
            samples.append({
                "time": now_iso(),
                "status": snap.get("status"),
                "executor_queue": metrics.get("executor_queue"),
                "loop_lag_ms": metrics.get("loop_lag_ms"),
                "loop_lag_max_ms": metrics.get("loop_lag_max_ms"),
                "pools": metrics.get("pools"),
                "llm_circuit": metrics.get("llm_circuit"),
                "chain_usage_pct": metrics.get("chain_usage_pct"),
                "chain_nodes": metrics.get("chain_nodes"),
                "chain_capacity": metrics.get("chain_capacity"),
                # 进程累计拒绝数（busy=并发池满，rate_limited=限流）。
                # 两个样本相减 = 采样窗口内新增拒绝；累计值 > 0 说明启动以来拒过。
                "rejected": metrics.get("rejected"),
                # L3 并发上限/观测（2026-12）：limit=当前上限（0=不限），
                # suggested=observe 模式给出的建议值。
                "l3_concurrency": metrics.get("l3_concurrency"),
                # L3 异步审计队列（2026-12）：enabled=false 表示没开；
                # counts={pending,running,done,failed}，积压看 pending+running。
                "l3_async": metrics.get("l3_async"),
            })
        time.sleep(1)
    return samples


def table_columns(con: sqlite3.Connection, table: str) -> set[str]:
    try:
        return {str(r[1]) for r in con.execute(f"PRAGMA table_info({table})")}
    except sqlite3.Error:
        return set()


def _json_load(value, default):
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except Exception:
        return default


#: 只读命令首词（估算「L3 可缓存率」用，保守即可；实际缓存还要过只读白名单）。
_READONLY_HEADS = frozenset({
    "ls", "cat", "head", "tail", "grep", "egrep", "fgrep", "rg", "ag", "find",
    "which", "whereis", "type", "stat", "wc", "du", "df", "file", "readlink",
    "realpath", "jq", "sed", "awk", "cut", "sort", "uniq", "tr", "nl", "tac",
    "rev", "md5sum", "sha1sum", "sha256sum", "xxd", "od", "strings", "printenv",
    "pwd", "id", "whoami", "uname", "date", "nproc", "free", "lsblk", "lscpu",
})
_READONLY_BAD_FLAGS = (
    " -delete", " -exec", " -execdir", " -ok", " -okdir",
    " -fprint", " -fprintf", " -fls", " -i ", " -i'", ' -i"',
)


def _probably_readonly(action_type: str, detail: str) -> bool:
    """粗判一个动作为只读命令（用于估算可缓存上限，不参与判定）。"""
    at = (action_type or "").lower()
    if at not in ("bash", "execute", "terminal-executebash", "shell"):
        return False
    text = (detail or "").strip()
    if not text or ">" in text or "|" in text or "&&" in text or ";" in text:
        return False
    tokens = text.split()
    while tokens and tokens[0] in (
        "sudo", "doas", "nohup", "time", "command", "env", "timeout",
    ):
        tokens = tokens[1:]
        if tokens and tokens[0].startswith("-"):
            tokens = tokens[1:]
    if not tokens:
        return False
    head = tokens[0].rsplit("/", 1)[-1].lower()
    if head not in _READONLY_HEADS:
        return False
    low = text.lower()
    return not any(flag in low for flag in _READONLY_BAD_FLAGS)


def query_db(db: Path, since: str) -> dict:
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA query_only=ON")
    con.execute("BEGIN")
    tc_cols = table_columns(con, "tool_calls")
    where = []
    params: list = []
    if since and "called_at" in tc_cols:
        where.append("tc.called_at >= ?")
        params.append(since)
    where_sql = " AND ".join(where) if where else "1=1"
    out: dict = {"db": str(db), "since": since}

    total = int(con.execute(
        f"SELECT COUNT(*) FROM tool_calls tc WHERE {where_sql}", params
    ).fetchone()[0] or 0)
    out["total"] = total
    decisions: dict[str, int] = {}
    for r in con.execute(
        f"SELECT COALESCE(tc.decision, '') AS d, COUNT(*) AS n "
        f"FROM tool_calls tc WHERE {where_sql} GROUP BY d",
        params,
    ):
        decisions[str(r["d"] or "unknown")] = int(r["n"] or 0)
    out["decisions"] = decisions

    duration_expr = "tc.analysis_duration_ms" if "analysis_duration_ms" in tc_cols else "NULL"
    durations = [
        float(r[0]) for r in con.execute(
            f"SELECT {duration_expr} FROM tool_calls tc WHERE {where_sql}", params
        ) if r[0] is not None
    ]
    out["duration"] = {
        "count": len(durations),
        "avg_ms": round(statistics.mean(durations), 1) if durations else None,
        "p50_ms": percentile(durations, 0.50),
        "p95_ms": percentile(durations, 0.95),
        "p99_ms": percentile(durations, 0.99),
        "max_ms": max(durations) if durations else None,
        "over_1s": sum(1 for v in durations if v >= 1000),
        "over_5s": sum(1 for v in durations if v >= 5000),
        "over_10s": sum(1 for v in durations if v >= 10000),
        "over_30s": sum(1 for v in durations if v >= 30000),
        "over_60s": sum(1 for v in durations if v >= 60000),
        "over_300s": sum(1 for v in durations if v >= 300000),
    }

    # 流量速率与峰值（2026-12）：回答「池够不够、要几台机器」。
    # called_at 按分钟/秒分桶取峰值；按小时统计 QPS + 耗时，用于判断
    # 「高流量时段是否明显更慢」（下游排队）还是「低峰也慢」（单次模型慢）。
    out["peak_minute_count"] = 0
    out["peak_second_count"] = 0
    out["first_called_at"] = ""
    out["last_called_at"] = ""
    out["hourly"] = []
    if "called_at" in tc_cols:
        try:
            span = con.execute(
                f"SELECT MIN(tc.called_at) AS first, MAX(tc.called_at) AS last "
                f"FROM tool_calls tc WHERE {where_sql}", params,
            ).fetchone()
            out["first_called_at"] = str(span["first"] or "")
            out["last_called_at"] = str(span["last"] or "")
            for bucket_len, key in ((16, "peak_minute_count"), (19, "peak_second_count")):
                row = con.execute(
                    f"SELECT substr(tc.called_at, 1, {bucket_len}) AS b, COUNT(*) AS n "
                    f"FROM tool_calls tc WHERE {where_sql} "
                    f"GROUP BY b ORDER BY n DESC LIMIT 1", params,
                ).fetchone()
                out[key] = int(row["n"] or 0) if row else 0
            buckets: dict[str, list[float]] = {}
            for r in con.execute(
                f"SELECT substr(tc.called_at, 1, 13) AS h, {duration_expr} AS dur "
                f"FROM tool_calls tc WHERE {where_sql}", params,
            ):
                hour = str(r["h"] or "")
                if not hour:
                    continue
                buckets.setdefault(hour, []).append(
                    float(r["dur"]) if r["dur"] is not None else 0.0
                )
            out["hourly"] = [
                {
                    "hour": h,
                    "count": len(vals),
                    "avg_ms": round(statistics.mean(vals), 1) if vals else None,
                    "p95_ms": percentile(vals, 0.95),
                }
                for h, vals in sorted(buckets.items())
            ]
        except sqlite3.OperationalError:
            pass

    # L3 结局：优先 SQLite JSON1，不可用则逐行解析。
    l3_rows: list[tuple[str, int, float | None]] = []
    if "moss_response" in tc_cols:
        try:
            expr = (
                "CASE WHEN json_valid(tc.moss_response) "
                "THEN NULLIF(json_extract(tc.moss_response, '$.l3_outcome'), '') END"
            )
            l3_rows = [
                (str(r["l3"] or ""), int(r["n"] or 0),
                 None if r["avg_ms"] is None else float(r["avg_ms"]))
                for r in con.execute(
                    f"SELECT {expr} AS l3, COUNT(*) AS n, "
                    f"AVG({duration_expr}) AS avg_ms FROM tool_calls tc "
                    f"WHERE {where_sql} GROUP BY l3",
                    params,
                )
            ]
        except sqlite3.OperationalError:
            agg: dict[str, list] = {}
            for r in con.execute(
                f"SELECT tc.moss_response AS moss, {duration_expr} AS dur "
                f"FROM tool_calls tc WHERE {where_sql}",
                params,
            ):
                moss = _json_load(r["moss"], {})
                key = str(moss.get("l3_outcome") or "") if isinstance(moss, dict) else ""
                item = agg.setdefault(key, [0, 0.0, 0])
                item[0] += 1
                if r["dur"] is not None:
                    item[1] += float(r["dur"])
                    item[2] += 1
            l3_rows = [
                (k, n, None if dn == 0 else s / dn)
                for k, (n, s, dn) in agg.items()
            ]
    out["l3_outcomes"] = [
        {"outcome": k or "unknown", "count": n,
         "avg_ms": None if avg is None else round(avg, 1)}
        for k, n, avg in sorted(l3_rows, key=lambda x: -x[1])
    ]
    called = {"ok", "reasoning_fallback", "fail_open", "fail_closed", "failed_but_blocked"}
    not_called = {"not_reached", "skipped", "circuit_open"}
    out["l3_summary"] = {
        "called": sum(n for k, n, _ in l3_rows if k in called),
        "not_called": sum(n for k, n, _ in l3_rows if k in not_called),
        "unknown": sum(n for k, n, _ in l3_rows if k not in called | not_called),
    }

    # L3 异步审计（2026-12）：实时 decision 不受影响，异步结果单独统计。
    # 老库没有这些列时保持 available=false，报告里不显示这一段。
    out["l3_async"] = {"available": False}
    if "l3_async_decision" in tc_cols:
        async_dur_expr = (
            "tc.l3_async_duration_ms" if "l3_async_duration_ms" in tc_cols else "NULL"
        )
        async_decisions: dict[str, int] = {}
        async_avg_map: dict[str, float | None] = {}
        for r in con.execute(
            f"SELECT COALESCE(tc.l3_async_decision, '') AS d, COUNT(*) AS n, "
            f"AVG(CASE WHEN {async_dur_expr} > 0 THEN {async_dur_expr} END) AS avg_ms "
            f"FROM tool_calls tc WHERE {where_sql} GROUP BY d",
            params,
        ):
            key = str(r["d"] or "")
            async_decisions[key] = int(r["n"] or 0)
            async_avg_map[key] = None if r["avg_ms"] is None else float(r["avg_ms"])
        pending = 0
        if "l3_async_id" in tc_cols:
            pending = int(con.execute(
                f"SELECT COUNT(*) FROM tool_calls tc WHERE {where_sql} "
                "AND COALESCE(tc.l3_async_id, '') <> '' "
                "AND COALESCE(tc.l3_async_decision, '') = ''",
                params,
            ).fetchone()[0] or 0)
        enqueued = sum(n for k, n in async_decisions.items() if k) + pending
        done = async_decisions.get("Allow", 0) + async_decisions.get("Deny", 0)
        dur_sum = 0.0
        dur_n = 0
        for key, n in async_decisions.items():
            avg_ms = async_avg_map.get(key)
            if key and n and avg_ms is not None:
                dur_sum += avg_ms * n
                dur_n += n
        avg_total = None
        if "analysis_duration_ms" in tc_cols and "l3_async_duration_ms" in tc_cols:
            row = con.execute(
                f"SELECT AVG(tc.analysis_duration_ms + tc.l3_async_duration_ms) "
                f"FROM tool_calls tc WHERE {where_sql} "
                "AND tc.l3_async_decision IN ('Allow', 'Deny') "
                "AND tc.l3_async_duration_ms > 0 "
                "AND tc.analysis_duration_ms IS NOT NULL",
                params,
            ).fetchone()
            if row and row[0] is not None:
                avg_total = round(float(row[0]), 1)
        decisions_view = {k: n for k, n in async_decisions.items() if k}
        if pending:
            decisions_view["pending"] = pending
        not_enqueued = async_decisions.get("", 0) - pending
        if not_enqueued > 0:
            decisions_view["not_enqueued"] = not_enqueued
        out["l3_async"] = {
            "available": True,
            "decisions": dict(
                sorted(decisions_view.items(), key=lambda kv: -kv[1])
            ),
            "enqueued": enqueued,
            "pending": pending,
            "done": done,
            "errors": async_decisions.get("error", 0),
            "avg_duration_ms": round(dur_sum / dur_n, 1) if dur_n else None,
            "avg_total_duration_ms": avg_total,
        }

    # 层命中：L2.2 / L2.2-stateful / L3.1；按请求耗时做相关性。
    layer_expr = "COALESCE(tc.violated_layers, '[]')" if "violated_layers" in tc_cols else "'[]'"
    layer_counts: dict[str, int] = {"L2.2": 0, "L2.2-stateful": 0, "L3.1": 0}
    layer_durations: dict[str, list[float]] = {k: [] for k in layer_counts}
    formal_durations: list[float] = []
    non_formal_durations: list[float] = []
    for r in con.execute(
        f"SELECT {layer_expr} AS layers, {duration_expr} AS dur "
        f"FROM tool_calls tc WHERE {where_sql}", params,
    ):
        layers = _json_load(r["layers"], [])
        if not isinstance(layers, list):
            layers = []
        text = " ".join(str(x) for x in layers)
        dur = float(r["dur"]) if r["dur"] is not None else None
        has_formal = "L2.2" in text or "L2.2-stateful" in text
        if dur is not None:
            (formal_durations if has_formal else non_formal_durations).append(dur)
        for key in layer_counts:
            if key in text:
                layer_counts[key] += 1
                if dur is not None:
                    layer_durations[key].append(dur)
    out["layers"] = {
        key: {
            "count": layer_counts[key],
            "avg_ms": round(statistics.mean(vals), 1) if vals else None,
            "p95_ms": percentile(vals, 0.95),
        }
        for key, vals in layer_durations.items()
    }
    out["formal_comparison"] = {
        "formal_count": len(formal_durations),
        "formal_p95_ms": percentile(formal_durations, 0.95),
        "formal_avg_ms": round(statistics.mean(formal_durations), 1) if formal_durations else None,
        "non_formal_count": len(non_formal_durations),
        "non_formal_p95_ms": percentile(non_formal_durations, 0.95),
        "non_formal_avg_ms": round(statistics.mean(non_formal_durations), 1)
        if non_formal_durations else None,
    }

    # 慢 action_type / Deny risk_type
    if "action_type" in tc_cols:
        out["slow_action_types"] = [
            {"action_type": str(r["action_type"] or ""), "count": int(r["n"] or 0),
             "avg_ms": None if r["avg_ms"] is None else round(float(r["avg_ms"]), 1),
             "max_ms": None if r["max_ms"] is None else round(float(r["max_ms"]), 1)}
            for r in con.execute(
                f"SELECT COALESCE(tc.action_type, '') AS action_type, COUNT(*) AS n, "
                f"AVG({duration_expr}) AS avg_ms, MAX({duration_expr}) AS max_ms "
                f"FROM tool_calls tc WHERE {where_sql} GROUP BY action_type "
                f"ORDER BY avg_ms DESC LIMIT 12", params,
            )
        ]
    out["deny_risk_types"] = [
        {"risk_type": str(r["rt"] or ""), "count": int(r["n"] or 0)}
        for r in con.execute(
            f"SELECT COALESCE(tc.risk_type, '') AS rt, COUNT(*) AS n "
            f"FROM tool_calls tc WHERE {where_sql} AND tc.decision = 'Deny' "
            f"GROUP BY rt ORDER BY n DESC LIMIT 12", params,
        )
    ]
    # L3 可缓存率估算（2026-12）：按「动作类型 + 动作内容」统计重复。
    # 只做统计，不影响判定；结论里注明是「上限」，实际命中还受只读白名单/TTL 限制。
    out["action_repeats"] = {}
    if (
        "action_type" in tc_cols
        and "action_detail" in tc_cols
        and "session_id" in tc_cols
    ):
        try:
            rows = list(con.execute(
                f"SELECT COALESCE(tc.action_type, '') AS at, "
                f"substr(COALESCE(tc.action_detail, ''), 1, 1000) AS detail, "
                f"COUNT(*) AS n, COUNT(DISTINCT tc.session_id) AS sessions, "
                f"SUM(CASE WHEN tc.decision = 'Deny' THEN 1 ELSE 0 END) AS deny_n "
                f"FROM tool_calls tc WHERE {where_sql} "
                f"GROUP BY at, detail ORDER BY n DESC", params,
            ))
            repeated = [r for r in rows if int(r["n"] or 0) > 1]
            readonly = [
                r for r in repeated
                if _probably_readonly(str(r["at"]), str(r["detail"]))
            ]
            out["action_repeats"] = {
                "distinct": len(rows),
                "repeat_groups": len(repeated),
                "repeat_rows": sum(int(r["n"] or 0) for r in repeated),
                "hit_upper": sum(int(r["n"] or 0) - 1 for r in repeated),
                "same_session_upper": sum(
                    int(r["n"] or 0) - int(r["sessions"] or 0) for r in repeated
                ),
                "readonly_hit_upper": sum(int(r["n"] or 0) - 1 for r in readonly),
                "deny_rows": sum(int(r["deny_n"] or 0) for r in repeated),
                "top": [
                    {
                        "action_type": str(r["at"]),
                        "preview": str(r["detail"])[:80],
                        "count": int(r["n"] or 0),
                        "sessions": int(r["sessions"] or 0),
                        "deny": int(r["deny_n"] or 0),
                    }
                    for r in repeated[:10]
                ],
            }
        except sqlite3.OperationalError:
            pass
    con.rollback()
    con.close()
    return out


def find_log(env: dict[str, str], cwd: str, explicit: str) -> Path | None:
    if explicit:
        p = Path(explicit).expanduser()
        return p if p.is_file() else None
    candidates: list[Path] = []
    data = env.get("AGENT_MOSS_DATA_DIR", "")
    if data:
        candidates += [Path(data).expanduser() / "logs" / "agentmoss.log",
                       Path(data).expanduser() / "agentmoss.log"]
    if cwd:
        candidates += [Path(cwd) / "logs" / "agentmoss.log", Path(cwd) / "agentmoss.log"]
    candidates += [
        Path.home() / ".config" / "agentmoss" / "logs" / "agentmoss.log",
        Path("/var/log/agentmoss.log"),
        Path("/var/log/agentmoss/agentmoss.log"),
    ]
    for p in candidates:
        if p.is_file():
            return p
    return None


def analyze_log(path: Path | None) -> dict:
    out = {"path": str(path) if path else "", "slow_lines": 0,
           "avg_queue_ms": None, "avg_work_ms": None, "samples": [],
           "has_pool_line": False,
           "reject_lines": 0, "reject_suppressed": 0, "reject_by_pool": {}}
    if not path:
        return out
    try:
        size = path.stat().st_size
        with path.open("rb") as f:
            if size > 8 * 1024 * 1024:
                f.seek(-8 * 1024 * 1024, os.SEEK_END)
            text = f.read().decode("utf-8", "replace")
    except OSError:
        return out
    out["has_pool_line"] = "分析线程池" in text
    queue: list[float] = []
    work: list[float] = []
    pat = re.compile(
        r"慢请求:\s*总\s*([\d.]+)ms\s*=\s*排队\s*([\d.]+)ms\s*\+\s*计算\s*([\d.]+)ms"
    )
    for m in pat.finditer(text):
        out["slow_lines"] += 1
        queue.append(float(m.group(2)))
        work.append(float(m.group(3)))
        if len(out["samples"]) < 8:
            out["samples"].append(m.group(0))
    if queue:
        out["avg_queue_ms"] = round(statistics.mean(queue), 1)
        out["avg_work_ms"] = round(statistics.mean(work), 1)
    # 准入拒绝日志（2026-12 新增，两侧统一格式）：
    #   请求被拒: status=503 pool=biz key=... path=... detail=... suppressed=N
    # suppressed 是该行之前被限频吞掉的同类条数；真实拒绝数 ≈ 行数 + suppressed 之和。
    reject_pat = re.compile(r"请求被拒:\s*status=(\d+)\s+pool=(\S+)")
    for m in reject_pat.finditer(text):
        out["reject_lines"] += 1
        pool = m.group(2)
        out["reject_by_pool"][pool] = out["reject_by_pool"].get(pool, 0) + 1
    sup_pat = re.compile(r"请求被拒:.*?suppressed=(\d+)")
    out["reject_suppressed"] = sum(int(m.group(1)) for m in sup_pat.finditer(text))
    return out


def _env_view(env: dict[str, str], key: str, default: str) -> str:
    value = env.get(key, "")
    if value != "":
        return f"{value}（环境变量）"
    if default == "未设置":
        return "未设置"
    return f"未设置（默认 {default}；配置文件可覆盖）"


#: 环境变量名里出现这些词一律不输出，避免把 token/密钥带进报告。
_SECRET_ENV_RE = re.compile(
    r"(?:TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|CREDENTIAL|PRIVATE[_-]?KEY)",
    re.IGNORECASE,
)


def _clip_env_value(value, limit: int = 240) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    return text if len(text) <= limit else text[:limit] + "…"


def _runtime_env_view(
    env: dict[str, str], prefix: str, defaults: dict[str, str],
) -> dict[str, str]:
    """输出**全部**相关环境变量：已知项显示默认值，未知项按前缀补全。

    旧版 doctor 只打印写死的几项，导致 `AGENT_MOSS_POOL_BIZ=32` 明明设了
    却看不到（2026-12 客户现场）。这里改为：
    - 已知配置项：设置值 / 默认值；
    - 其余 `AGENT_MOSS_*` / `AGENT_GATE_*`：只要进程环境里有就打印；
    - token/密钥类变量不打印。
    """
    out = {key: _env_view(env, key, default) for key, default in defaults.items()}
    for key in sorted(env):
        if not key.startswith(prefix) or key in out:
            continue
        if _SECRET_ENV_RE.search(key):
            continue
        out[key] = f"{_clip_env_value(env[key])}（环境变量）"
    return out


def audit_config(moss_env: dict[str, str], gate_env: dict[str, str], cpu: int) -> dict:
    keys = {
        "executor_workers": ("AGENT_MOSS_EXECUTOR_WORKERS", None),
        "workers": ("AGENT_MOSS_WORKERS", "1"),
        "llm_timeout": ("AGENT_MOSS_LLM_TIMEOUT", "300"),
        "llm_retries": ("AGENT_MOSS_LLM_RETRIES", "2"),
        "llm_fail_mode": ("AGENT_MOSS_LLM_FAIL_MODE", "fail_open"),
        "slow_request_ms": ("AGENT_MOSS_SLOW_REQUEST_MS", "1000"),
        "disable_llm": ("AGENT_MOSS_DISABLE_LLM", ""),
        # 准入并发参数（2026-12）：用于容量估算与推荐值对比。
        "max_inflight": ("AGENT_MOSS_MAX_INFLIGHT", "16"),
        "pool_biz": ("AGENT_MOSS_POOL_BIZ", "16"),
        "pool_review": ("AGENT_MOSS_POOL_REVIEW", "1"),
        "unauth_inflight": ("AGENT_MOSS_MAX_UNAUTH_INFLIGHT", "4"),
        "unauth_per_ip": ("AGENT_MOSS_MAX_UNAUTH_PER_IP", "2"),
        "agent_inflight": ("AGENT_MOSS_MAX_AGENT_INFLIGHT", "8"),
        "rate_limit_qps": ("AGENT_MOSS_RATE_LIMIT_QPS", "100"),
        "max_connections": ("AGENT_MOSS_MAX_CONNECTIONS", "128"),
    }
    values: dict[str, str] = {}
    for name, (key, default) in keys.items():
        values[name] = moss_env.get(key, default if default is not None else "未设置")
    default_workers = max(32, cpu * 8)
    workers_raw = values["executor_workers"]
    try:
        workers = int(workers_raw)
    except ValueError:
        workers = default_workers
    findings: list[str] = []
    mem_total, mem_available = _mem_info()
    loadavg = _loadavg()
    if workers < default_workers:
        findings.append(
            f"EXECUTOR_WORKERS={workers} 低于本机默认值 {default_workers}"
            f"（CPU {cpu}，默认 max(32, CPU*8)）"
        )
    if values["slow_request_ms"] in ("0", ""):
        findings.append("SLOW_REQUEST_MS 为 0/空，慢请求告警被关闭，现场无法从日志定位")
    if values["disable_llm"] == "1":
        findings.append("DISABLE_LLM=1：L3 未启用，所有耗时只来自 L1/L2/排队")
    if loadavg:
        try:
            load1 = float(loadavg.split()[0])
            if load1 > cpu * 0.8:
                findings.append(
                    f"系统负载 {load1:.1f} 已超过 CPU {cpu} 核的 80%："
                    "当前机器接近饱和，加并发前先扩容或降低 L3 耗时"
                )
        except (ValueError, IndexError):
            pass
    if mem_total and mem_available is not None and mem_available / mem_total < 0.15:
        findings.append(
            f"可用内存仅 {mem_available} GB / {mem_total} GB："
            "高并发 + L3 长上下文有 OOM 风险，先确认内存余量"
        )
    # 并发链路一致性（2026-12）：池、线程池、连接层任何一层更小，都会被它先卡住。
    pool_biz = _int_or(values["pool_biz"], 16)
    proc_count = _int_or(values["workers"], 1)
    moss_conn = _int_or(values["max_connections"], 128)
    gate_pool = _int_or(gate_env.get("AGENT_GATE_POOL_BIZ"), 16)
    gate_conn = _int_or(gate_env.get("AGENT_GATE_MAX_CONNECTIONS"), 256)
    gate_moss_conn = _int_or(gate_env.get("AGENT_GATE_MOSS_MAX_CONNECTIONS"), 20)
    total_conc = pool_biz * proc_count
    if total_conc > moss_conn:
        findings.append(
            f"POOL_BIZ({pool_biz}) × 进程({proc_count}) = {total_conc} > "
            f"MAX_CONNECTIONS({moss_conn})：连接层会先拒绝，先把 MAX_CONNECTIONS 调到 ≥ {total_conc}"
        )
    if pool_biz > workers:
        findings.append(
            f"POOL_BIZ({pool_biz}) > EXECUTOR_WORKERS({workers})：放行后会在分析线程池排队"
        )
    if gate_pool > gate_conn:
        findings.append(
            f"AGENT_GATE_POOL_BIZ({gate_pool}) > AGENT_GATE_MAX_CONNECTIONS({gate_conn})："
            "AgentGate 连接层会先拒绝"
        )
    if gate_pool > gate_moss_conn:
        findings.append(
            f"AGENT_GATE_POOL_BIZ({gate_pool}) > AgentGate 转发连接池({gate_moss_conn})："
            "请求会在连接池等待；调大 AGENT_GATE_MOSS_MAX_CONNECTIONS"
        )
    moss_defaults = {
        "AGENT_MOSS_EXECUTOR_WORKERS": str(default_workers),
        "AGENT_MOSS_WORKERS": "1",
        # 兼容旧名 AGENT_MOSS_MAX_INFLIGHT 与实际生效的 POOL_BIZ 都列出
        "AGENT_MOSS_MAX_INFLIGHT": "16",
        "AGENT_MOSS_POOL_BIZ": "16",
        "AGENT_MOSS_POOL_REVIEW": "1",
        "AGENT_MOSS_POOL_OPS": "4",
        "AGENT_MOSS_POOL_HEALTH": "4",
        "AGENT_MOSS_MAX_UNAUTH_INFLIGHT": "4",
        "AGENT_MOSS_MAX_UNAUTH_PER_IP": "2",
        "AGENT_MOSS_MAX_AGENT_INFLIGHT": "8",
        "AGENT_MOSS_RATE_LIMIT_QPS": "100",
        "AGENT_MOSS_MAX_CONNECTIONS": "128",
        "AGENT_MOSS_LLM_TIMEOUT": "300 秒",
        "AGENT_MOSS_LLM_RETRIES": "2",
        "AGENT_MOSS_LLM_FAIL_MODE": "fail_open",
        "AGENT_MOSS_SLOW_REQUEST_MS": "1000",
        "AGENT_MOSS_DISABLE_LLM": "0",
        "AGENT_MOSS_DISABLE_LOGIC_RULES": "0",
        "AGENT_MOSS_SCENARIO": "未设置",
        "AGENT_MOSS_CHAIN_SCOPE": "system",
    }
    gate_defaults = {
        "AGENT_GATE_MOSS_TIMEOUT": "330 秒",
        "AGENT_GATE_MOSS_TIMEOUT_MS": "未设置",
        "AGENT_GATE_MOSS_MAX_RETRIES": "0",
        "AGENT_GATE_MOSS_MAX_CONNECTIONS": "20",
        "AGENT_GATE_POOL_BIZ": "16",
        "AGENT_GATE_POOL_READ": "8",
        "AGENT_GATE_POOL_OPS": "4",
        "AGENT_GATE_POOL_HEALTH": "4",
        "AGENT_GATE_MAX_CONNECTIONS": "256",
        "AGENT_GATE_MAX_INFLIGHT": "16",
        "AGENT_GATE_MAX_AGENT_INFLIGHT": "8",
        "AGENT_GATE_MAX_UNAUTH_INFLIGHT": "4",
        "AGENT_GATE_MAX_UNAUTH_PER_IP": "2",
        "AGENT_GATE_RATE_LIMIT_QPS": "100",
    }
    runtime_env = {
        "agent_moss": _runtime_env_view(moss_env, "AGENT_MOSS_", moss_defaults),
        "agent_gate": _runtime_env_view(gate_env, "AGENT_GATE_", gate_defaults),
    }
    return {
        "cpu_count": cpu,
        "cpu_model": _cpu_model(),
        "mem_gb": mem_total,
        "mem_available_gb": mem_available,
        "loadavg": _loadavg(),
        "env": values,
        "gate_env": gate_env,
        "runtime_env": runtime_env,
        "default_executor_workers": default_workers,
        "findings": findings,
    }


def _mem_info() -> tuple[float | None, float | None]:
    """本机内存总量 / 可用量（GB，标准库）。读不到返回 (None, None)。"""
    total = available = None
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    total = round(int(line.split()[1]) / 1024 / 1024, 1)
                elif line.startswith("MemAvailable:"):
                    available = round(int(line.split()[1]) / 1024 / 1024, 1)
    except (OSError, ValueError, IndexError):
        pass
    return total, available


def _cpu_model() -> str:
    """CPU 型号（/proc/cpuinfo，标准库）。读不到返回空串。"""
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except (OSError, IndexError):
        pass
    return ""


def _loadavg() -> str:
    """1/5/15 分钟系统负载。读不到返回空串。"""
    try:
        return " ".join(Path("/proc/loadavg").read_text().split()[:3])
    except OSError:
        return ""


def _int_or(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def capacity_estimate(db: dict, config: dict) -> dict:
    """估算单机容量、峰值在途与需要的机器数。

    容量 = 池并发 × 进程数 ÷ 单请求耗时；峰值用两个口径：
    - 最忙一分钟 / 60（分钟内平均 QPS）；
    - 最忙一秒的条数（瞬时突刺，可能超过池大小）。
    机器数 = 峰值在途 ÷ 单机总并发 × 1.3（余量）。
    """
    env = config.get("env") or {}
    gate_env = config.get("gate_env") or {}
    pool_biz = _int_or(env.get("pool_biz"), 16)
    processes = _int_or(env.get("workers"), 1)
    moss_concurrency = max(1, pool_biz * processes)
    # 实际能同时处理的请求 = 多层闸门的最小值。只算 POOL_BIZ 会把
    # AgentGate 业务池的瓶颈漏掉，导致容量和拒绝率被高估。
    limits = {
        "AgentMoss 业务池": max(1, moss_concurrency),
        "AgentMoss 连接层": _int_or(env.get("max_connections"), 128),
        "AgentMoss 线程池": _int_or(
            env.get("executor_workers"),
            _int_or(config.get("default_executor_workers"), 64),
        ),
    }
    if gate_env:
        # Gate 没部署（env 为空）时不能套用它的默认池，否则会把纯 Moss
        # 部署的容量低估成 16。
        limits["AgentGate 业务池"] = _int_or(gate_env.get("AGENT_GATE_POOL_BIZ"), 16)
        # 每个 Gate 请求自带一个 httpx client（review 需要移交所有权），
        # 该值是**单请求**的池上限，不是全局并发闸门 —— 只有 analyze 一次
        # 连接，所以它实际不构成瓶颈。保留展示，但不参与 min() 计算。
        limits["AgentGate 转发连接池"] = _int_or(
            gate_env.get("AGENT_GATE_MOSS_MAX_CONNECTIONS"), 20,
        )
    _NON_BINDING = {"AgentGate 转发连接池"}
    binding = {k: v for k, v in limits.items() if v > 0 and k not in _NON_BINDING}
    bottleneck = min(binding, key=binding.get) if binding else "未知"
    positive = {k: v for k, v in limits.items() if v > 0}
    total_concurrency = max(1, positive[bottleneck] if positive else moss_concurrency)
    avg_ms = (db.get("duration") or {}).get("avg_ms")
    per_req_sec = (avg_ms or 0) / 1000.0
    estimated_qps = (
        round(total_concurrency / per_req_sec, 1) if per_req_sec > 0 else None
    )
    peak_minute = _int_or(db.get("peak_minute_count"), 0)
    peak_second = _int_or(db.get("peak_second_count"), 0)
    hourly = db.get("hourly") or []
    busiest = max(hourly, key=lambda x: x["count"]) if hourly else None
    peak_qps = round(peak_minute / 60.0, 2) if peak_minute else None
    peak_avg_ms = (busiest or {}).get("avg_ms") or avg_ms
    peak_inflight = (
        round(peak_qps * peak_avg_ms / 1000.0, 1)
        if peak_qps and peak_avg_ms else None
    )
    needed_machines = None
    if peak_inflight and total_concurrency:
        needed_machines = max(1, math.ceil(peak_inflight / total_concurrency * 1.3))
    return {
        "pool_biz": pool_biz,
        "processes": processes,
        "moss_concurrency": moss_concurrency,
        "total_concurrency": total_concurrency,
        "effective_concurrency": total_concurrency,
        "limits": limits,
        "bottleneck": bottleneck,
        "avg_ms": avg_ms,
        "estimated_qps": estimated_qps,
        "peak_minute_count": peak_minute,
        "peak_second_count": peak_second,
        "peak_qps": peak_qps,
        "peak_inflight": peak_inflight,
        "needed_machines": needed_machines,
    }


def reject_summary(health: list[dict], log: dict) -> dict:
    """汇总准入拒绝：累计值（health）+ 采样窗口增量（两次采样相减）+ 日志条数。"""
    totals = {"busy": 0, "rate_limited": 0}
    window = {"busy": 0, "rate_limited": 0}
    if health:
        last = health[-1].get("rejected") or {}
        totals = {k: _int_or(last.get(k), 0) for k in totals}
    if len(health) >= 2:
        first = health[0].get("rejected") or {}
        last = health[-1].get("rejected") or {}
        for k in window:
            window[k] = max(0, _int_or(last.get(k), 0) - _int_or(first.get(k), 0))
    log_lines = _int_or(log.get("reject_lines"), 0)
    log_suppressed = _int_or(log.get("reject_suppressed"), 0)
    return {
        "total_busy": totals["busy"],
        "total_rate_limited": totals["rate_limited"],
        "window_busy": window["busy"],
        "window_rate_limited": window["rate_limited"],
        "log_lines": log_lines,
        "log_total": log_lines + log_suppressed,
        "log_by_pool": log.get("reject_by_pool") or {},
        "health_available": bool(health),
    }


def recommend_config(config: dict, db: dict) -> list[dict]:
    """按 CPU / 内存 / L3 占比给出并发参数的推荐值（经验值，只给差异项）。

    依据 SELF_SECURITY.md 7.1/7.2 的实测曲线：纯 L1/L2 时并发超过 CPU 负荷
    只增加延迟；L3 占比高（等 I/O）时才值得把并发开到 4×CPU。多进程是提升
    吞吐的主要手段（1→4 worker 实测吞吐约翻倍）。
    """
    cpu = max(1, _int_or(config.get("cpu_count"), 1))
    env = config.get("env") or {}
    gate_env = config.get("gate_env") or {}
    total = _int_or(db.get("total"), 0)
    l3 = db.get("l3_summary") or {}
    l3_ratio = (_int_or(l3.get("called"), 0) / total) if total else 0.0
    recs: list[dict] = []

    def add(key: str, raw, default: int, recommended: int, reason: str) -> None:
        cur = _int_or(raw, default)
        if cur != recommended:
            recs.append({
                "key": key,
                "current": f"{cur}" + ("" if str(raw).strip() else "（默认）"),
                "recommended": str(recommended),
                "reason": reason,
            })

    factor = 4 if l3_ratio >= 0.5 else 2
    rec_biz = max(8, min(64, cpu * factor))
    add(
        "AGENT_MOSS_POOL_BIZ", env.get("pool_biz"), 16, rec_biz,
        f"CPU {cpu} 核、L3 占比 {l3_ratio:.0%} → 建议 {factor}×CPU；"
        "纯 L1/L2 时并发再高只增延迟",
    )
    default_exec = max(32, cpu * 8)
    add(
        "AGENT_MOSS_EXECUTOR_WORKERS", env.get("executor_workers"), default_exec,
        default_exec, "线程池与 CPU 匹配（max(32, CPU×8)）；放行后的请求在这里执行",
    )
    rec_procs = 1 if cpu <= 4 else min(4, max(1, cpu // 2))
    add(
        "AGENT_MOSS_WORKERS", env.get("workers"), 1, rec_procs,
        f"CPU {cpu} 核 → 建议 {rec_procs} 个 worker；多进程是提升吞吐的主要手段"
        "（每进程独立配额/线程池）",
    )
    add(
        "AGENT_MOSS_MAX_UNAUTH_INFLIGHT", env.get("unauth_inflight"), 4,
        max(2, min(8, cpu // 2)),
        "未认证请求没有身份，只能给很小的全局额度",
    )
    add(
        "AGENT_MOSS_MAX_AGENT_INFLIGHT", env.get("agent_inflight"), 8,
        max(4, rec_biz // 2),
        "单 agent 不超过路径池的一半，避免一个 agent 打满",
    )
    add(
        "AGENT_GATE_POOL_BIZ", gate_env.get("AGENT_GATE_POOL_BIZ"), 16, rec_biz,
        "与 AgentMoss POOL_BIZ 对齐；Gate 放进来、Moss 拒掉等于没放",
    )
    return recs


def build_conclusions(db: dict, health: list[dict], log: dict, config: dict) -> list[str]:
    c: list[str] = []
    # 先把「是否在拒绝请求」放最前面：服务没崩不等于扛住了。
    rej = reject_summary(health, log)
    cap = capacity_estimate(db, config)
    if rej["window_busy"] > 0 or rej["window_rate_limited"] > 0:
        c.append(
            f"⚠️ health 采样窗口内新增拒绝：并发 {rej['window_busy']} 次、"
            f"限流 {rej['window_rate_limited']} 次 —— 服务没有崩，但请求被直接拒绝了。"
        )
    elif rej["total_busy"] > 0 or rej["total_rate_limited"] > 0:
        c.append(
            f"进程启动以来累计拒绝：并发 {rej['total_busy']} 次、"
            f"限流 {rej['total_rate_limited']} 次（本采样窗口无新增）。"
        )
    elif rej["log_total"] > 0:
        c.append(f"日志中有 {rej['log_total']} 条准入拒绝记录（health 计数不可用或进程已重启）。")
    elif rej["health_available"] or log.get("path"):
        c.append("health 与日志均未观察到准入拒绝。")
    else:
        c.append("health 与日志都不可用：无法判断是否发生准入拒绝。")
    if rej["log_by_pool"]:
        pool_text = "、".join(f"{k}={v}" for k, v in sorted(rej["log_by_pool"].items()))
        c.append(f"日志拒绝分布（限频前的逐条记录）：{pool_text}。")
    if cap["estimated_qps"]:
        c.append(
            f"容量估算：有效并发 {cap['total_concurrency']}（瓶颈：{cap['bottleneck']}；"
            f"Moss 池 {cap['pool_biz']}×{cap['processes']}）÷ "
            f"平均分析 {fmt_ms(cap['avg_ms'])} ≈ {cap['estimated_qps']} 请求/秒；"
            "实际流量持续高于此值会出现 503（准入层不排队）。"
        )
    if cap["peak_qps"] is not None:
        c.append(
            f"峰值流量：最忙一分钟 {cap['peak_minute_count']} 条（约 {cap['peak_qps']} QPS），"
            f"峰值在途约 {cap['peak_inflight']} 个；"
            + (
                f"按 1.3 余量约需 {cap['needed_machines']} 台同规格机器。"
                if cap["needed_machines"] else ""
            )
        )
    if cap["peak_second_count"] and cap["peak_second_count"] > cap["total_concurrency"]:
        c.append(
            f"最忙一秒 {cap['peak_second_count']} 条 > 当前总并发 {cap['total_concurrency']}："
            "瞬时突刺会触发 503，客户端短重试可吸收；持续高峰仍需扩容。"
        )
    hourly = [
        h for h in (db.get("hourly") or [])
        if h.get("count") and (h.get("p95_ms") or 0) > 0
    ]
    if len(hourly) >= 6:
        ranked = sorted(hourly, key=lambda h: h["count"])
        low_p95 = statistics.mean([h["p95_ms"] for h in ranked[:3]])
        high_p95 = statistics.mean([h["p95_ms"] for h in ranked[-3:]])
        if low_p95 and high_p95 >= low_p95 * 1.5:
            c.append(
                f"高流量时段 P95 约 {high_p95:.0f}ms，低流量约 {low_p95:.0f}ms："
                "耗时随流量上升，下游（LLM/连接池）可能在排队；"
                "先确认 LLM 并发配额，或在测试环境做阶梯压测找拐点。"
            )
        else:
            c.append(
                f"高/低流量时段 P95 接近（{high_p95:.0f}ms vs {low_p95:.0f}ms）："
                "慢更像单次模型/上下文，不是并发排队。"
            )
    total = int(db.get("total") or 0)
    l3c = (health[-1] if health else {}).get("l3_concurrency") or {}
    if l3c:
        c.append(
            f"L3 并发观测：当前上限 {l3c.get('limit') or '不限'}，"
            f"建议 {l3c.get('suggested')}（模式 {l3c.get('mode')}，"
            f"窗口 {l3c.get('window_sec')}s，样本 {l3c.get('samples')}）"
        )
    async_health = (health[-1] if health else {}).get("l3_async") or {}
    async_db = db.get("l3_async") or {}
    if async_health.get("enabled"):
        counts = async_health.get("counts") or {}
        a_pending = int(counts.get("pending") or 0)
        a_running = int(counts.get("running") or 0)
        a_max = int(async_health.get("queue_max") or 0)
        c.append(
            f"L3 异步审计已开启：待处理 {a_pending}、执行中 {a_running}"
            f"（worker {async_health.get('workers')}，队列上限 {a_max or '不限'}）"
        )
        if a_max and a_pending + a_running >= a_max * 0.8:
            c.append(
                f"⚠️ 异步 L3 队列接近上限（{a_pending + a_running}/{a_max}）："
                "继续增长会把最旧任务标记失败（queue_full）；先看单任务耗时和 worker 数。"
            )
    elif async_health:
        c.append(
            "L3 异步审计未开启（AGENT_MOSS_L3_ASYNC=0）：L1/L2 未命中时仍同步等待 L3。"
        )
    if async_db.get("available") and async_db.get("enqueued"):
        a_decisions = async_db.get("decisions") or {}
        a_done = int(async_db.get("done") or 0)
        a_pending = int(async_db.get("pending") or 0)
        a_deny = int(a_decisions.get("Deny", 0) or 0)
        a_error = int(async_db.get("errors") or 0)
        text = (
            f"L3 异步审计结果：已完成 {a_done} 条"
            f"（Allow {int(a_decisions.get('Allow', 0) or 0)} / Deny {a_deny}"
            f" / error {a_error}），待回填 {a_pending}；"
            f"平均异步耗时 {fmt_ms(async_db.get('avg_duration_ms'))}"
        )
        if async_db.get("avg_total_duration_ms") is not None:
            text += (
                f"，实时平均 {fmt_ms((db.get('duration') or {}).get('avg_ms'))}"
                f"、含异步等效总耗时 {fmt_ms(async_db['avg_total_duration_ms'])}"
            )
        c.append(text + "。")
        if a_deny:
            c.append(
                f"⚠️ 有 {a_deny} 条异步 L3 判 Deny 但实时已放行（仅审计，不阻断）："
                "必须人工复核；如果需要阻断，请评估切回同步 L3 或调整 L1/L2 规则。"
            )
    repeats = db.get("action_repeats") or {}
    if repeats.get("repeat_rows"):
        c.append(
            f"动作重复：{repeats['repeat_rows']} 条请求"
            f"（{pct(repeats['repeat_rows'], total)}）是重复动作；"
            f"如果开启只读动作缓存，理论上最多减少约 {repeats['readonly_hit_upper']} 次 "
            f"L3 调用（占 {pct(repeats['readonly_hit_upper'], total)}）；"
            "实际收益还受只读白名单/TTL 限制"
        )
        if repeats.get("deny_rows"):
            c.append(
                f"重复动作里有 {repeats['deny_rows']} 条 Deny，这些不会进缓存（避免误报复用）"
            )
    dur = db.get("duration") or {}
    l3 = db.get("l3_summary") or {}
    p95 = dur.get("p95_ms")
    avg = dur.get("avg_ms")
    if total <= 0:
        c.append("时间范围内没有 tool_calls，无法判断性能。")
        return c
    called = int(l3.get("called") or 0)
    not_called = int(l3.get("not_called") or 0)
    unknown = int(l3.get("unknown") or 0)
    if called > 0 and called / total >= 0.5:
        c.append(
            f"L3 实际调用 {called} 条，占总记录 {total} 的 {pct(called,total)}；"
            f"平均耗时 {fmt_ms(avg)}、P95 {fmt_ms(p95)}：L3 是主要耗时候选。"
        )
    elif not_called > 0 and not_called / total >= 0.5:
        c.append(
            f"L3 未实际调用 {not_called} 条，占总记录 {total} 的 {pct(not_called,total)}；"
            f"实际调用 {called} 条（{pct(called,total)}），未知 {unknown} 条（{pct(unknown,total)}）。"
            "L3 不是主要耗时来源。"
        )
    else:
        c.append(
            f"L3 结局数据不足：实际调用 {called} 条、未实际调用 {not_called} 条、未知 {unknown} 条；"
            "不能仅凭平均耗时判定 L3 占比。"
        )
    if avg and p95 and p95 >= avg * 2:
        c.append(
            f"P95（{fmt_ms(p95)}）远高于平均（{fmt_ms(avg)}）："
            "意思是 95% 请求不超过 P95，但少数请求特别慢，把平均值也拉高了；"
            "应同时看 P95/P99/最大耗时，不要只看平均值。"
        )
    queues = [
        float(s["executor_queue"]) for s in health
        if s.get("executor_queue") is not None
    ]
    if queues:
        qmax = max(queues)
        qavg = statistics.mean(queues)
        if qmax <= 0:
            c.append(
                f"health 采样 {len(queues)} 次，executor_queue 最大 {qmax:.0f}、平均 {qavg:.1f}："
                "本次采样窗口没有观察到线程池排队；这不等于高峰不排队，若客户在高峰出现 18s，"
                "请把 --sample-seconds 调大或在高峰重跑。"
            )
        else:
            c.append(
                f"health 采样 {len(queues)} 次，executor_queue 最大 {qmax:.0f}、平均 {qavg:.1f}："
                "观察到线程池排队，优先增加 AGENT_MOSS_EXECUTOR_WORKERS 或降低单请求耗时。"
            )
    else:
        c.append("health 采样不可用：无法判断当前是否排队；请确认 AgentMoss health 端口可访问。")
    if log.get("slow_lines"):
        q = log.get("avg_queue_ms")
        w = log.get("avg_work_ms")
        if q is not None and w is not None:
            c.append(f"慢请求日志：排队均值 {fmt_ms(q)}、计算均值 {fmt_ms(w)}。")
            if q > w:
                c.append("慢请求以排队为主：优先扩线程池/降低单请求耗时，而不是只扩模型配额。")
            else:
                c.append("慢请求以计算为主：优先查 L3 模型/单次分析耗时。")
    elif log.get("path"):
        c.append("未在日志中找到慢请求告警：检查日志级别/轮转/是否跑错进程。")
    else:
        c.append("未找到 AgentMoss 日志：排队拆分只能依赖 health 采样。")
    slow_types = db.get("slow_action_types") or []
    if slow_types:
        top = "、".join(
            f"{row['action_type'] or '未知'}(平均{fmt_ms(row['avg_ms'])}, 最大{fmt_ms(row['max_ms'])})"
            for row in slow_types[:5]
        )
        c.append(f"最慢 action_type：{top}。先看这些工具是否集中在 L3/形式化/大脚本。")
    formal_stats = db.get("formal_comparison") or {}
    formal = int(formal_stats.get("formal_count") or 0)
    if formal:
        f_p95 = formal_stats.get("formal_p95_ms")
        n_p95 = formal_stats.get("non_formal_p95_ms")
        f_avg = formal_stats.get("formal_avg_ms")
        n_avg = formal_stats.get("non_formal_avg_ms")
        if f_p95 is not None and n_p95 is not None:
            ratio = f_p95 / n_p95 if n_p95 else None
            if ratio is not None and ratio >= 1.5:
                c.append(
                    f"形式化命中请求 P95 {fmt_ms(f_p95)} vs 非形式化 {fmt_ms(n_p95)}，"
                    f"高 {ratio:.1f} 倍：形式化是可疑拖慢项。"
                    "建议在测试环境对比关闭 L2.2-stateful 前后耗时；脚本无法从 DB 直接证明锁争用。"
                )
            else:
                c.append(
                    f"形式化命中请求 P95 {fmt_ms(f_p95)} vs 非形式化 {fmt_ms(n_p95)}，"
                    "没有明显更高；当前数据不支持“形式化是主要瓶颈”。"
                )
        else:
            c.append(
                f"形式化命中 {formal} 条，平均 {fmt_ms(f_avg)}；"
                "形式化/非形式化 P95 有一侧样本不足，暂不能下结论。"
            )
    if config.get("findings"):
        for finding in config["findings"]:
            if "DISABLE_LLM" in finding and called > 0:
                c.append(
                    "当前进程 DISABLE_LLM=1，但 DB 中有 L3 历史记录；"
                    "本次耗时统计混合了不同配置，建议按时间段拆分后再比较。"
                )
            else:
                c.append(finding)
    return c


def overall_conclusion(db: dict, health: list[dict], log: dict, config: dict) -> str:
    """给负责人看的总结：拒绝了多少、当前配置能撑多少、建议怎么扩。"""
    rej = reject_summary(health, log)
    cap = capacity_estimate(db, config)
    total = int(db.get("total") or 0)
    dur = db.get("duration") or {}
    avg = dur.get("avg_ms")
    p95 = dur.get("p95_ms")
    max_ms = dur.get("max_ms")
    l3 = db.get("l3_summary") or {}
    called = int(l3.get("called") or 0)
    queues = [
        float(s["executor_queue"]) for s in health
        if s.get("executor_queue") is not None
    ]
    qmax = max(queues) if queues else None
    parts: list[str] = []

    # 1) 拒绝情况
    if rej["window_busy"] > 0:
        parts.append(
            f"本次采样窗口内已有 {rej['window_busy']} 次请求因为"
            "「同时处理的请求数达到上限」被直接拒绝"
        )
    elif rej["total_busy"] > 0:
        parts.append(
            f"服务启动以来累计有 {rej['total_busy']} 次请求因为"
            "「同时处理的请求数达到上限」被直接拒绝（本采样窗口没有新增）"
        )
    elif rej["log_total"] > 0:
        parts.append(
            f"日志中记录了 {rej['log_total']} 次请求被直接拒绝"
            "（拒绝计数不可用或进程已重启）"
        )
    else:
        parts.append(
            "本次没有观察到请求被直接拒绝"
            "（旧版本没有拒绝计数，升级后才能精确统计）"
        )

    # 2) 当前能力 vs 实际流量
    if cap["estimated_qps"] and cap["peak_qps"] is not None:
        parts.append(
            f"当前配置最多同时处理 {cap['total_concurrency']} 个请求"
            f"（{cap['processes']} 个进程 × 每进程 {cap['pool_biz']} 个），"
            f"按平均每次分析 {fmt_sec(cap['avg_ms'])}计算，每秒最多处理约 "
            f"{cap['estimated_qps']} 个请求；实际高峰约每秒 {cap['peak_qps']} 个"
            f"（最忙一分钟 {cap['peak_minute_count']} 条），"
            f"高峰时同时有约 {cap['peak_inflight']} 个请求在办"
        )
        required = (
            int(math.ceil(cap["peak_inflight"] * 1.3))
            if cap["peak_inflight"] else 0
        )
        if required and required > cap["total_concurrency"]:
            per_proc = int(math.ceil(required / max(1, cap["processes"])))
            parts.append(
                f"按 1.3 倍余量，建议把总并发提高到至少 {required} 个："
                f"如果保持 1 台服务器，需要把每进程并发从 {cap['pool_biz']} "
                f"提到约 {per_proc}；"
                f"如果保持当前配置不变，则需要约 {cap['needed_machines']} 台同规格服务器"
            )
            parts.append(
                "扩容前先和大模型服务方确认能承受同样的并发，"
                "否则排队会从 AgentMoss 转移到模型侧"
            )
        else:
            parts.append("当前并发配置足以覆盖高峰流量，暂时不需要扩容")
        if (
            cap["peak_second_count"]
            and cap["peak_second_count"] > cap["total_concurrency"]
        ):
            parts.append(
                f"最忙一秒到达 {cap['peak_second_count']} 个请求，"
                f"超过当前最多同时处理的 {cap['total_concurrency']} 个，"
                "瞬时高峰也会被拒绝；建议客户端短重试，并适当提高并发"
            )
    else:
        parts.append(
            "缺少流量或耗时数据，无法判断当前配置够不够；"
            "先用 --since 指定时间范围或确认数据库路径"
        )

    # 3) 慢的主要原因
    if total > 0:
        if called and called / total >= 0.5:
            parts.append(
                f"当前主要耗时来自 L3 大模型分析（占 {pct(called, total)} 的请求），"
                f"平均每次 {fmt_sec(avg)}、95% 的请求在 {fmt_sec(p95)}内；"
                "把单次分析耗时降下来，同样的服务器能支撑的流量会成倍提升"
            )
        elif qmax is not None and qmax > 0:
            parts.append(
                f"分析线程池出现排队（最多 {qmax:.0f} 个），"
                "优先增加 AGENT_MOSS_EXECUTOR_WORKERS 或降低单次分析耗时"
            )
        elif p95 and avg and p95 >= avg * 2:
            parts.append(
                f"主要问题是少数请求特别慢（95% 在 {fmt_sec(p95)} 内、"
                f"最慢 {fmt_sec(max_ms)}），先查最慢的几类工具"
            )
        elif avg:
            parts.append(
                f"目前没有发现 L3、线程池排队是主要瓶颈，"
                f"平均每次分析 {fmt_sec(avg)}"
            )
    elif not cap["estimated_qps"]:
        parts.append("时间范围内没有记录，先指定正确的数据库或时间范围")

    # 4) L3 异步审计（如果开启）：只审计、不阻断，Deny 需要人工看。
    async_db = db.get("l3_async") or {}
    if async_db.get("available") and async_db.get("done"):
        a_deny = int((async_db.get("decisions") or {}).get("Deny", 0) or 0)
        if a_deny:
            parts.append(
                f"另有 {a_deny} 条请求被异步 L3 判为高风险，"
                "但异步模式只审计、未阻断，需要人工复核"
            )
        else:
            parts.append(
                f"异步 L3 已审计 {int(async_db.get('done') or 0)} 条，未发现高风险"
            )
    return "；".join(parts) + "。"


def render_markdown(report: dict) -> str:
    db = report.get("db_stats") or {}
    dur = db.get("duration") or {}
    cfg = report.get("config") or {}
    runtime = cfg.get("runtime_env") or {}
    moss_runtime = runtime.get("agent_moss") or {}
    gate_runtime = runtime.get("agent_gate") or {}
    log = report.get("log") or {}
    health = report.get("health_samples") or []
    lines = [
        "# AgentMoss 性能/误报健康报告",
        "",
        f"- 生成时间：{report['generated_at']}",
        f"- 脚本版本：{report['script_version']}",
        f"- DB：{db.get('db') or report.get('db_path') or '未找到'}",
        f"- 统计范围：{report.get('since') or '全部'}",
        "",
        "## 1. 运行配置",
        "",
        f"- CPU：{cfg.get('cpu_count')} 核"
        + (f"（{cfg.get('cpu_model')}）" if cfg.get("cpu_model") else ""),
        f"- 内存：{cfg.get('mem_gb') if cfg.get('mem_gb') is not None else '未知'} GB"
        + (f"（可用 {cfg['mem_available_gb']} GB）"
           if cfg.get("mem_available_gb") is not None else ""),
        f"- 系统负载（1/5/15 分钟）：{cfg.get('loadavg') or '未知'}",
        f"- AgentMoss PID：{report.get('moss_pid') or '未找到'} | "
        f"AgentGate PID：{report.get('gate_pid') or '未找到'}",
        f"- AgentMoss：LLM_TIMEOUT={moss_runtime.get('AGENT_MOSS_LLM_TIMEOUT')} | "
        f"LLM_RETRIES={moss_runtime.get('AGENT_MOSS_LLM_RETRIES')} | "
        f"DISABLE_LLM={moss_runtime.get('AGENT_MOSS_DISABLE_LLM')} | "
        f"EXECUTOR_WORKERS={moss_runtime.get('AGENT_MOSS_EXECUTOR_WORKERS')}",
        f"- AgentGate：MOSS_TIMEOUT={gate_runtime.get('AGENT_GATE_MOSS_TIMEOUT')} | "
        f"MOSS_MAX_RETRIES={gate_runtime.get('AGENT_GATE_MOSS_MAX_RETRIES')}",
        "",
        "## 2. 请求与耗时",
        "",
        f"- 总请求：{db.get('total', 0)}，决策：{db.get('decisions', {})}",
        f"- 平均：{fmt_ms(dur.get('avg_ms'))}，P50：{fmt_ms(dur.get('p50_ms'))}，"
        f"P95：{fmt_ms(dur.get('p95_ms'))}，P99：{fmt_ms(dur.get('p99_ms'))}，最大：{fmt_ms(dur.get('max_ms'))}",
        f"- >1s / >5s / >10s / >30s / >60s / >300s："
        f"{dur.get('over_1s', 0)} / {dur.get('over_5s', 0)} / {dur.get('over_10s', 0)} / "
        f"{dur.get('over_30s', 0)} / {dur.get('over_60s', 0)} / {dur.get('over_300s', 0)}",
        "",
        "> **指标说明：**",
        "> - **平均**：所有请求耗时相加 ÷ 请求数。少数超时会把平均值拉高。",
        "> - **P50**：把请求耗时从小到大排序，第 50% 位置的值；即一半请求比它快、一半比它慢。",
        "> - **P95**：95% 的请求耗时 ≤ 这个值，剩下 5% 比它更慢；看大多数用户体验，排除最慢的 5%。",
        "> - **P99**：99% 的请求耗时 ≤ 这个值，剩下 1% 比它更慢；看长尾/极端慢请求。",
        "> - **最大**：最慢的一条请求。",
        ">",
        "> 所以 P95 远高于平均，表示“大多数请求不算太慢，但少数请求特别慢”，"
        "不能理解成“每条请求都要 301.7ms”。排查时要同时看 P50（典型）、P95（大多数）、P99/最大（长尾）。",
        "",
        "## 3. L3 占比",
        "",
        f"- 总记录：{db.get('total', 0)} 条",
        f"- L3 实际调用：{db.get('l3_summary', {}).get('called', 0)} 条"
        f"（{pct(int(db.get('l3_summary', {}).get('called', 0) or 0), int(db.get('total') or 0))}）",
        f"- L3 未实际调用：{db.get('l3_summary', {}).get('not_called', 0)} 条"
        f"（{pct(int(db.get('l3_summary', {}).get('not_called', 0) or 0), int(db.get('total') or 0))}）",
        f"- L3 未知：{db.get('l3_summary', {}).get('unknown', 0)} 条"
        f"（{pct(int(db.get('l3_summary', {}).get('unknown', 0) or 0), int(db.get('total') or 0))}）",
        "",
        "> `实际调用` = 真正发起了 LLM 请求；`未实际调用` = L1/L2 已短路、L3 被跳过或熔断，"
        "没有发 LLM 请求；`未知` = 旧记录没有 l3_outcome 字段。百分比的分母都是总记录数。",
    ]
    for row in db.get("l3_outcomes") or []:
        lines.append(f"- {row['outcome']}：{row['count']} 条，平均 {fmt_ms(row['avg_ms'])}")
    lines += ["", "## 4. 层与慢请求", ""]
    for key, val in (db.get("layers") or {}).items():
        lines.append(f"- {key}：{val.get('count', 0)} 条，平均 {fmt_ms(val.get('avg_ms'))}，P95 {fmt_ms(val.get('p95_ms'))}")
    formal = db.get("formal_comparison") or {}
    if formal.get("formal_count"):
        lines.append(
            f"- 形式化对比：命中 {formal.get('formal_count')} 条，P95 {fmt_ms(formal.get('formal_p95_ms'))}；"
            f"非形式化 {formal.get('non_formal_count')} 条，P95 {fmt_ms(formal.get('non_formal_p95_ms'))}"
        )
    for row in (db.get("slow_action_types") or [])[:5]:
        lines.append(
            f"- 慢 action_type：{row.get('action_type') or '未知'}，{row.get('count')} 条，"
            f"平均 {fmt_ms(row.get('avg_ms'))}，最大 {fmt_ms(row.get('max_ms'))}"
        )
    if health:
        qmax = max((s.get("executor_queue") or 0) for s in health)
        qavg = statistics.mean([(s.get("executor_queue") or 0) for s in health])
        lines.append(
            f"- health 采样 {len(health)} 次，executor_queue 最大 {qmax:.0f}、平均 {qavg:.1f}；"
            f"状态：{health[-1].get('status')}"
        )
    lines.append(f"- 慢请求日志：{log.get('slow_lines', 0)} 条"
                 f"（排队均值 {fmt_ms(log.get('avg_queue_ms'))}，计算均值 {fmt_ms(log.get('avg_work_ms'))}）")
    rej = reject_summary(health, log)
    cap = capacity_estimate(db, cfg)
    lines += ["", "## 5. 准入拒绝与容量", ""]
    lines.append(
        f"- health 进程累计拒绝（重启归零）：并发 {rej['total_busy']} 次，"
        f"限流 {rej['total_rate_limited']} 次"
    )
    lines.append(
        f"- health 采样窗口新增：并发 {rej['window_busy']} 次，"
        f"限流 {rej['window_rate_limited']} 次"
    )
    lines.append(
        f"- 日志拒绝记录：{rej['log_lines']} 条"
        f"（另有 {log.get('reject_suppressed', 0)} 条被限频合并统计）"
    )
    if rej["log_by_pool"]:
        lines.append(
            "- 按池分布：" + "、".join(
                f"{k}={v}" for k, v in sorted(rej["log_by_pool"].items())
            )
        )
    if cap["estimated_qps"]:
        lines.append(
            f"- 容量估算：有效并发 {cap['total_concurrency']}（瓶颈：{cap['bottleneck']}；"
            f"Moss 池 {cap['pool_biz']}×{cap['processes']}）÷ "
            f"平均分析 {fmt_ms(cap['avg_ms'])} ≈ **{cap['estimated_qps']} 请求/秒**"
        )
    else:
        lines.append("- 容量估算：缺少平均分析耗时（DB 无数据），无法估算")
    if cap.get("peak_qps") is not None:
        lines.append(
            f"- 峰值流量：最忙一分钟 {cap['peak_minute_count']} 条"
            f"（约 {cap['peak_qps']} QPS），峰值在途约 {cap['peak_inflight']} 个"
        )
    if cap.get("needed_machines"):
        lines.append(
            f"- 机器建议：按 1.3 余量约需 **{cap['needed_machines']} 台**同规格机器"
        )
    if cap.get("peak_second_count"):
        lines.append(
            f"- 瞬时峰值：最忙一秒 {cap['peak_second_count']} 条；"
            f"当前总并发 {cap['total_concurrency']}"
        )
    l3c = (health[-1] if health else {}).get("l3_concurrency") or {}
    if l3c:
        lines.append(
            f"- L3 并发：当前上限 {l3c.get('limit') or '不限'}，"
            f"在途 {l3c.get('in_flight')}，建议 {l3c.get('suggested')}"
            f"（{l3c.get('mode')}，样本 {l3c.get('samples')}）"
        )
    async_health = (health[-1] if health else {}).get("l3_async") or {}
    async_db = db.get("l3_async") or {}
    if async_health.get("enabled"):
        counts = async_health.get("counts") or {}
        lines.append(
            f"- L3 异步审计：已开启，待处理 {int(counts.get('pending') or 0)}、"
            f"执行中 {int(counts.get('running') or 0)}"
            f"（worker {async_health.get('workers')}，队列上限 "
            f"{async_health.get('queue_max') or '不限'}）"
        )
    elif async_health:
        lines.append(
            "- L3 异步审计：未开启（AGENT_MOSS_L3_ASYNC=0），L3 仍同步等待"
        )
    if async_db.get("available") and async_db.get("enqueued"):
        a_decisions = async_db.get("decisions") or {}
        a_deny = int(a_decisions.get("Deny", 0) or 0)
        line = (
            f"- 异步 L3 结果：已完成 {int(async_db.get('done') or 0)} 条"
            f"（Allow {int(a_decisions.get('Allow', 0) or 0)} / Deny {a_deny}"
            f" / error {int(async_db.get('errors') or 0)}），"
            f"待回填 {int(async_db.get('pending') or 0)}；"
            f"平均异步耗时 {fmt_ms(async_db.get('avg_duration_ms'))}"
        )
        if async_db.get("avg_total_duration_ms") is not None:
            line += f"，含异步等效总耗时 {fmt_ms(async_db['avg_total_duration_ms'])}"
        lines.append(line)
        if a_deny:
            lines.append(
                f"- ⚠️ 异步 L3 判 Deny {a_deny} 条：实时请求已放行（仅审计），需人工复核"
            )
    repeats = db.get("action_repeats") or {}
    if repeats.get("repeat_rows"):
        lines.append(
            f"- 动作重复：{repeats['repeat_rows']} 条请求是重复动作；"
            f"只读动作缓存理论上最多减少 {repeats['readonly_hit_upper']} 次 L3 调用"
            f"（占 {pct(repeats['readonly_hit_upper'], int(db.get('total') or 0))}）"
        )
        if repeats.get("deny_rows"):
            lines.append(
                f"- 重复动作中的 Deny：{repeats['deny_rows']} 条（不会进缓存）"
            )
    lines += [
        "",
        "> 准入层是**快速拒绝**（不排队）：池满立即 503。"
        "「服务没崩」不等于「并发扛住了」——以拒绝计数为准。",
        "",
        "## 6. 误报健康度",
        "",
    ]
    for row in db.get("deny_risk_types") or []:
        lines.append(f"- Deny {row['risk_type'] or 'unknown'}：{row['count']} 条")
    lines += [
        "",
        "> 完整误报逐条分类请使用 collect_fp_evidence.py 生成证据包。",
        "",
        "## 7. 配置推荐",
        "",
    ]
    recs = report.get("recommendations") or []
    if recs:
        for r in recs:
            lines.append(
                f"- `{r['key']}`：当前 {r['current']} → 建议 **{r['recommended']}**"
                f"（{r['reason']}）"
            )
    else:
        lines.append("- 当前关键并发参数与本机配置匹配，无调整建议。")
    lines += ["", "## 8. 结论", ""]
    for item in report.get("conclusions") or []:
        lines.append(f"- {item}")
    if report.get("overall_conclusion"):
        lines += [
            "",
            "## 9. 总结（给负责人看）",
            "",
            f"**{report['overall_conclusion']}**",
        ]
    return "\n".join(lines) + "\n"


def print_console_report(report: dict) -> None:
    """终端摘要：分块、短行、带结论，避免一整屏长句。"""
    db = report.get("db_stats") or {}
    dur = db.get("duration") or {}
    l3 = db.get("l3_summary") or {}
    health = report.get("health_samples") or []
    log = report.get("log") or {}
    config = report.get("config") or {}
    total = int(db.get("total") or 0)
    decisions = db.get("decisions") or {}
    allow = int(decisions.get("Allow", 0))
    deny = int(decisions.get("Deny", 0))
    print("=" * 68)
    print(" AgentMoss 性能体检")
    print("=" * 68)
    cpu = config.get("cpu_count") or 1
    mem = config.get("mem_gb")
    avail = config.get("mem_available_gb")
    mem_text = (
        f"{mem} GB" + (f"（可用 {avail} GB）" if avail is not None else "")
        if mem is not None else "未知"
    )
    print(
        f" 硬件     : CPU {cpu} 核"
        + (f"（{config['cpu_model']}）" if config.get("cpu_model") else "")
        + f" | 内存 {mem_text}"
        + (f" | 负载 {config['loadavg']}" if config.get("loadavg") else "")
    )
    print(f" 报告文件 : {report.get('report_path') or '—'}")
    print(f" 数据库   : {db.get('db') or report.get('db_path') or '未找到'}")
    print(f" 统计范围 : {report.get('since') or '全部'}")
    print(f" 记录总数 : {total:,} 条（Allow {allow:,} / Deny {deny:,}）")
    print()
    print("[耗时]")
    if total:
        print(
            f"  平均 {fmt_ms(dur.get('avg_ms'))} | P50 {fmt_ms(dur.get('p50_ms'))} | "
            f"P95 {fmt_ms(dur.get('p95_ms'))} | P99 {fmt_ms(dur.get('p99_ms'))} | "
            f"最大 {fmt_ms(dur.get('max_ms'))}"
        )
        print(
            f"  >1s {dur.get('over_1s', 0):,} 条 | >5s {dur.get('over_5s', 0):,} 条 | "
            f">30s {dur.get('over_30s', 0):,} 条 | >300s {dur.get('over_300s', 0):,} 条"
        )
        print("  说明：P50/P95/P99 表示 50%/95%/99% 的请求不超过该耗时；P95 高说明少数慢请求拖尾")
    else:
        print("  时间范围内没有数据")
    print()
    print("[L3 调用]")
    called = int(l3.get("called") or 0)
    not_called = int(l3.get("not_called") or 0)
    unknown = int(l3.get("unknown") or 0)
    print(
        f"  实际调用 {called:,} 条（{pct(called,total)}） | "
        f"未实际调用 {not_called:,} 条（{pct(not_called,total)}） | "
        f"未知 {unknown:,} 条（{pct(unknown,total)}）"
    )
    if called and total and called / total >= 0.5:
        print("  → L3 是主要耗时候选")
    elif not_called and total and not_called / total >= 0.5:
        print("  → L3 不是主要耗时来源")
    else:
        print("  → L3 数据不足，不能判断占比")
    print()
    print("[排队]")
    queues = [float(s["executor_queue"]) for s in health if s.get("executor_queue") is not None]
    if queues:
        qmax = max(queues)
        qavg = statistics.mean(queues)
        print(f"  health 采样 {len(queues)} 次 | executor_queue 最大 {qmax:.0f} | 平均 {qavg:.1f}")
        if qmax > 0:
            print("  → 观察到线程池排队，优先增加 AGENT_MOSS_EXECUTOR_WORKERS")
        else:
            print("  → 本次采样未观察到排队；高峰时请把 --sample-seconds 调大后重跑")
    else:
        print("  health 采样不可用，无法判断排队；请确认 AgentMoss health 端口可访问")
    if log.get("slow_lines"):
        print(
            f"  慢请求日志 {log.get('slow_lines')} 条 | 排队均值 {fmt_ms(log.get('avg_queue_ms'))} | "
            f"计算均值 {fmt_ms(log.get('avg_work_ms'))}"
        )
    elif not log.get("path"):
        print("  AgentMoss 日志未找到，无法拆分排队/计算")
    print()
    rej = reject_summary(health, log)
    cap = capacity_estimate(db, config)
    print("[准入拒绝]")
    print(
        f"  进程累计（health，重启归零）: 并发 {rej['total_busy']} 次 | "
        f"限流 {rej['total_rate_limited']} 次"
    )
    print(
        f"  采样窗口新增: 并发 {rej['window_busy']} 次 | "
        f"限流 {rej['window_rate_limited']} 次"
    )
    if rej["log_lines"] or log.get("reject_suppressed"):
        print(
            f"  日志记录: {rej['log_lines']} 条（另有 {log.get('reject_suppressed', 0)} 条被限频合并）"
        )
    if rej["log_by_pool"]:
        print("  按池分布: " + " | ".join(
            f"{k}={v}" for k, v in sorted(rej["log_by_pool"].items())
        ))
    if cap["estimated_qps"]:
        print(
            f"  容量估算: 有效并发 {cap['total_concurrency']}（瓶颈: {cap['bottleneck']}；"
            f"Moss 池 {cap['pool_biz']}×{cap['processes']}）÷ "
            f"平均 {fmt_ms(cap['avg_ms'])} ≈ {cap['estimated_qps']} 请求/秒"
        )
    else:
        print("  容量估算: 缺少耗时数据")
    if cap.get("peak_qps") is not None:
        print(
            f"  峰值流量: 最忙一分钟 {cap['peak_minute_count']} 条"
            f"（约 {cap['peak_qps']} QPS） | 峰值在途约 {cap['peak_inflight']} 个"
        )
    if cap.get("needed_machines"):
        print(f"  机器建议: 按 1.3 余量约需 {cap['needed_machines']} 台同规格机器")
    if cap.get("peak_second_count"):
        print(
            f"  瞬时峰值: 最忙一秒 {cap['peak_second_count']} 条 | "
            f"当前总并发 {cap['total_concurrency']}"
        )
    if not rej["health_available"] and not log.get("path"):
        print("  → health 与日志都不可用，无法判断是否在拒绝")
    elif rej["window_busy"] or rej["total_busy"] or rej["log_total"]:
        print("  → 服务在拒绝请求：先核对流量峰值与 POOL_BIZ/EXECUTOR_WORKERS")
    else:
        print("  → 未观察到准入拒绝")
    print()
    l3c = (health[-1] if health else {}).get("l3_concurrency") or {}
    if l3c:
        print("[L3 并发]")
        print(
            f"  当前上限 {l3c.get('limit') or '不限'} | 在途 {l3c.get('in_flight')} | "
            f"建议 {l3c.get('suggested')}（{l3c.get('mode')}，样本 {l3c.get('samples')}）"
        )
        print()
    async_health = (health[-1] if health else {}).get("l3_async") or {}
    async_db = db.get("l3_async") or {}
    if async_health.get("enabled") or async_db.get("enqueued"):
        print("[L3 异步审计]")
        if async_health.get("enabled"):
            counts = async_health.get("counts") or {}
            print(
                f"  开关 已开启 | 待处理 {int(counts.get('pending') or 0)} | "
                f"执行中 {int(counts.get('running') or 0)} | "
                f"队列上限 {async_health.get('queue_max') or '不限'} | "
                f"worker {async_health.get('workers')}"
            )
        elif async_health:
            print("  开关 未开启（AGENT_MOSS_L3_ASYNC=0）")
        else:
            # 没采到 health 时不能断言“未开启”：DB 里可能正是开启期间留下的结果。
            print("  开关 当前未采样（health 不可用；以下为 DB 历史结果）")
        if async_db.get("available") and async_db.get("enqueued"):
            a_decisions = async_db.get("decisions") or {}
            print(
                f"  已完成 {int(async_db.get('done') or 0):,} 条"
                f"（Allow {int(a_decisions.get('Allow', 0) or 0):,} / "
                f"Deny {int(a_decisions.get('Deny', 0) or 0):,} / "
                f"error {int(async_db.get('errors') or 0):,}） | "
                f"待回填 {int(async_db.get('pending') or 0):,}"
            )
            print(
                f"  平均异步耗时 {fmt_ms(async_db.get('avg_duration_ms'))} | "
                f"含异步等效总耗时 {fmt_ms(async_db.get('avg_total_duration_ms'))}"
            )
            if int(a_decisions.get("Deny", 0) or 0):
                print(
                    f"  ⚠️ 异步 L3 判 Deny {int(a_decisions['Deny']):,} 条："
                    "实时已放行（仅审计），需人工复核"
                )
        print()
    repeats = db.get("action_repeats") or {}
    if repeats.get("repeat_rows"):
        total = int(db.get("total") or 0)
        print("[L3 可缓存率]")
        print(
            f"  重复动作 {repeats['repeat_rows']:,} 条（{pct(repeats['repeat_rows'], total)}） | "
            f"只读缓存理论可省 {repeats['readonly_hit_upper']:,} 次 L3"
            f"（占 {pct(repeats['readonly_hit_upper'], total)}）"
        )
        if repeats.get("deny_rows"):
            print(f"  其中 Deny {repeats['deny_rows']:,} 条（不缓存，避免误报复用）")
        print()
    formal = db.get("formal_comparison") or {}
    print("[形式化 L2.2]")
    if formal.get("formal_count"):
        f_p95 = formal.get("formal_p95_ms")
        n_p95 = formal.get("non_formal_p95_ms")
        print(
            f"  命中 {formal.get('formal_count'):,} 条 | 形式化 P95 {fmt_ms(f_p95)} | "
            f"非形式化 P95 {fmt_ms(n_p95)}"
        )
        if f_p95 and n_p95 and f_p95 / n_p95 >= 1.5:
            print(f"  → 形式化 P95 高 {f_p95 / n_p95:.1f} 倍，是可疑拖慢项")
        else:
            print("  → 形式化没有明显更高，当前数据不支持它是主要瓶颈")
    else:
        print("  没有 L2.2 命中记录")
    print()
    slow = db.get("slow_action_types") or []
    print("[最慢工具 Top 5]")
    if slow:
        for i, row in enumerate(slow[:5], 1):
            print(
                f"  {i}. {row.get('action_type') or '未知':<12} "
                f"{row.get('count', 0):>8,} 次 | 平均 {fmt_ms(row.get('avg_ms')):>10} | "
                f"最大 {fmt_ms(row.get('max_ms')):>10}"
            )
    else:
        print("  无 action_type 数据")
    print()
    print("[运行时变量]")
    runtime_env = config.get("runtime_env") or {}
    print("  AgentMoss:")
    for key, value in (runtime_env.get("agent_moss") or {}).items():
        print(f"    {key} = {value}")
    print("  AgentGate:")
    for key, value in (runtime_env.get("agent_gate") or {}).items():
        print(f"    {key} = {value}")
    findings = config.get("findings") or []
    if findings:
        print("[配置判断]")
        for finding in findings:
            print(f"  ! {finding}")
    print()
    print("[配置推荐]")
    recs = report.get("recommendations") or []
    if recs:
        for r in recs:
            print(f"  {r['key']}: {r['current']} → {r['recommended']}（{r['reason']}）")
    else:
        print("  当前关键并发参数与本机配置匹配，无调整建议")
    deny_types = db.get("deny_risk_types") or []
    if deny_types:
        print("[误报健康]")
        print("  Deny Top: " + " | ".join(
            f"{r.get('risk_type') or 'unknown'} {r.get('count', 0):,}"
            for r in deny_types[:5]
        ))
    print()
    print("=" * 68)
    print("[总结（给负责人看）]")
    print(f"  {report.get('overall_conclusion') or '—'}")
    print("=" * 68)


def main() -> int:
    ap = argparse.ArgumentParser(description="AgentMoss 性能/误报健康检查（只读）")
    ap.add_argument("--db", default="", help="AgentGate SQLite 路径；默认自动查找")
    ap.add_argument("--since", default="1d", help="时间范围：1d/7d/24h/all，默认 1d")
    ap.add_argument("--sample-seconds", type=int, default=5, help="health 采样秒数，0=不采样")
    ap.add_argument("--log", default="", help="agentmoss.log 路径；默认自动查找")
    ap.add_argument("--out", default="", help="Markdown 输出路径；默认 perf-report-<host>-<ts>.md")
    ap.add_argument("--json", action="store_true", help="stdout 输出 JSON，不打印 Markdown 摘要")
    args = ap.parse_args()

    moss_pid, moss_argv, moss_env, moss_cwd = find_process(r"agent[-_]moss.*server")
    gate_pid, gate_argv, gate_env, gate_cwd = find_process(r"agent[-_]gate.*server")
    db = find_db(args.db, gate_argv, gate_env, gate_cwd)
    port, health = find_health(moss_env, moss_argv)
    health_samples = sample_health(port, args.sample_seconds) if port else []
    log_path = find_log(moss_env, moss_cwd, args.log)
    config = audit_config(moss_env, gate_env, os.cpu_count() or 1)
    db_stats = query_db(db, parse_since(args.since)) if db else {}
    log_stats = analyze_log(log_path)
    conclusions = build_conclusions(db_stats, health_samples, log_stats, config)
    overall = overall_conclusion(db_stats, health_samples, log_stats, config)
    recommendations = recommend_config(config, db_stats)
    report = {
        "generated_at": now_iso(),
        "script_version": SCRIPT_VERSION,
        "db_path": str(db) if db else "",
        "since": parse_since(args.since),
        "moss_pid": moss_pid,
        "gate_pid": gate_pid,
        "config": config,
        "db_stats": db_stats,
        "health_port": port,
        "health_samples": health_samples,
        "log": log_stats,
        "recommendations": recommendations,
        "conclusions": conclusions,
        "overall_conclusion": overall,
    }
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = Path(args.out).expanduser() if args.out else Path.cwd() / f"perf-report-{stamp}.md"
    report["report_path"] = str(out)
    out.write_text(render_markdown(report), encoding="utf-8")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print_console_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
