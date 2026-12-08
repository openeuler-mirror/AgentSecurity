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

SCRIPT_VERSION = "1.0"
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
           "has_pool_line": False}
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
    return out


def _env_view(env: dict[str, str], key: str, default: str) -> str:
    value = env.get(key, "")
    if value != "":
        return f"{value}（环境变量）"
    if default == "未设置":
        return "未设置"
    return f"未设置（默认 {default}；配置文件可覆盖）"


def audit_config(moss_env: dict[str, str], gate_env: dict[str, str], cpu: int) -> dict:
    keys = {
        "executor_workers": ("AGENT_MOSS_EXECUTOR_WORKERS", None),
        "workers": ("AGENT_MOSS_WORKERS", "1"),
        "llm_timeout": ("AGENT_MOSS_LLM_TIMEOUT", "300"),
        "slow_request_ms": ("AGENT_MOSS_SLOW_REQUEST_MS", "1000"),
        "disable_llm": ("AGENT_MOSS_DISABLE_LLM", ""),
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
    if workers < default_workers:
        findings.append(
            f"EXECUTOR_WORKERS={workers} 低于本机默认值 {default_workers}"
            f"（CPU {cpu}，默认 max(32, CPU*8)）"
        )
    if values["slow_request_ms"] in ("0", ""):
        findings.append("SLOW_REQUEST_MS 为 0/空，慢请求告警被关闭，现场无法从日志定位")
    if values["disable_llm"] == "1":
        findings.append("DISABLE_LLM=1：L3 未启用，所有耗时只来自 L1/L2/排队")
    runtime_env = {
        "agent_moss": {
            "AGENT_MOSS_EXECUTOR_WORKERS": _env_view(moss_env, "AGENT_MOSS_EXECUTOR_WORKERS", str(default_workers)),
            "AGENT_MOSS_WORKERS": _env_view(moss_env, "AGENT_MOSS_WORKERS", "1"),
            "AGENT_MOSS_LLM_TIMEOUT": _env_view(moss_env, "AGENT_MOSS_LLM_TIMEOUT", "300 秒"),
            "AGENT_MOSS_LLM_RETRIES": _env_view(moss_env, "AGENT_MOSS_LLM_RETRIES", "2"),
            "AGENT_MOSS_LLM_FAIL_MODE": _env_view(moss_env, "AGENT_MOSS_LLM_FAIL_MODE", "fail_open"),
            "AGENT_MOSS_SLOW_REQUEST_MS": _env_view(moss_env, "AGENT_MOSS_SLOW_REQUEST_MS", "1000"),
            "AGENT_MOSS_DISABLE_LLM": _env_view(moss_env, "AGENT_MOSS_DISABLE_LLM", "0"),
        },
        "agent_gate": {
            "AGENT_GATE_MOSS_TIMEOUT": _env_view(gate_env, "AGENT_GATE_MOSS_TIMEOUT", "330 秒"),
            "AGENT_GATE_MOSS_TIMEOUT_MS": _env_view(gate_env, "AGENT_GATE_MOSS_TIMEOUT_MS", "未设置"),
            "AGENT_GATE_MOSS_MAX_RETRIES": _env_view(gate_env, "AGENT_GATE_MOSS_MAX_RETRIES", "0"),
        },
    }
    return {
        "cpu_count": cpu,
        "env": values,
        "gate_env": gate_env,
        "runtime_env": runtime_env,
        "default_executor_workers": default_workers,
        "findings": findings,
    }


def build_conclusions(db: dict, health: list[dict], log: dict, config: dict) -> list[str]:
    c: list[str] = []
    total = int(db.get("total") or 0)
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
    """把多行分析压成一句可执行的总结论。"""
    total = int(db.get("total") or 0)
    if total <= 0:
        return "时间范围内没有记录，先用 --since all/7d 或指定正确的 --db 再判断。"
    dur = db.get("duration") or {}
    avg = dur.get("avg_ms")
    p95 = dur.get("p95_ms")
    p99 = dur.get("p99_ms")
    max_ms = dur.get("max_ms")
    l3 = db.get("l3_summary") or {}
    called = int(l3.get("called") or 0)
    not_called = int(l3.get("not_called") or 0)
    queues = [
        float(s["executor_queue"]) for s in health
        if s.get("executor_queue") is not None
    ]
    qmax = max(queues) if queues else None
    formal = db.get("formal_comparison") or {}
    f_p95 = formal.get("formal_p95_ms")
    n_p95 = formal.get("non_formal_p95_ms")
    formal_ratio = (f_p95 / n_p95) if f_p95 and n_p95 else None
    slow = db.get("slow_action_types") or []
    top_slow = "、".join(
        str(row.get("action_type") or "未知") for row in slow[:3]
    ) or "未知"
    if qmax is not None and qmax > 0:
        return (
            f"本次 health 采样看到线程池排队（最大 {qmax:.0f}），主要瓶颈更像并发排队，"
            "优先增加 AGENT_MOSS_EXECUTOR_WORKERS 或降低单请求耗时。"
        )
    if called and called / total >= 0.5:
        return (
            f"本次 L3 实际调用占 {pct(called,total)}，平均 {fmt_ms(avg)}、P95 {fmt_ms(p95)}，"
            "主要耗时更像来自 L3，先检查模型延迟/并发与超时重试。"
        )
    if formal_ratio is not None and formal_ratio >= 1.5:
        return (
            f"本次形式化命中请求 P95 是非形式化请求的 {formal_ratio:.1f} 倍，"
            "形式化是主要可疑项，建议对比关闭 L2.2-stateful 前后的耗时。"
        )
    if p95 and avg and p95 >= avg * 2:
        return (
            f"本次 L3 未占主导、未观察到排队、形式化也不明显更高；"
            f"耗时主要是少数慢请求拖尾（平均 {fmt_ms(avg)}、P95 {fmt_ms(p95)}、"
            f"P99 {fmt_ms(p99)}、最大 {fmt_ms(max_ms)}），先查最慢的 {top_slow}。"
        )
    return (
        f"本次没有发现 L3、排队或形式化是主要瓶颈，耗时集中在 {top_slow} 等动作；"
        f"平均 {fmt_ms(avg)}、P95 {fmt_ms(p95)}、最大 {fmt_ms(max_ms)}。"
    )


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
        f"- CPU：{cfg.get('cpu_count')}",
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
    lines += ["", "## 5. 误报健康度", ""]
    for row in db.get("deny_risk_types") or []:
        lines.append(f"- Deny {row['risk_type'] or 'unknown'}：{row['count']} 条")
    lines += ["", "> 完整误报逐条分类请使用 collect_fp_evidence.py 生成证据包。", "", "## 6. 结论", ""]
    for item in report.get("conclusions") or []:
        lines.append(f"- {item}")
    if report.get("overall_conclusion"):
        lines += ["", "## 7. 一句话结论", "", f"**{report['overall_conclusion']}**"]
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
    deny_types = db.get("deny_risk_types") or []
    if deny_types:
        print("[误报健康]")
        print("  Deny Top: " + " | ".join(
            f"{r.get('risk_type') or 'unknown'} {r.get('count', 0):,}"
            for r in deny_types[:5]
        ))
    print()
    print("=" * 68)
    print("[一句话结论]")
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
