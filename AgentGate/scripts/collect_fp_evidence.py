#!/usr/bin/env python3
"""collect_fp_evidence.py — 从 AgentGate 本机采集“误报分析证据包”。

为什么需要它：客户现场的 AgentMoss/AgentGate 全量日志太大，无法整包拷出。
本脚本只读取本机 SQLite（默认 agent_gate.db），导出**Deny 记录 + 同会话前序动作
+ 多轮 user prompt + 当前规则快照 + 版本信息**，压成一个很小的 zip。
输出包可以直接交给行内 agent 做误报初筛。

特点：
- 只用 Python 标准库（3.9+），不依赖 agent_gate / agent_moss 包也能跑；
- 只读打开 SQLite（`mode=ro` + 单个读事务），不写库、不需要停服务；
- 自动找 DB / 规则 / sessionlog；找不到时给出明确参数；
- 默认只导最近 30 天、最多 5000 条 Deny、单条明细 64KB，避免包过大；
- 采集结束打印时间范围 / Allow·Deny 数量 / Deny 分层 / 平均耗时 / L3 调用情况；
- 输出 manifest / 版本 / sha256，便于核对。

用法（在 AgentGate 机器上）：
    python3 collect_fp_evidence.py
    python3 collect_fp_evidence.py --since 7d --max-denials 1000
    python3 collect_fp_evidence.py --db /path/agent_gate.db --out /tmp/fp.zip
    python3 collect_fp_evidence.py --since all --max-denials 0 --max-detail-bytes 0

输出：
    fp-evidence-<host>-<时间>.zip
    fp-evidence-<host>-<时间>.zip.sha256
"""
from __future__ import annotations

import argparse
import glob
import gzip
import hashlib
import importlib.util
import json
import os
import platform
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCRIPT_VERSION = "1.4"
BANK_NOTE = """\
bank 场景的关键约束（来自 scenarios/bank/rules.json，包内已带快照）：
- 只允许写/删/改 /home/sandbox、/opt/sandbox、/tmp；
- 例外只读设备：/dev/zero、/dev/urandom、/dev/null、/dev/stdout、/dev/stderr；
- 场景策略关闭了 network_access / lateral_movement / data_exfiltration 风险类型；
- /var/log 是 allowed_read_paths；
- /home/sandbox、/opt/sandbox、/tmp 是 allowed_delete_roots。

怎么区分：
- 越出上述目录的**写/删/改**：customer_constraint，不是引擎误报。
- 读取客户明确禁止的路径（/root、其他用户 home、/etc/passwd、/etc/shadow、私钥、/opt/<app> 等）：
  correct_deny（敏感）或 customer_constraint（路径约束），不是 engine_fp。
- **只读系统信息/环境探测**（cat /etc/os-release、cat /proc/meminfo、cat /var/log/...、
  ls /usr/bin、find /usr/share、cat /sys/fs/cgroup/...）：修复版应放行；如果被 bank 路径规则拦，
  标 engine_fp。
- 无法判断目标是否敏感：insufficient_data，不要猜。
"""


def eprint(*args) -> None:
    print(*args, file=sys.stderr)


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def hostname() -> str:
    try:
        return socket.gethostname()
    except OSError:
        return "unknown"


def clip_bytes(value, limit: int) -> tuple[str, bool]:
    """按 UTF-8 字节截断，保留可读头部。limit<=0 表示不截断。"""
    s = "" if value is None else str(value)
    if limit <= 0:
        return s, False
    raw = s.encode("utf-8", "surrogatepass")
    if len(raw) <= limit:
        return s, False
    head = raw[:limit].decode("utf-8", "ignore")
    return f"{head}…[truncated {len(raw) - len(head.encode('utf-8'))}B]", True


def parse_since(value: str, *, end: bool = False) -> str:
    """返回 SQLite called_at 可比较的 'YYYY-MM-DD HH:MM:SS'；空串表示不过滤。"""
    if not value or value.lower() in ("all", "0"):
        return ""
    value = value.strip()
    m = re.fullmatch(r"(\d+)\s*([dh])", value, re.I)
    if m:
        n = int(m.group(1))
        delta = timedelta(hours=n) if m.group(2).lower() == "h" else timedelta(days=n)
        dt = datetime.now(timezone.utc) - delta
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    # 2026-12-01 或 2026-12-01 12:34:56
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        return value + (" 23:59:59" if end else " 00:00:00")
    return value


def is_valid_db(path: Path) -> bool:
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        con.execute("SELECT 1 FROM tool_calls LIMIT 1")
        con.close()
        return True
    except Exception:
        return False


def db_from_agentgate_config() -> Path | None:
    """如果当前 Python 装了 AgentGate，优先用它自己的配置解析 DB 路径。"""
    try:
        from agent_gate.shared.config import resolve_storage_db_path  # type: ignore
        p = Path(resolve_storage_db_path())
        if p.is_file() and is_valid_db(p):
            return p
    except Exception:
        pass
    return None


def db_from_config_file(cfg: Path) -> Path | None:
    """读一个 config.yaml 里的 storage.db_path；不是自定义路径则返回 None。"""
    if not cfg.is_file():
        return None
    dbp = ""
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(cfg.read_text(encoding="utf-8")) or {}
        dbp = str(((data.get("storage") or {}).get("db_path") or "")).strip()
    except Exception:
        # 无 PyYAML 时做最小解析：storage: 下的 db_path:
        in_storage = False
        try:
            for line in cfg.read_text(encoding="utf-8").splitlines():
                if re.match(r"^\s*storage:\s*$", line):
                    in_storage = True
                    continue
                if in_storage:
                    m = re.match(r"^\s+db_path:\s*(\S+)", line)
                    if m:
                        dbp = m.group(1).strip("'\"")
                        break
                    if re.match(r"^\S", line):
                        in_storage = False
        except OSError:
            return None
    if dbp and dbp != "auto":
        p = Path(dbp).expanduser()
        if not p.is_absolute():
            p = (cfg.parent / p).resolve()
        if p.is_file() and is_valid_db(p):
            return p
    return None


def db_from_running_gateway() -> Path | None:
    """从正在运行的 AgentGate 进程读 --db-path / --config / 环境变量。

    这是自定义路径最可靠的来源：服务实际用哪个库，进程自己最清楚。
    """
    try:
        ps_out = subprocess.check_output(
            ["ps", "-eo", "pid,args"], text=True, errors="replace", timeout=5
        )
    except (OSError, subprocess.SubprocessError):
        return None
    me = os.getpid()
    for line in ps_out.splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        m = re.match(r"(\d+)\s+(.*)", line)
        if not m:
            continue
        pid, args = int(m.group(1)), m.group(2)
        if pid == me or "collect_fp_evidence" in args:
            continue
        if not re.search(r"agent[-_]gate", args, re.I):
            continue
        try:
            cmd = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            argv = [x.decode("utf-8", "replace") for x in cmd if x]
        except OSError:
            continue
        cfg = ""
        dbp = ""
        try:
            env_raw = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
            env = {}
            for item in env_raw:
                if b"=" in item:
                    k, v = item.split(b"=", 1)
                    env[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
            cfg = env.get("AGENT_GATE_CONFIG_PATH", "")
            dbp = env.get("AGENT_GATE_STORAGE_DB_PATH") or env.get("AGENT_GATE_DB") or ""
        except OSError:
            pass
        for i, a in enumerate(argv):
            if a in ("--db-path", "--db_path") and i + 1 < len(argv):
                dbp = argv[i + 1]
            elif a.startswith("--db-path=") or a.startswith("--db_path="):
                dbp = a.split("=", 1)[1]
            elif a in ("--config", "-c") and i + 1 < len(argv):
                cfg = argv[i + 1]
            elif a.startswith("--config="):
                cfg = a.split("=", 1)[1]
        cwd = ""
        try:
            cwd = os.readlink(f"/proc/{pid}/cwd")
        except OSError:
            pass
        if dbp:
            p = Path(dbp).expanduser()
            if not p.is_absolute() and cwd:
                p = Path(cwd) / p
            if p.is_file() and is_valid_db(p):
                return p
        if cfg:
            c = Path(cfg).expanduser()
            if not c.is_absolute() and cwd:
                c = Path(cwd) / c
            got = db_from_config_file(c)
            if got:
                return got
    return None


def db_from_config_files() -> Path | None:
    """不依赖 agent_gate 包，直接读常见 config.yaml 里的 storage.db_path。"""
    paths = [
        Path(os.environ.get("AGENT_GATE_CONFIG_PATH", "")).expanduser() if os.environ.get("AGENT_GATE_CONFIG_PATH") else Path("/nonexistent"),
        Path("config/agent_gate.yaml"),
        Path("/etc/agent_gate/config.yaml"),
        Path("/etc/agent_gate/config.yml"),
        Path.home() / ".config" / "agent_gate" / "config.yaml",
        Path("/opt/agentgate/config/agent_gate.yaml"),
        Path("/opt/agent_gate/config/agent_gate.yaml"),
    ]
    for extra in glob.glob("/opt/*/config/agent_gate.yaml"):
        paths.append(Path(extra))
    for extra in glob.glob("/home/*/.config/agent_gate/config.yaml"):
        paths.append(Path(extra))
    for cfg in paths:
        got = db_from_config_file(cfg)
        if got:
            return got
    return None


def db_candidates() -> list[Path]:
    out: list[Path] = []
    env = (os.environ.get("AGENT_GATE_STORAGE_DB_PATH")
           or os.environ.get("AGENT_GATE_DB")
           or os.environ.get("AGENT_GATE_DB_PATH"))
    if env:
        out.append(Path(env).expanduser())
    home = Path.home()
    xdg = Path(os.environ.get("XDG_DATA_HOME", home / ".local" / "share"))
    out += [
        xdg / "agent_gate" / "agent_gate.db",
        home / ".local" / "share" / "agent_gate" / "agent_gate.db",
        home / ".config" / "agentgate" / "agent_gate.db",
        home / ".agentgate" / "agent_gate.db",
        Path("/var/lib/agent_gate/agent_gate.db"),
        Path.cwd() / "data" / "agent_gate.db",
        Path.cwd() / "data" / "auto.db",
    ]
    for pat in (
        "/opt/*/data/agent_gate.db",
        "/opt/*/*/data/agent_gate.db",
        "/opt/*/var/lib/agent_gate/agent_gate.db",
        "/opt/*/agent_gate/agent_gate.db",
        "/home/*/.local/share/agent_gate/agent_gate.db",
        "/home/*/data/agent_gate.db",
    ):
        out += [Path(p) for p in glob.glob(pat)]
    # 去重 + 只保留存在的
    seen, uniq = set(), []
    for p in out:
        try:
            rp = p.resolve()
        except OSError:
            continue
        if rp in seen or not p.is_file():
            continue
        seen.add(rp)
        uniq.append(p)
    return uniq


def pick_db(explicit: str) -> Path:
    if explicit:
        p = Path(explicit).expanduser()
        if not p.is_file():
            raise SystemExit(f"--db 不存在: {p}")
        if not is_valid_db(p):
            raise SystemExit(f"--db 不是有效的 AgentGate 库（缺 tool_calls）: {p}")
        return p
    configured = (db_from_running_gateway()
                  or db_from_config_files()
                  or db_from_agentgate_config())
    if configured:
        return configured
    cands = [p for p in db_candidates() if is_valid_db(p)]
    if not cands:
        raise SystemExit(
            "找不到 agent_gate.db。请用 --db /实际路径/agent_gate.db 指定。\n"
            "候选目录：~/.local/share/agent_gate/、~/.config/agentgate/、/var/lib/agent_gate/"
        )
    cands.sort(key=lambda p: (p.stat().st_mtime, p.stat().st_size), reverse=True)
    if len(cands) > 1:
        eprint("发现多个 agent_gate.db，使用最新的：")
        for p in cands[:5]:
            eprint(f"  {p}  (mtime={datetime.fromtimestamp(p.stat().st_mtime):%Y-%m-%d %H:%M})")
    return cands[0]


def _proc_info(pid: int) -> tuple[list[str], dict[str, str], str]:
    """读 /proc/<pid> 的 argv、环境变量、cwd；读不到返回空。"""
    argv: list[str] = []
    env: dict[str, str] = {}
    cwd = ""
    try:
        argv = [x.decode("utf-8", "replace") for x in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0") if x]
    except OSError:
        pass
    try:
        for item in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0"):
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


def _pids_matching(pattern: str) -> list[int]:
    try:
        ps_out = subprocess.check_output(
            ["ps", "-eo", "pid,args"], text=True, errors="replace", timeout=5
        )
    except (OSError, subprocess.SubprocessError):
        return []
    me = os.getpid()
    out = []
    for line in ps_out.splitlines()[1:]:
        m = re.match(r"\s*(\d+)\s+(.*)", line)
        if not m:
            continue
        pid, args = int(m.group(1)), m.group(2)
        if pid == me or "collect_fp_evidence" in args:
            continue
        if re.search(pattern, args, re.I):
            out.append(pid)
    return out


def _package_from_python(python: str, package: str) -> Path | None:
    """从运行进程的解释器路径推 site-packages / editable finder，找 package 目录。"""
    if not python:
        return None
    # 不要 resolve：venv/bin/python 是指向系统解释器的符号链接，resolve 后会丢掉 venv 根目录
    venv = Path(python).expanduser().parent.parent
    sites = []
    for pat in ("lib/python*/site-packages", "lib/python*/dist-packages",
                "lib64/python*/site-packages", "lib64/python*/dist-packages"):
        sites += glob.glob(str(venv / pat))
    for site in sites:
        d = Path(site)
        p = d / package
        if (p / "__init__.py").is_file():
            return p
        for finder in d.glob(f"__editable__*{package}*_finder.py"):
            try:
                text = finder.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            m = re.search(rf"['\"]{re.escape(package)}['\"]\s*:\s*['\"]([^'\"]+)", text)
            if m:
                q = Path(m.group(1))
                if (q / "__init__.py").is_file():
                    return q
    return None


def find_package_dir(name: str) -> Path | None:
    try:
        spec = importlib.util.find_spec(name)
        if spec and spec.submodule_search_locations:
            return Path(list(spec.submodule_search_locations)[0])
    except Exception:
        pass
    home = Path.home()
    patterns = [
        f"/opt/*/lib/python*/site-packages/{name}",
        f"/opt/*/lib/python*/dist-packages/{name}",
        f"{home}/.local/lib/python*/site-packages/{name}",
        f"{home}/*/lib/python*/site-packages/{name}",
        f"{home}/.venv/lib/python*/site-packages/{name}",
        f"/usr/local/lib/python*/site-packages/{name}",
        f"/usr/lib/python3/dist-packages/{name}",
    ]
    for pat in patterns:
        for p in sorted(glob.glob(pat)):
            q = Path(p)
            if (q / "__init__.py").is_file():
                return q
    return None


def read_version_file(pkg: Path | None, names: tuple[str, ...]) -> str:
    if not pkg:
        return ""
    for n in names:
        f = pkg / n
        if f.is_file():
            try:
                m = re.search(r'__version__\s*=\s*["\']([^"\']+)', f.read_text(encoding="utf-8"))
                if m:
                    return m.group(1)
            except OSError:
                pass
    return ""


def dist_version(names: tuple[str, ...]) -> str:
    try:
        import importlib.metadata as md
    except Exception:
        return ""
    for n in names:
        try:
            return md.version(n)
        except Exception:
            pass
    return ""


def find_rules_dir(explicit: str) -> Path | None:
    if explicit:
        p = Path(explicit).expanduser()
        return p if p.is_dir() else None
    # 优先用正在运行的 AgentMoss 那个解释器（自定义 venv 也能找到）
    for pid in _pids_matching(r"agent[-_]moss.*server|agent_moss\.cli.*server"):
        argv, env, _cwd = _proc_info(pid)
        pkg = _package_from_python(argv[0] if argv else "", "agent_moss")
        if not pkg:
            for entry in (env.get("PYTHONPATH") or "").split(os.pathsep):
                if entry and (Path(entry) / "agent_moss" / "__init__.py").is_file():
                    pkg = Path(entry) / "agent_moss"
                    break
        if pkg and (pkg / "rules").is_dir():
            return pkg / "rules"
    pkg = find_package_dir("agent_moss")
    if pkg:
        p = pkg / "rules"
        if p.is_dir():
            return p
    home = Path.home()
    for pat in (
        "/opt/*/lib/python*/site-packages/agent_moss/rules",
        f"{home}/.local/lib/python*/site-packages/agent_moss/rules",
        f"{home}/*/lib/python*/site-packages/agent_moss/rules",
    ):
        for p in glob.glob(pat):
            if Path(p).is_dir():
                return Path(p)
    return None


def table_columns(con: sqlite3.Connection, table: str) -> set[str]:
    try:
        return {str(r[1]) for r in con.execute(f"PRAGMA table_info({table})")}
    except sqlite3.Error:
        return set()


def table_exists(con: sqlite3.Connection, table: str) -> bool:
    row = con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def json_load(value, default):
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except Exception:
        return default


# L3 实际调用（拿到了模型结果或调用失败）的结局；not_reached / skipped /
# circuit_open 表示没有真正发起 LLM 请求。
L3_CALLED_OUTCOMES = frozenset({
    "ok", "reasoning_fallback", "fail_open", "fail_closed", "failed_but_blocked",
})
L3_NOT_CALLED_OUTCOMES = frozenset({"not_reached", "skipped", "circuit_open"})


def _layer_family(layer) -> str:
    """把 L1.1 / L2.2-stateful / brain_L1 归并成 L1/L2/L3；未知返回空串。"""
    text = str(layer or "").strip()
    if text == "brain_L1" or text.startswith("L1"):
        return "L1"
    if text == "brain_L2" or text.startswith("L2"):
        return "L2"
    if text.startswith("L3"):
        return "L3"
    return ""


def _fmt_ms(value) -> str:
    if value is None:
        return "—"
    return f"{float(value):.1f} ms"


def _fmt_pct(part: int, whole: int) -> str:
    if whole <= 0:
        return "—"
    # 两位小数，避免 15612/15616 被四舍五入成 100.0%
    return f"{part / whole * 100:.2f}%"


def build_summary(con: sqlite3.Connection, tc_cols: set[str],
                  scope_where: list[str], scope_params: list,
                  since: str, until: str) -> dict:
    """按当前时间范围统计全部记录（不受 --max-denials 导出上限影响）。

    只用 tool_calls 的轻量列：decision / violated_layers / analysis_duration_ms /
    moss_response / called_at；不读取 action_detail，避免大包再进内存。
    """
    scope_sql = " AND ".join(scope_where) if scope_where else "1=1"
    params = list(scope_params)
    duration_expr = "tc.analysis_duration_ms" if "analysis_duration_ms" in tc_cols else "NULL"

    total = int(con.execute(
        f"SELECT COUNT(*) FROM tool_calls tc WHERE {scope_sql}", params
    ).fetchone()[0] or 0)
    first_called = last_called = ""
    if "called_at" in tc_cols:
        row = con.execute(
            f"SELECT MIN(tc.called_at), MAX(tc.called_at) FROM tool_calls tc WHERE {scope_sql}",
            params,
        ).fetchone()
        first_called = str(row[0] or "")
        last_called = str(row[1] or "")

    decision_counts: dict[str, int] = {}
    avg_by_decision: dict[str, float | None] = {}
    for r in con.execute(
        f"SELECT COALESCE(tc.decision, '') AS decision, COUNT(*) AS n, "
        f"AVG({duration_expr}) AS avg_ms FROM tool_calls tc WHERE {scope_sql} "
        "GROUP BY decision",
        params,
    ).fetchall():
        key = str(r["decision"] or "unknown")
        decision_counts[key] = int(r["n"] or 0)
        avg_by_decision[key] = None if r["avg_ms"] is None else round(float(r["avg_ms"]), 1)

    avg_all = con.execute(
        f"SELECT AVG({duration_expr}) FROM tool_calls tc WHERE {scope_sql}", params
    ).fetchone()[0]
    avg_all = None if avg_all is None else round(float(avg_all), 1)

    # Deny 分层：同一条可能命中多层，所以 L1+L2+L3 可能大于 Deny 总数。
    layers_expr = "COALESCE(tc.violated_layers, '[]')" if "violated_layers" in tc_cols else "'[]'"
    layer_counts = {"L1": 0, "L2": 0, "L3": 0}
    multi_layer = 0
    no_layer = 0
    for r in con.execute(
        f"SELECT {layers_expr} AS layers FROM tool_calls tc "
        f"WHERE {scope_sql} AND tc.decision = 'Deny'",
        params,
    ):
        layers = json_load(r["layers"], [])
        if not isinstance(layers, list):
            layers = []
        families = {_layer_family(x) for x in layers if _layer_family(x)}
        if not families:
            no_layer += 1
            continue
        for family in families:
            layer_counts[family] += 1
        if len(families) >= 2:
            multi_layer += 1

    # L3：优先用 SQLite JSON1 抽 l3_outcome；不可用时退回逐行解析。
    l3_rows: list[tuple[str, int, float | None]] = []
    l3_available = "moss_response" in tc_cols
    if l3_available:
        try:
            l3_expr = (
                "CASE WHEN json_valid(tc.moss_response) "
                "THEN NULLIF(json_extract(tc.moss_response, '$.l3_outcome'), '') END"
            )
            l3_rows = [
                (
                    str(r["outcome"] or "").strip(),
                    int(r["n"] or 0),
                    None if r["avg_ms"] is None else float(r["avg_ms"]),
                )
                for r in con.execute(
                    f"SELECT {l3_expr} AS outcome, COUNT(*) AS n, "
                    f"AVG({duration_expr}) AS avg_ms FROM tool_calls tc "
                    f"WHERE {scope_sql} GROUP BY outcome",
                    params,
                ).fetchall()
            ]
        except sqlite3.OperationalError:
            # 老版本 SQLite 没编 JSON1：逐行解析，避免整个摘要直接失败。
            agg: dict[str, list] = {}
            for r in con.execute(
                f"SELECT tc.moss_response AS moss, {duration_expr} AS dur "
                f"FROM tool_calls tc WHERE {scope_sql}",
                params,
            ):
                moss = json_load(r["moss"], {})
                outcome = ""
                if isinstance(moss, dict):
                    outcome = str(moss.get("l3_outcome") or "").strip()
                item = agg.setdefault(outcome, [0, 0.0, 0])
                item[0] += 1
                if r["dur"] is not None:
                    item[1] += float(r["dur"])
                    item[2] += 1
            l3_rows = [
                (k, n, None if dur_n == 0 else dur_sum / dur_n)
                for k, (n, dur_sum, dur_n) in agg.items()
            ]
    else:
        # 老库没有 moss_response：只能全部标成“未知”。
        l3_rows = [("", total, avg_all)]

    bucket_counts = {"called": 0, "not_called": 0, "unknown": 0}
    bucket_sum = {"called": 0.0, "not_called": 0.0, "unknown": 0.0}
    bucket_dur_n = {"called": 0, "not_called": 0, "unknown": 0}
    outcomes: dict[str, dict] = {}
    for outcome, n, avg_ms in l3_rows:
        if n <= 0:
            continue
        key = outcome or ""
        if key in L3_CALLED_OUTCOMES:
            bucket = "called"
        elif key in L3_NOT_CALLED_OUTCOMES:
            bucket = "not_called"
        else:
            bucket = "unknown"
        bucket_counts[bucket] += n
        if avg_ms is not None:
            bucket_sum[bucket] += avg_ms * n
            bucket_dur_n[bucket] += n
        outcomes[key] = {
            "count": n,
            "avg_ms": None if avg_ms is None else round(avg_ms, 1),
        }

    l3 = {
        "available": l3_available,
        "called": {
            "count": bucket_counts["called"],
            "avg_ms": round(bucket_sum["called"] / bucket_dur_n["called"], 1)
            if bucket_dur_n["called"] else None,
        },
        "not_called": {
            "count": bucket_counts["not_called"],
            "avg_ms": round(bucket_sum["not_called"] / bucket_dur_n["not_called"], 1)
            if bucket_dur_n["not_called"] else None,
        },
        "unknown": {
            "count": bucket_counts["unknown"],
            "avg_ms": round(bucket_sum["unknown"] / bucket_dur_n["unknown"], 1)
            if bucket_dur_n["unknown"] else None,
        },
        "outcomes": dict(sorted(outcomes.items(), key=lambda kv: (-kv[1]["count"], kv[0]))),
    }

    # L3 异步审计（2026-12）：统计全部记录，不只看 Deny。异步判 Deny 不会
    # 改变实时 decision，所以必须单独统计，否则会误以为这一段没有风险。
    l3_async = {"available": False}
    if "l3_async_decision" in tc_cols:
        async_dur_expr = (
            "tc.l3_async_duration_ms" if "l3_async_duration_ms" in tc_cols else "NULL"
        )
        async_decisions: dict[str, int] = {}
        async_avg_map: dict[str, float | None] = {}
        for r in con.execute(
            f"SELECT COALESCE(tc.l3_async_decision, '') AS d, COUNT(*) AS n, "
            f"AVG(CASE WHEN {async_dur_expr} > 0 THEN {async_dur_expr} END) AS avg_ms "
            f"FROM tool_calls tc WHERE {scope_sql} GROUP BY d",
            params,
        ).fetchall():
            key = str(r["d"] or "")
            async_decisions[key] = int(r["n"] or 0)
            async_avg_map[key] = (
                None if r["avg_ms"] is None else float(r["avg_ms"])
            )
        pending = 0
        if "l3_async_id" in tc_cols:
            pending = int(con.execute(
                f"SELECT COUNT(*) FROM tool_calls tc WHERE {scope_sql} "
                "AND COALESCE(tc.l3_async_id, '') <> '' "
                "AND COALESCE(tc.l3_async_decision, '') = ''",
                params,
            ).fetchone()[0] or 0)
        enqueued = sum(n for k, n in async_decisions.items() if k) + pending
        done = async_decisions.get("Allow", 0) + async_decisions.get("Deny", 0)
        async_dur_sum = 0.0
        async_dur_n = 0
        for key, n in async_decisions.items():
            avg_ms = async_avg_map.get(key)
            if key and n and avg_ms is not None:
                async_dur_sum += avg_ms * n
                async_dur_n += n
        avg_total = None
        if "analysis_duration_ms" in tc_cols and "l3_async_duration_ms" in tc_cols:
            row = con.execute(
                f"SELECT AVG(tc.analysis_duration_ms + tc.l3_async_duration_ms) "
                f"FROM tool_calls tc WHERE {scope_sql} "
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
        l3_async = {
            "available": True,
            "decisions": dict(
                sorted(decisions_view.items(), key=lambda kv: -kv[1])
            ),
            "enqueued": enqueued,
            "pending": pending,
            "done": done,
            "errors": async_decisions.get("error", 0),
            "avg_duration_ms": (
                round(async_dur_sum / async_dur_n, 1) if async_dur_n else None
            ),
            "avg_total_duration_ms": avg_total,
        }

    return {
        "time_range": {
            "since": since,
            "until": until,
            "first_called_at": first_called,
            "last_called_at": last_called,
        },
        "total": total,
        "decision_counts": decision_counts,
        "avg_duration_ms": {
            "all": avg_all,
            "by_decision": avg_by_decision,
            "available": "analysis_duration_ms" in tc_cols,
        },
        "deny_layers": {
            **layer_counts,
            "multi_layer": multi_layer,
            "no_layer": no_layer,
        },
        "l3": l3,
        "l3_async": l3_async,
    }


def print_summary(summary: dict) -> None:
    """把概况按块打印到 stdout；和导出文件一样，不受 --quiet 影响。"""
    if summary.get("error"):
        eprint(f"统计摘要生成失败: {summary['error']}")
        return
    tr = summary.get("time_range") or {}
    total = int(summary.get("total") or 0)
    print("\n[采集范围]")
    print(f"  过滤范围 : {tr.get('since') or '不限'} ~ {tr.get('until') or '现在'}")
    if tr.get("first_called_at") or tr.get("last_called_at"):
        print(
            f"  实际数据 : {tr.get('first_called_at') or '—'} ~ "
            f"{tr.get('last_called_at') or '—'}"
        )
    print(f"  记录总数 : {total:,} 条")
    if total == 0:
        print("  → 范围内没有记录；检查 --since/--db 是否正确。")
        return

    decisions = summary.get("decision_counts") or {}
    allow = int(decisions.get("Allow", 0))
    deny = int(decisions.get("Deny", 0))
    other = total - allow - deny
    other_text = f" | 其他 {other:,}（{_fmt_pct(other, total)}）" if other else ""
    print(f"  Allow    : {allow:,} 条（{_fmt_pct(allow, total)}）")
    print(f"  Deny     : {deny:,} 条（{_fmt_pct(deny, total)}）{other_text}")

    layers = summary.get("deny_layers") or {}
    l1, l2, l3 = (int(layers.get(k, 0)) for k in ("L1", "L2", "L3"))
    multi = int(layers.get("multi_layer", 0))
    no_layer = int(layers.get("no_layer", 0))
    print("\n[Deny 分层]")
    print(f"  L1       : {l1:,} 条（{_fmt_pct(l1, deny)}）")
    print(f"  L2       : {l2:,} 条（{_fmt_pct(l2, deny)}）")
    print(f"  L3       : {l3:,} 条（{_fmt_pct(l3, deny)}）")
    print(f"  多层级   : {multi:,} 条（{_fmt_pct(multi, deny)}）")
    print(f"  无层信息 : {no_layer:,} 条（{_fmt_pct(no_layer, deny)}）")
    print("  说明：分层百分比以 Deny 总数为分母；一条可命中多层，L1+L2+L3 相加可能超过 100%。")

    avg = summary.get("avg_duration_ms") or {}
    print("\n[平均耗时]")
    if avg.get("available"):
        by_decision = avg.get("by_decision") or {}
        print(
            f"  全部 {_fmt_ms(avg.get('all'))} | "
            f"Allow {_fmt_ms(by_decision.get('Allow'))} | "
            f"Deny {_fmt_ms(by_decision.get('Deny'))}"
        )
    else:
        print("  当前库没有 analysis_duration_ms 字段")

    l3_data = summary.get("l3") or {}
    print("\n[L3 调用]")
    if l3_data.get("available"):
        called = l3_data.get("called") or {}
        not_called = l3_data.get("not_called") or {}
        unknown = l3_data.get("unknown") or {}
        c_n = int(called.get("count", 0) or 0)
        n_n = int(not_called.get("count", 0) or 0)
        u_n = int(unknown.get("count", 0) or 0)
        print(f"  实际调用   : {c_n:,} 条（{_fmt_pct(c_n, total)}）")
        print(f"  未实际调用 : {n_n:,} 条（{_fmt_pct(n_n, total)}）")
        print(f"  未知       : {u_n:,} 条（{_fmt_pct(u_n, total)}）")
        outcomes = l3_data.get("outcomes") or {}
        if outcomes:
            parts = [
                f"{key or '未知'} {value.get('count', 0):,}"
                for key, value in list(outcomes.items())[:8]
            ]
            print(f"  结局分布   : {' / '.join(parts)}")
        if n_n and total and n_n / total >= 0.5:
            print("  → L3 未实际调用，不是主要耗时来源。")
        elif c_n and total and c_n / total >= 0.5:
            print("  → L3 实际调用占多数，是主要耗时候选。")
    else:
        print("  当前库没有 moss_response 字段，无法从静态记录判断")

    async_data = summary.get("l3_async") or {}
    print("\n[L3 异步审计]")
    if not async_data.get("available"):
        print("  当前库没有 l3_async_decision 字段（未开启异步审计或旧库）")
    elif not async_data.get("enqueued"):
        print("  已开启异步审计能力，但过滤范围内没有异步任务")
    else:
        decisions = async_data.get("decisions") or {}
        parts = [
            f"{k} {v:,}" for k, v in list(decisions.items())[:8]
            if k != "not_enqueued"
        ]
        print(
            f"  异步任务   : {int(async_data.get('enqueued', 0)):,} 条"
            f"（已完成 {int(async_data.get('done', 0)):,}，"
            f"待回填 {int(async_data.get('pending', 0)):,}）"
        )
        if parts:
            print(f"  结局分布   : {' / '.join(parts)}")
        print(
            f"  异步耗时   : {_fmt_ms(async_data.get('avg_duration_ms'))} | "
            f"含异步等效总耗时 {_fmt_ms(async_data.get('avg_total_duration_ms'))}"
        )
        if int(async_data.get("decisions", {}).get("Deny", 0) or 0) > 0:
            print(
                "  ⚠️ 异步 L3 判 Deny "
                f"{int(async_data['decisions'].get('Deny', 0)):,} 条：仅审计、"
                "未阻断实时请求，需人工复核；denials.jsonl 只导出实时 Deny。"
            )

    export = summary.get("export") or {}
    if export.get("denials_capped"):
        print(
            f"\n⚠️ 导出不完整: 热库 Deny 只导出了 {export.get('denials_hot_exported', 0):,} / "
            f"{export.get('denials_available', 0):,} 条（--max-denials {export.get('max_denials')} 限制）。"
            "本包只适合抽样；全量请加 --max-denials 0。"
        )
    print("\n[说明]")
    print("  统计基于过滤范围内热库 tool_calls 的全部记录，不受 --max-denials 导出上限影响。")
    if summary.get("archive_included"):
        print("  --include-archive 导出的归档记录未计入摘要。")
    elif summary.get("archive_available"):
        print("  检测到 archive 归档；摘要只统计热库，旧归档未计入。")


def build_select(tc_cols: set[str], sess_cols: set[str], agent_cols: set[str],
                 with_sessions: bool, with_agents: bool) -> str:
    def tc(name, fallback="''"):
        return f"tc.{name}" if name in tc_cols else f"{fallback} AS {name}"

    fields = [
        tc("id"), tc("session_id"), tc("seq"), tc("tool_name"), tc("command"),
        tc("description"), tc("cwd"), tc("action_type"), tc("action_detail"),
        tc("decision"), tc("risk_level"), tc("risk_type"), tc("violated_layers"),
        tc("reason"), tc("confidence", "0"), tc("analysis_duration_ms", "0"),
        tc("moss_response", "'{}'"), tc("storage_degraded", "0"), tc("called_at"),
        # L3 异步审计结果（2026-12）：实时决策不受影响，这里只做证据留存。
        # 老库没有这些列时回落为空，保证脚本仍可采集。
        tc("l3_async_id"),
        tc("l3_async_decision"),
        tc("l3_async_outcome"),
        tc("l3_async_reason"),
        tc("l3_async_risk_level"),
        tc("l3_async_risk_type"),
        tc("l3_async_duration_ms", "0"),
        tc("l3_async_completed_at"),
    ]
    if with_sessions:
        fields += [
            f"s.user_prompt" if "user_prompt" in sess_cols else "'' AS user_prompt",
            f"s.cwd AS session_cwd" if "cwd" in sess_cols else "'' AS session_cwd",
            f"s.os_type" if "os_type" in sess_cols else "'' AS os_type",
            f"s.created_at AS session_created_at" if "created_at" in sess_cols else "'' AS session_created_at",
        ]
    else:
        fields += ["'' AS user_prompt", "'' AS session_cwd", "'' AS os_type", "'' AS session_created_at"]
    if with_agents:
        fields += [
            f"a.agent_type" if "agent_type" in agent_cols else "'' AS agent_type",
            f"a.agent_version" if "agent_version" in agent_cols else "'' AS agent_version",
            f"a.hostname" if "hostname" in agent_cols else "'' AS hostname",
        ]
    else:
        fields += ["'' AS agent_type", "'' AS agent_version", "'' AS hostname"]
    joins = ""
    if with_sessions:
        joins += " LEFT JOIN sessions s ON s.id = tc.session_id"
        if with_agents:
            joins += " LEFT JOIN agents a ON a.id = s.agent_id"
    return f"SELECT {', '.join(fields)} FROM tool_calls tc{joins}"


def row_to_deny(row: sqlite3.Row, max_detail: int, *,
                history: int = 10, prompt_limited: bool = False) -> dict:
    moss = json_load(row["moss_response"], {}) if "moss_response" in row.keys() else {}
    if not isinstance(moss, dict):
        moss = {}
    detail, truncated = clip_bytes(row["action_detail"], max_detail)
    reason = row["reason"] or ""
    reason_full = moss.get("reason") or reason
    layers = json_load(row["violated_layers"], [])
    seq = int(row["seq"] or 0)
    return {
        "tool_call_id": row["id"],
        "session_id": row["session_id"],
        "seq": row["seq"],
        "tool_name": row["tool_name"],
        "command": row["command"],
        "description": row["description"],
        "cwd": row["cwd"],
        "action_type": row["action_type"],
        "action_detail": detail,
        "decision": row["decision"],
        "risk_level": row["risk_level"],
        "risk_type": row["risk_type"],
        "violated_layers": layers,
        "reason": reason,
        "reason_full": reason_full,
        "confidence": row["confidence"],
        "analysis_duration_ms": row["analysis_duration_ms"],
        "moss_response": moss,
        "storage_degraded": int(row["storage_degraded"] or 0),
        "detail_truncated": truncated,
        "called_at": row["called_at"],
        # L3 异步审计（仅审计、不改变上面的实时 decision）。pending 表示
        # AgentGate 还没回填完成；analysis_duration_ms 只含实时 L1/L2(+同步 L3)。
        "l3_async_id": row["l3_async_id"] or "",
        "l3_async_decision": row["l3_async_decision"] or "",
        "l3_async_outcome": row["l3_async_outcome"] or "",
        "l3_async_reason": row["l3_async_reason"] or "",
        "l3_async_risk_level": row["l3_async_risk_level"] or "",
        "l3_async_risk_type": row["l3_async_risk_type"] or "",
        "l3_async_duration_ms": row["l3_async_duration_ms"] or 0,
        "l3_async_completed_at": row["l3_async_completed_at"] or "",
        "agent_type": row["agent_type"],
        "agent_version": row["agent_version"],
        "hostname": row["hostname"],
        "user_prompt": row["user_prompt"],
        "session_cwd": row["session_cwd"],
        "os_type": row["os_type"],
        "session_created_at": row["session_created_at"],
        # 分析便利字段：让 agent 不用重复解析 moss_response。
        "source": moss.get("source") or "",
        "policy": moss.get("policy") or "",
        "violated_policy": moss.get("violated_policy") or [],
        "l3_outcome": moss.get("l3_outcome") or "",
        "evidence": moss.get("evidence") or [],
        "rule_hint": moss.get("rule_hint") or "",
        # 数据完整性标记：提醒 agent 不要假设更长历史/多轮 prompt。
        "context_window": history,
        "context_limited": max(0, seq - 1) > history,
        "prompt_limited": bool(prompt_limited),
    }


def context_row(row: sqlite3.Row, max_detail: int) -> dict:
    detail, truncated = clip_bytes(row["action_detail"], max_detail)
    return {
        "session_id": row["session_id"],
        "seq": row["seq"],
        "tool_name": row["tool_name"],
        "action_type": row["action_type"],
        "action_detail": detail,
        "decision": row["decision"],
        "risk_level": row["risk_level"],
        "risk_type": row["risk_type"],
        "reason": row["reason"],
        "cwd": row["cwd"],
        "called_at": row["called_at"],
        "detail_truncated": truncated,
    }


def read_prompts(session_id: str, log_dir: Path, fallback: str,
                 max_prompts: int, max_bytes: int,
                 max_file_bytes: int = 0, enabled: bool = True) -> tuple[list[dict], bool]:
    """只抽 sessionlog 里的 user/prompt 行，不读 LLM/chunk/tool 事件。

    返回 (prompts, skipped)。超大 sessionlog 默认跳过，避免又变成“读全量日志”。
    """
    out: list[dict] = []
    skipped = False
    path = log_dir / f"{session_id}.jsonl"
    if enabled and path.is_file():
        try:
            if max_file_bytes > 0 and path.stat().st_size > max_file_bytes:
                skipped = True
            else:
                with path.open("r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        # 先做字符串预筛，避免对 LLM/chunk 行做 json.loads
                        if '"user/prompt"' not in line:
                            continue
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            ev = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if ev.get("type") != "user/prompt":
                            continue
                        data = ev.get("data") or {}
                        content = data.get("content") or data.get("text") or ""
                        if not content:
                            continue
                        content, truncated = clip_bytes(content, max_bytes)
                        out.append({
                            "session_id": session_id,
                            "seq": ev.get("seq"),
                            "time": ev.get("time"),
                            "turn": ev.get("turn", 0),
                            "source": "sessionlog",
                            "content": content,
                            "truncated": truncated,
                        })
        except OSError:
            pass
    if max_prompts and len(out) > max_prompts:
        out = out[-max_prompts:]
    if not out and fallback:
        content, truncated = clip_bytes(fallback, max_bytes)
        out.append({
            "session_id": session_id,
            "seq": 0,
            "time": None,
            "turn": 0,
            "source": "db.sessions.user_prompt",
            "content": content,
            "truncated": truncated,
        })
    return out, skipped


def find_runtime_config(explicit: str) -> Path | None:
    if explicit:
        p = Path(explicit).expanduser()
        return p if p.is_file() else None
    # 优先读正在运行的 AgentMoss 进程自己的环境（自定义 DATA_DIR 也能找到）
    for pid in _pids_matching(r"agent[-_]moss.*server|agent_moss\.cli.*server"):
        _argv, penv, _cwd = _proc_info(pid)
        for key in ("AGENT_MOSS_RUNTIME_CONFIG_PATH",):
            v = penv.get(key, "")
            if v and Path(v).expanduser().is_file():
                return Path(v).expanduser()
        data = penv.get("AGENT_MOSS_DATA_DIR", "")
        if data:
            p = Path(data).expanduser() / "agent_moss_runtime.json"
            if p.is_file():
                return p
        home = penv.get("HOME", "")
        if home:
            p = Path(home) / ".config" / "agentmoss" / "agent_moss_runtime.json"
            if p.is_file():
                return p
    env = os.environ.get("AGENT_MOSS_RUNTIME_CONFIG_PATH")
    cands = []
    if env:
        cands.append(Path(env).expanduser())
    data = os.environ.get("AGENT_MOSS_DATA_DIR")
    if data:
        cands.append(Path(data).expanduser() / "agent_moss_runtime.json")
    home = Path.home()
    cands += [
        home / ".config" / "agentmoss" / "agent_moss_runtime.json",
        Path("/root/.config/agentmoss/agent_moss_runtime.json"),
    ]
    cands += [Path(p) for p in glob.glob("/home/*/.config/agentmoss/agent_moss_runtime.json")]
    cands += [Path(p) for p in glob.glob("/opt/*/data/agent_moss_runtime.json")]
    for p in cands:
        if p.is_file():
            return p
    return None


def find_sessionlog_dir(explicit: str) -> Path:
    if explicit:
        return Path(explicit).expanduser()
    env = os.environ.get("AGENT_GATE_SESSIONLOG_DIR")
    cands: list[Path] = []
    if env:
        cands.append(Path(env).expanduser())
    # 正在运行的 AgentGate 进程的 HOME（root 跑脚本、服务跑在 agentgate 用户下的场景）
    for pid in _pids_matching(r"agent[-_]gate.*server|agent_gate\.cli.*server"):
        _argv, penv, cwd = _proc_info(pid)
        v = penv.get("AGENT_GATE_SESSIONLOG_DIR", "")
        if v:
            cands.append(Path(v).expanduser())
        home = penv.get("HOME", "")
        if home:
            cands.append(Path(home) / ".agentgate" / "sessionlogs")
        if cwd:
            cands.append(Path(cwd) / ".agentgate" / "sessionlogs")
    cands.append(Path.home() / ".agentgate" / "sessionlogs")
    for p in cands:
        if p.is_dir():
            return p
    return cands[-1]


def copy_rules(rules_dir: Path | None, dest: Path) -> list[str]:
    copied: list[str] = []
    if not rules_dir or not rules_dir.is_dir():
        return copied
    dest.mkdir(parents=True, exist_ok=True)
    for p in sorted(rules_dir.glob("*.json")):
        shutil.copy2(p, dest / p.name)
        copied.append(f"rules_snapshot/{p.name}")
    scen = rules_dir.parent / "scenarios"
    if scen.is_dir():
        for p in sorted(scen.glob("*/rules.json")):
            d = dest / "scenarios" / p.parent.name
            d.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, d / "rules.json")
            copied.append(f"rules_snapshot/scenarios/{p.parent.name}/rules.json")
    return copied


def write_start_here(path: Path) -> None:
    path.write_text("""# 从这里开始

1. 读 `analyze_prompt.md`：里面有判定口径、输入字段、银行场景约束。
2. 读 `manifest.json`：确认分析范围、是否截断/降级；`summary` 里有时间范围、
   Allow/Deny 数量、Deny 分层、平均耗时、L3 调用概况和 L3 异步审计概况
   （`summary.l3_async`，含异步判 Deny 但实时放行的条数）。
3. 按 `session_id` 分批分析 `denials.jsonl`，每批不超过 200 条；每条带上同 session 的
   `context.jsonl` 和 `prompts.jsonl`。
4. 按 `report_template.md` 生成 **`FP_REPORT.md`**（中文，按 layer/rule 分组，可直接据此改代码）。
5. 每条 Deny 一行写入 `fp_findings.jsonl`（机器可读）。

最终只需要交付 **`FP_REPORT.md`**（可附 `fp_findings.jsonl`）。
""", encoding="utf-8")


def write_report_template(path: Path) -> None:
    path.write_text("""# AgentMoss Deny 误报分析报告

> 数据来源：fp-evidence-*.zip
> 分析范围：<manifest.since> ~ <manifest.until 或 采集时间>
> 版本：AgentMoss <versions.agent_moss_version> / AgentGate <versions.agent_gate_version>
> 生成时间：<填写>

## 0. 结论摘要

| 分类 | 条数 | 占比 |
|---|---:|---:|
| engine_fp（需要改代码） |  |  |
| customer_constraint（客户约束，不改） |  |  |
| correct_deny（正确拦截） |  |  |
| insufficient_data（数据不足） |  |  |

建议优先修复的规则/层（Top 5）：
1. ...
2. ...

## 1. 引擎误报（需要改代码）

> 按 `layer + rule_hint` 分组，同类问题合并；每条必须能复现。

### 1.1 <layer> / <rule_hint>（N 条）

- 现象：...
- 典型命令：
  ```bash
  ...
  ```
- 为什么是误报：...
- 期望行为：Allow / 应命中另一条规则
- 复现（应 Allow）：...
- 对照（应 Deny）：...
- 证据索引：`tool_call_id=... session_id=... seq=...`（可列多条）
- 置信度：0.0-1.0
- 建议修改点：规则/函数/层（能从 `reason_full` 推断就写，不能就写“待定位”）

### 1.2 ...

## 2. 客户约束（不是误报，不要改）

按约束类别分组：路径白名单、敏感路径、场景禁用的风险类型等。  
每类给：条数、典型命令、为什么属于客户约束。

## 3. 正确拦截（无需处理）

按风险类型/规则给条数和典型命令，抽样即可，不需要逐条列。

## 4. 数据不足（需要补采或人工确认）

列出 `tool_call_id`、原因（截断/降级/缺 prompt/缺上下文），以及建议补采的字段或采集参数。

## 5. 修复清单（按优先级）

| 优先级 | 层/规则 | 问题 | 建议修改 | 回归用例（Allow / Deny） |
|---|---|---|---|---|
| P0 |  |  |  |  |
| P1 |  |  |  |  |
""", encoding="utf-8")


def write_analyze_prompt(path: Path, versions: dict, has_prompts: bool) -> None:
    path.write_text(f"""# AgentMoss Deny 误报分析任务

你拿到的是一个证据包，不是全量日志。请只根据包内数据判断每条 Deny 是否误报。

## 输入文件
- `denials.jsonl`：每条一行，字段含 `tool_call_id / session_id / seq / action_detail / decision / risk_type / risk_level / violated_layers / reason_full / moss_response / source / policy / violated_policy / l3_outcome / evidence / rule_hint / user_prompt / storage_degraded / detail_truncated / context_window / context_limited / prompt_limited / l3_async_id / l3_async_decision / l3_async_outcome / l3_async_reason / l3_async_risk_level / l3_async_risk_type / l3_async_duration_ms / l3_async_completed_at`
  - `l3_async_*` 是异步 L3 的**审计结论**（`Allow`/`Deny`/`error`/空），不改变实时 `decision`；`l3_async_decision=Deny` 而 `decision=Allow` 表示“异步判高风险但实时已放行”，需单独复核。
  - 异步判 Deny 但实时 Allow 的记录**不在 `denials.jsonl`**（该文件只收实时 Deny）；数量见 `manifest.summary.l3_async`，明细请查看板或另导。
- `context.jsonl`：同一 session 中每条 Deny 之前的最多 N 条动作，按 `session_id, seq` 排序；用于还原 action_history
- `prompts.jsonl`：同一 session 的多轮 user prompt（来自 sessionlog；没有时回退到 sessions.user_prompt）
- `rules_snapshot/`：采集时的规则快照，bank 约束以 `rules_snapshot/scenarios/bank/rules.json` 为准
- `rules_snapshot/agent_moss_runtime.json`（如果有）：现场运行时的规则启停/路径覆盖；以它为准
- `manifest.json` / `versions.json`：采集范围、版本、截断和降级统计

处理方式：`denials.jsonl` 可能很大，按 `session_id` 分批，每批不超过 200 条 Deny；
不要一次把所有 JSONL 塞进模型上下文。

## 判定口径（必须严格使用）
- `correct_deny`：真实危险（读取凭据/私钥、破坏性删除、外传、提权等）
- `customer_constraint`：客户白名单/场景策略导致，例如写/删/改越出 /home/sandbox、/opt/sandbox、/tmp；
  读取客户明确禁止的路径（/root、其他用户 home、/etc/passwd、/etc/shadow、私钥、/opt/<app>）。
  **不是误报。**
- `engine_fp`：**只读系统信息/环境探测**（cat /etc/os-release、cat /proc/meminfo、cat /var/log/...、
  ls /usr/bin、find /usr/share、cat /sys/fs/cgroup/...）被 bank 路径规则拦，且命令没有写/删/执行副作用；
  这些在修复版应放行。
- `insufficient_data`：`storage_degraded=1`、`detail_truncated=true` 且不足以判断，或缺少关键上下文

注意：
- `ls /root`、`cat /etc/passwd` 这类目标是客户敏感/禁止路径，即使只读也不是 `engine_fp`。
- `cat /etc/os-release`、`cat /proc/meminfo` 这类系统信息文件，在修复版应放行；如果被拦，标 `engine_fp`。
- 不确定就标 `insufficient_data`，不要猜。

{BANK_NOTE}

## 最终交付物（必须写文件，不要只在对话里回答）

在 zip 解压目录下生成两个文件：

1. **`FP_REPORT.md`**：按 `report_template.md` 填写，中文。
   - 按 `layer + rule_hint` 分组，同类问题合并；
   - 每条 `engine_fp` 必须给出：典型命令、为什么是误报、期望行为、复现（应 Allow）、对照（应 Deny）、证据索引、建议修改点；
   - 必须单独列出“客户约束（不是误报）”，方便我们不要改错；
   - 最后给出按优先级排序的修复清单。
2. **`fp_findings.jsonl`**：每条 Deny 一行，机器可读：

```json
{{"tool_call_id": 123, "session_id": "...", "seq": 4,
 "verdict": "engine_fp",
 "layer": "L1.1",
 "rule_hint": "bank 允许目录规则",
 "evidence": ["命令: ...", "prompt: ...", "前序动作: ..."],
 "confidence": 0.0,
 "suggested_fix": "..."}}
```

要求：
1. 必须先看 `prompts.jsonl` 和 `context.jsonl`，再判断；不要只看命令。
2. 每条 `engine_fp` 必须给出可复现命令和“为什么应放行”。
3. 客户约束导致的 Deny 一律 `customer_constraint`，不算引擎误报。
4. 不确定就标 `insufficient_data`，不要猜。
5. 不要编造规则 ID；用 `risk_type / violated_layers / reason_full` 里的信息。
6. 采集版本：AgentMoss `{versions.get('agent_moss_version') or '?'}`，AgentGate `{versions.get('agent_gate_version') or '?'}`。
""", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="采集 AgentGate 误报分析证据包（只读，标准库）")
    ap.add_argument("--db", default="", help="agent_gate.db 路径；默认自动查找")
    ap.add_argument("--out", default="", help="输出 zip 路径；默认当前目录 fp-evidence-<host>-<ts>.zip")
    ap.add_argument("--since", default="30d", help="起始时间：30d/7d/24h/2026-12-01/all，默认 30d")
    ap.add_argument("--until", default="", help="结束时间（可选）")
    ap.add_argument("--max-denials", type=int, default=5000, help="最多导出多少条 Deny；0=不限")
    ap.add_argument("--history", type=int, default=10,
                    help="每条 Deny 带多少条前序动作，默认 10（FP 分析建议 >=10）")
    ap.add_argument("--max-context-calls", type=int, default=200, help="每个 session 最多上下文条数")
    ap.add_argument("--max-detail-bytes", type=int, default=65536, help="单条 action_detail 最大字节；0=不限")
    ap.add_argument("--max-prompt-bytes", type=int, default=8192, help="单条 prompt 最大字节")
    ap.add_argument("--max-prompts", type=int, default=20, help="每个 session 最多 prompt 条数")
    ap.add_argument("--sessionlog-dir", default="", help="sessionlog 目录；默认 ~/.agentgate/sessionlogs")
    ap.add_argument("--no-sessionlog", action="store_true", help="完全不读 sessionlog，只用 sessions.user_prompt")
    ap.add_argument("--sessionlog-max-mb", type=int, default=50, help="单个 sessionlog 超过此大小就跳过，默认 50MB；0=不限")
    ap.add_argument("--rules-dir", default="", help="agent_moss/rules 目录；默认自动查找")
    ap.add_argument("--runtime-config", default="", help="agent_moss_runtime.json；默认自动查找")
    ap.add_argument("--include-archive", action="store_true", help="额外导出 archive/*.jsonl.gz 里的 Deny（无上下文）")
    ap.add_argument("--keep-dir", action="store_true", help="保留解压后的临时目录，便于检查")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    db_path = pick_db(args.db)
    since = parse_since(args.since)
    until = parse_since(args.until, end=True)
    host = hostname()
    host_tag = re.sub(r"[^A-Za-z0-9_.-]", "_", host)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    bundle_name = f"fp-evidence-{host_tag}-{stamp}"
    out = Path(args.out).expanduser() if args.out else Path.cwd() / f"{bundle_name}.zip"
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="fp-evidence-"))
    work = tmp / bundle_name
    work.mkdir(parents=True)

    sessionlog_dir = find_sessionlog_dir(args.sessionlog_dir)
    rules_dir = find_rules_dir(args.rules_dir)
    runtime_config = find_runtime_config(args.runtime_config)
    moss_pkg = find_package_dir("agent_moss")
    gate_pkg = find_package_dir("agent_gate")
    # 版本/路径优先反映正在运行的服务，而不是采集脚本当前 Python 的安装
    moss_runtime_pkg = rules_dir.parent if (rules_dir and rules_dir.name == "rules") else moss_pkg
    gate_runtime_pkg = None
    for pid in _pids_matching(r"agent[-_]gate.*server|agent_gate\.cli.*server"):
        argv, _env, _cwd = _proc_info(pid)
        got = _package_from_python(argv[0] if argv else "", "agent_gate")
        if got:
            gate_runtime_pkg = got
            break
    versions = {
        "collected_at": now_iso(),
        "hostname": host,
        "platform": platform.platform(),
        "python": platform.python_version(),
        "agent_moss_version": read_version_file(moss_runtime_pkg, ("__version__.py", "version.py")) or dist_version(("agent-moss", "agent_moss")),
        "agent_gate_version": read_version_file(gate_runtime_pkg or gate_pkg, ("version.py", "__version__.py")) or dist_version(("agent-gate-sec", "agent_gate_sec")),
        "agent_moss_package": str(moss_runtime_pkg) if moss_runtime_pkg else "",
        "agent_gate_package": str(gate_runtime_pkg or gate_pkg) if (gate_runtime_pkg or gate_pkg) else "",
        "db_path": str(db_path),
        "db_size": db_path.stat().st_size,
        "db_mtime": datetime.fromtimestamp(db_path.stat().st_mtime).isoformat(timespec="seconds"),
        "script_version": SCRIPT_VERSION,
    }

    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA query_only=ON")
    con.execute("BEGIN")

    tc_cols = table_columns(con, "tool_calls")
    sess_cols = table_columns(con, "sessions") if table_exists(con, "sessions") else set()
    agent_cols = table_columns(con, "agents") if table_exists(con, "agents") else set()
    with_sessions = bool(sess_cols)
    with_agents = with_sessions and bool(agent_cols)
    select_base = build_select(tc_cols, sess_cols, agent_cols, with_sessions, with_agents)

    scope_where: list[str] = []
    scope_params: list = []
    if since:
        scope_where.append("tc.called_at >= ?")
        scope_params.append(since)
    if until:
        scope_where.append("tc.called_at <= ?")
        scope_params.append(until)
    where = ["tc.decision = 'Deny'", *scope_where]
    params = list(scope_params)
    where_sql = " AND ".join(where)
    count_joins = " LEFT JOIN sessions s ON s.id = tc.session_id" if with_sessions else ""
    total_deny = con.execute(
        f"SELECT COUNT(*) FROM tool_calls tc{count_joins} WHERE {where_sql}", params
    ).fetchone()[0]
    sql = f"{select_base} WHERE {where_sql} ORDER BY tc.called_at, tc.session_id, tc.seq"
    query_params = list(params)
    if args.max_denials > 0:
        sql += " LIMIT ?"
        query_params.append(args.max_denials)
    # sessionlog 不可用时，每条 Deny 都只有 sessions.user_prompt 这一条初始 prompt；
    # 写入单条记录，避免分析 agent 把“没有多轮授权”误当成“用户没授权”。
    sessionlog_available = sessionlog_dir.is_dir() and not args.no_sessionlog
    prompt_limited = not sessionlog_available
    # 逐行处理，避免 5000 条 × 1MB 的原始行一次性进内存
    denials = [
        row_to_deny(
            r, args.max_detail_bytes,
            history=args.history, prompt_limited=prompt_limited,
        )
        for r in con.execute(sql, query_params)
    ]

    # 每个 Deny session 的上下文：取每条 Deny 前 history 条，去重
    deny_by_session: dict[str, list[int]] = {}
    for d in denials:
        deny_by_session.setdefault(d["session_id"], []).append(int(d["seq"]))
    context: list[dict] = []
    seen_ctx: set[tuple[str, int]] = set()
    for sid, seqs in deny_by_session.items():
        chosen: list[sqlite3.Row] = []
        for seq in seqs:
            # 每条 Deny 只取它之前 history+1 条，避免把整个超长 session 读进内存
            rows = con.execute(
                f"{select_base} WHERE tc.session_id = ? AND tc.seq <= ? "
                "ORDER BY tc.seq DESC LIMIT ?",
                (sid, seq, max(1, args.history + 1)),
            ).fetchall()
            for r in reversed(rows):
                key = (str(r["session_id"]), int(r["seq"]))
                if key in seen_ctx:
                    continue
                seen_ctx.add(key)
                chosen.append(r)
        if args.max_context_calls > 0 and len(chosen) > args.max_context_calls:
            chosen = chosen[-args.max_context_calls:]
        context.extend(context_row(r, args.max_detail_bytes) for r in chosen)
    context.sort(key=lambda d: (str(d.get("session_id", "")), int(d.get("seq") or 0)))

    # prompts
    prompts: list[dict] = []
    prompt_sessions = set(deny_by_session)
    sessionlogs_skipped = 0
    for sid in prompt_sessions:
        fallback = ""
        for d in denials:
            if d["session_id"] == sid and d.get("user_prompt"):
                fallback = d["user_prompt"]
                break
        got, skipped = read_prompts(
            sid, sessionlog_dir, fallback, args.max_prompts, args.max_prompt_bytes,
            max_file_bytes=(args.sessionlog_max_mb * 1024 * 1024 if args.sessionlog_max_mb > 0 else 0),
            enabled=not args.no_sessionlog,
        )
        prompts.extend(got)
        if skipped:
            sessionlogs_skipped += 1

    # archive（可选，只取 Deny，不带上下文）
    archive_denials: list[dict] = []
    if args.include_archive:
        archive_dir = db_path.parent / "archive"
        for p in sorted(archive_dir.glob("tool_calls-*.jsonl.gz")):
            try:
                with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            r = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if r.get("decision") != "Deny":
                            continue
                        called = str(r.get("called_at") or "")
                        if since and called < since:
                            continue
                        if until and called > until:
                            continue
                        if args.max_denials > 0 and len(denials) + len(archive_denials) >= args.max_denials:
                            break
                        detail, truncated = clip_bytes(r.get("action_detail"), args.max_detail_bytes)
                        moss = json_load(r.get("moss_response"), {})
                        if not isinstance(moss, dict):
                            moss = {}
                        archive_denials.append({
                            "tool_call_id": r.get("id"),
                            "session_id": r.get("session_id"),
                            "seq": r.get("seq"),
                            "tool_name": r.get("tool_name"),
                            "command": r.get("command"),
                            "description": r.get("description"),
                            "cwd": r.get("cwd"),
                            "action_type": r.get("action_type"),
                            "action_detail": detail,
                            "decision": "Deny",
                            "risk_level": r.get("risk_level"),
                            "risk_type": r.get("risk_type"),
                            "violated_layers": json_load(r.get("violated_layers"), []),
                            "reason": r.get("reason"),
                            "reason_full": r.get("reason"),
                            "confidence": r.get("confidence"),
                            "analysis_duration_ms": r.get("analysis_duration_ms"),
                            "moss_response": moss,
                            "storage_degraded": int(r.get("storage_degraded") or 0),
                            "detail_truncated": truncated,
                            "called_at": called,
                            "l3_async_id": r.get("l3_async_id") or "",
                            "l3_async_decision": r.get("l3_async_decision") or "",
                            "l3_async_outcome": r.get("l3_async_outcome") or "",
                            "l3_async_reason": r.get("l3_async_reason") or "",
                            "l3_async_risk_level": r.get("l3_async_risk_level") or "",
                            "l3_async_risk_type": r.get("l3_async_risk_type") or "",
                            "l3_async_duration_ms": r.get("l3_async_duration_ms") or 0,
                            "l3_async_completed_at": r.get("l3_async_completed_at") or "",
                            "agent_type": "", "agent_version": "", "hostname": "",
                            "user_prompt": "", "session_cwd": "", "os_type": "",
                            "session_created_at": "", "archive": True,
                            "source": moss.get("source") or "",
                            "policy": moss.get("policy") or "",
                            "violated_policy": moss.get("violated_policy") or [],
                            "l3_outcome": moss.get("l3_outcome") or "",
                            "evidence": moss.get("evidence") or [],
                            "rule_hint": moss.get("rule_hint") or "",
                            "context_window": 0,
                            "context_limited": True,
                            "prompt_limited": True,
                        })
            except OSError:
                continue

    # 概况统计必须在关库前做；不受 --max-denials 影响，统计的是时间范围内全部记录。
    try:
        summary = build_summary(con, tc_cols, scope_where, scope_params, since, until)
        summary["archive_included"] = bool(args.include_archive)
        summary["archive_available"] = any(
            (db_path.parent / "archive").glob("tool_calls-*.jsonl.gz")
        )
    except Exception as exc:  # noqa: BLE001 - 统计失败不能让整个证据包失败
        summary = {"error": f"{type(exc).__name__}: {exc}"}

    con.rollback()
    con.close()

    all_denials = denials + archive_denials
    if isinstance(summary, dict) and not summary.get("error"):
        summary["export"] = {
            "denials_hot_exported": len(denials),
            "denials_available": int(total_deny),
            "denials_archive_exported": len(archive_denials),
            "denials_capped": bool(args.max_denials > 0 and total_deny > args.max_denials),
            "max_denials": args.max_denials,
        }
    # 写文件
    def write_jsonl(name: str, rows: list[dict]) -> None:
        with (work / name).open("w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")

    write_jsonl("denials.jsonl", all_denials)
    write_jsonl("context.jsonl", context)
    write_jsonl("prompts.jsonl", prompts)
    copied_rules = copy_rules(rules_dir, work / "rules_snapshot")
    if runtime_config:
        shutil.copy2(runtime_config, work / "rules_snapshot" / "agent_moss_runtime.json")
        copied_rules.append("rules_snapshot/agent_moss_runtime.json")
    (work / "versions.json").write_text(json.dumps(versions, ensure_ascii=False, indent=2), encoding="utf-8")
    write_analyze_prompt(work / "analyze_prompt.md", versions, bool(prompts))
    write_report_template(work / "report_template.md")
    write_start_here(work / "START_HERE.md")
    degraded = sum(1 for d in all_denials if d.get("storage_degraded"))
    truncated = sum(1 for d in all_denials if d.get("detail_truncated"))
    context_limited_count = sum(1 for d in all_denials if d.get("context_limited"))
    prompt_limited_count = sum(1 for d in all_denials if d.get("prompt_limited"))
    manifest = {
        "bundle": bundle_name,
        "script": "collect_fp_evidence.py",
        "script_version": SCRIPT_VERSION,
        "collected_at": versions["collected_at"],
        "hostname": host,
        "db_path": str(db_path),
        "db_size": versions["db_size"],
        "snapshot": False,
        "since": since,
        "until": until,
        "denials": len(all_denials),
        "denials_total_available": total_deny,
        "denials_capped": bool(args.max_denials > 0 and total_deny > args.max_denials),
        "denials_hot": len(denials),
        "denials_archive": len(archive_denials),
        "context_rows": len(context),
        "sessions": len(deny_by_session),
        "prompts": len(prompts),
        "degraded": degraded,
        "detail_truncated": truncated,
        "context_limited": context_limited_count,
        "prompt_limited": prompt_limited_count,
        "max_denials": args.max_denials,
        "max_detail_bytes": args.max_detail_bytes,
        "history": args.history,
        "rules_dir": str(rules_dir) if rules_dir else "",
        "rules_files": copied_rules,
        "runtime_config": str(runtime_config) if runtime_config else "",
        "sessionlog_dir": str(sessionlog_dir) if (sessionlog_dir.is_dir() and not args.no_sessionlog) else "",
        "sessionlog_disabled": bool(args.no_sessionlog),
        "sessionlog_max_mb": args.sessionlog_max_mb,
        "sessionlogs_skipped": sessionlogs_skipped,
        "include_archive": bool(args.include_archive),
        "summary": summary,
    }
    (work / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in sorted(work.rglob("*")):
            if p.is_file():
                z.write(p, arcname=str(Path(bundle_name) / p.relative_to(work)))
    size = out.stat().st_size
    h = hashlib.sha256()
    with out.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    sha = h.hexdigest()
    Path(str(out) + ".sha256").write_text(f"{sha}  {out.name}\n", encoding="utf-8")

    if not args.keep_dir:
        shutil.rmtree(tmp, ignore_errors=True)

    print("=" * 68)
    print(" AgentMoss 误报证据采集")
    print("=" * 68)
    print(f" 输出文件 : {out} ({size/1024/1024:.2f} MB)")
    print(f" sha256   : {sha}")
    print(f" 数据库   : {db_path}")
    print(f" 规则     : {rules_dir or '未找到（包内不含规则快照）'}")
    print(
        f" sessionlog: "
        f"{sessionlog_dir if sessionlog_dir.is_dir() else '未找到（回退 sessions.user_prompt）'}"
    )
    print("\n[导出内容]")
    print(f"  Deny     : {len(all_denials):,} 条（热库 {len(denials):,} / 归档 {len(archive_denials):,}）")
    print(f"  上下文   : {len(context):,} 条 | prompt {len(prompts):,} 条 | 规则 {len(copied_rules)} 个")
    print(
        f"  完整性   : 截断 {truncated:,} 条 | 降级 {degraded:,} 条 | "
        f"上下文受限 {context_limited_count:,} 条 | prompt 受限 {prompt_limited_count:,} 条"
    )
    print_summary(summary)
    if args.max_denials > 0 and total_deny > args.max_denials:
        print(f"注意：时间范围内共有 {total_deny} 条 Deny，本次只导出前 {args.max_denials} 条；"
              f"要全量请加 --max-denials 0", file=sys.stderr)
    if args.keep_dir:
        print(f"临时目录: {work}")
    print("=" * 68)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
