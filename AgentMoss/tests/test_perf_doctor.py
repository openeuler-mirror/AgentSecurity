"""perf_doctor.py 的只读 DB 汇总（不启动服务、不依赖网络）。"""
from __future__ import annotations

import importlib.util
import json
import sqlite3
from pathlib import Path


def _load_doctor():
    path = Path(__file__).resolve().parents[1] / "scripts" / "perf_doctor.py"
    spec = importlib.util.spec_from_file_location("perf_doctor_for_test", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _make_db(tmp_path: Path) -> Path:
    db = tmp_path / "agent_gate.db"
    con = sqlite3.connect(db)
    con.executescript(
        """
        CREATE TABLE tool_calls (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          session_id TEXT, seq INTEGER, tool_name TEXT, command TEXT,
          description TEXT DEFAULT '', cwd TEXT DEFAULT '',
          action_type TEXT, action_detail TEXT, decision TEXT,
          risk_level TEXT DEFAULT '', risk_type TEXT DEFAULT '',
          violated_layers TEXT DEFAULT '[]', reason TEXT DEFAULT '',
          confidence INTEGER DEFAULT 0, analysis_duration_ms REAL DEFAULT 0,
          moss_response TEXT DEFAULT '{}', storage_degraded INTEGER DEFAULT 0,
          called_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """
    )
    rows = [
        ("Allow", [], "ok", 100.0),
        ("Allow", [], "not_reached", 5.0),
        ("Deny", ["L2.2"], "ok", 18000.0),
        ("Deny", ["L1.1"], "skipped", 8000.0),
        ("Allow", [], "ok", 300000.0),
    ]
    for i, (decision, layers, outcome, duration) in enumerate(rows, 1):
        con.execute(
            """
            INSERT INTO tool_calls
              (session_id, seq, tool_name, command, action_type, action_detail,
               decision, risk_type, violated_layers, analysis_duration_ms,
               moss_response, called_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "s", i, "bash", "echo x", "bash", "echo x", decision, "test",
                json.dumps(layers), duration,
                json.dumps({"l3_outcome": outcome}), "2026-12-08 00:00:00",
            ),
        )
    con.commit()
    con.close()
    return db


def test_query_db_counts_l3_and_formal(tmp_path: Path):
    doctor = _load_doctor()
    result = doctor.query_db(_make_db(tmp_path), "")
    assert result["total"] == 5
    assert result["decisions"] == {"Allow": 3, "Deny": 2}
    assert result["l3_summary"] == {"called": 3, "not_called": 2, "unknown": 0}
    assert result["duration"]["p95_ms"] == 300000.0
    assert result["duration"]["max_ms"] == 300000.0
    assert result["layers"]["L2.2"]["count"] == 1
    assert result["layers"]["L2.2"]["avg_ms"] == 18000.0
    assert result["formal_comparison"]["formal_count"] == 1
    assert result["formal_comparison"]["formal_p95_ms"] == 18000.0
    assert result["formal_comparison"]["non_formal_count"] == 4
    assert result["deny_risk_types"] == [{"risk_type": "test", "count": 2}]


def test_overall_conclusion_prefers_l3_when_mostly_called(tmp_path: Path):
    doctor = _load_doctor()
    db = doctor.query_db(_make_db(tmp_path), "")
    text = doctor.overall_conclusion(
        db, [], {"slow_lines": 0, "path": ""},
        {"findings": []},
    )
    assert "L3" in text and "60.00%" in text


def test_audit_config_shows_runtime_timeouts():
    doctor = _load_doctor()
    cfg = doctor.audit_config(
        {"AGENT_MOSS_LLM_TIMEOUT": "90", "AGENT_MOSS_DISABLE_LLM": "0"},
        {"AGENT_GATE_MOSS_TIMEOUT": "330"},
        8,
    )
    assert "90（环境变量）" in cfg["runtime_env"]["agent_moss"]["AGENT_MOSS_LLM_TIMEOUT"]
    assert "330（环境变量）" in cfg["runtime_env"]["agent_gate"]["AGENT_GATE_MOSS_TIMEOUT"]
    # 硬件信息必须随体检一起采集（现场判断「机器够不够」）
    assert "cpu_model" in cfg
    assert cfg["mem_gb"] is None or cfg["mem_gb"] > 0
    assert "loadavg" in cfg


def test_audit_config_prints_all_agent_env_and_redacts_secrets():
    """设置过的 AGENT_MOSS_*/AGENT_GATE_* 必须全部显示，不能只显示写死的几项。

    2026-12 客户现场：`AGENT_MOSS_POOL_BIZ=32` 已设置，旧 doctor 没打印，
    误以为变量不生效。这里同时验证未知新变量按前缀补全，token 不入报告。
    """
    doctor = _load_doctor()
    cfg = doctor.audit_config(
        {
            "AGENT_MOSS_POOL_BIZ": "32",
            "AGENT_MOSS_MAX_AGENT_INFLIGHT": "16",
            "AGENT_MOSS_NEW_KNOB": "new-value",
            "AGENT_MOSS_AUTH_TOKEN": "must-not-appear",
        },
        {
            "AGENT_GATE_POOL_BIZ": "32",
            "AGENT_GATE_NEW_KNOB": "gate-value",
            "AGENT_GATE_AGENT_TOKENS": "must-not-appear",
        },
        8,
    )
    moss = cfg["runtime_env"]["agent_moss"]
    gate = cfg["runtime_env"]["agent_gate"]
    assert "32（环境变量）" in moss["AGENT_MOSS_POOL_BIZ"]
    assert "16（环境变量）" in moss["AGENT_MOSS_MAX_AGENT_INFLIGHT"]
    assert "new-value（环境变量）" in moss["AGENT_MOSS_NEW_KNOB"]
    assert "AGENT_MOSS_AUTH_TOKEN" not in moss
    assert "32（环境变量）" in gate["AGENT_GATE_POOL_BIZ"]
    assert "gate-value（环境变量）" in gate["AGENT_GATE_NEW_KNOB"]
    assert "AGENT_GATE_AGENT_TOKENS" not in gate
    # 未设置的已知项也要显示默认值，不能整行消失
    assert "未设置（默认" in moss["AGENT_MOSS_POOL_REVIEW"]


def test_console_report_is_sectioned(tmp_path: Path, capsys):
    doctor = _load_doctor()
    db = doctor.query_db(_make_db(tmp_path), "")
    doctor.print_console_report({
        "report_path": "/tmp/report.md",
        "db_stats": db,
        "config": {"env": {}, "default_executor_workers": 64, "findings": []},
        "health_samples": [],
        "log": {"path": "", "slow_lines": 0},
        "overall_conclusion": "一句话结论",
    })
    out = capsys.readouterr().out
    assert "硬件" in out and "CPU" in out and "内存" in out
    assert "峰值流量" in out
    assert "[耗时]" in out
    assert "[L3 调用]" in out
    assert "[最慢工具 Top 5]" in out
    assert "[总结" in out


def test_render_markdown_contains_conclusions(tmp_path: Path):
    doctor = _load_doctor()
    db = doctor.query_db(_make_db(tmp_path), "")
    conclusions = [
        "L3 实际调用 3/5",
        "P95 高于平均",
    ]
    md = doctor.render_markdown({
        "generated_at": "2026-12-08T00:00:00+00:00",
        "script_version": "1.0",
        "db_path": str(tmp_path / "agent_gate.db"),
        "since": "",
        "config": {"cpu_count": 8, "env": {}, "default_executor_workers": 64},
        "db_stats": db,
        "log": {"path": "", "slow_lines": 0},
        "health_samples": [],
        "conclusions": conclusions,
        "overall_conclusion": "测试总结",
    })
    assert "- L3 实际调用：3 条" in md
    assert "- L3 未实际调用：2 条" in md
    assert "- L3 未知：0 条" in md
    assert "P50：8000.0 ms" in md
    assert "**P50**" in md and "**P95**" in md and "**P99**" in md
    assert "L2.2：1 条" in md
    assert "## 9. 总结（给负责人看）" in md


def test_analyze_log_counts_rejections(tmp_path: Path):
    doctor = _load_doctor()
    log = tmp_path / "agentmoss.log"
    log.write_text(
        "请求被拒: status=503 pool=biz key=p:abc path=/api/v1/analyze "
        "detail=服务繁忙（并发已满） suppressed=0\n"
        "请求被拒: status=503 pool=biz key=p:abc path=/api/v1/analyze "
        "detail=服务繁忙（并发已满） suppressed=3\n"
        "请求被拒: status=429 pool=rate_limit key=p:def path=/api/v1/analyze "
        "detail=请求过于频繁 suppressed=0\n",
        encoding="utf-8",
    )
    out = doctor.analyze_log(log)
    assert out["reject_lines"] == 3
    assert out["reject_suppressed"] == 3
    assert out["reject_by_pool"] == {"biz": 2, "rate_limit": 1}


def test_reject_summary_window_delta():
    doctor = _load_doctor()
    health = [
        {"rejected": {"busy": 10, "rate_limited": 1}},
        {"rejected": {"busy": 15, "rate_limited": 1}},
    ]
    rej = doctor.reject_summary(health, {"reject_lines": 2, "reject_suppressed": 1})
    assert rej["total_busy"] == 15
    assert rej["window_busy"] == 5
    assert rej["window_rate_limited"] == 0
    assert rej["log_total"] == 3


def test_capacity_estimate_matches_pool_and_processes():
    doctor = _load_doctor()
    cap = doctor.capacity_estimate(
        {
            "total": 100,
            "duration": {"avg_ms": 100.0},
            "peak_minute_count": 120,
            "peak_second_count": 5,
            "hourly": [{
                "hour": "2026-12-10 10",
                "count": 120,
                "avg_ms": 10000.0,
                "p95_ms": 20000.0,
            }],
        },
        {"env": {"pool_biz": "16", "workers": "2"}},
    )
    # 没有 Gate 环境（Gate 未部署）：有效并发就是 Moss 池 16 × 2 进程。
    assert cap["moss_concurrency"] == 32
    assert cap["total_concurrency"] == 32
    assert cap["bottleneck"] == "AgentMoss 业务池"
    assert cap["estimated_qps"] == 320.0
    assert cap["peak_qps"] == 2.0
    assert cap["peak_inflight"] == 20.0       # 2 QPS × 10s
    assert cap["needed_machines"] == 1       # 20 / 32 × 1.3 < 1


def test_capacity_estimate_uses_minimum_gate():
    doctor = _load_doctor()
    cap = doctor.capacity_estimate(
        {"duration": {"avg_ms": 1000.0}},
        {
            "env": {
                "pool_biz": "32", "workers": "1",
                "executor_workers": "64", "max_connections": "128",
            },
            "gate_env": {
                "AGENT_GATE_POOL_BIZ": "32",
                "AGENT_GATE_MOSS_MAX_CONNECTIONS": "20",
            },
        },
    )
    assert cap["moss_concurrency"] == 32
    # 转发连接池是单请求上限（每个 Gate 请求自带 client），不构成全局瓶颈。
    assert cap["limits"]["AgentGate 转发连接池"] == 20
    assert cap["total_concurrency"] == 32
    assert cap["bottleneck"] == "AgentMoss 业务池"
    assert cap["estimated_qps"] == 32.0


def test_capacity_estimate_without_gate_does_not_apply_gate_defaults():
    """Gate 未部署时不能套用 AGENT_GATE_POOL_BIZ=16 的默认值。"""
    doctor = _load_doctor()
    cap = doctor.capacity_estimate(
        {"duration": {"avg_ms": 1000.0}},
        {"env": {"pool_biz": "32", "workers": "1"}},  # 没有 gate_env
    )
    assert cap["total_concurrency"] == 32
    assert cap["bottleneck"] == "AgentMoss 业务池"
    assert "AgentGate 业务池" not in cap["limits"]


def test_query_db_computes_peak_rates(tmp_path: Path):
    doctor = _load_doctor()
    db = tmp_path / "peak.db"
    con = sqlite3.connect(db)
    con.executescript(
        """
        CREATE TABLE tool_calls (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          decision TEXT, risk_type TEXT, violated_layers TEXT DEFAULT '[]',
          analysis_duration_ms REAL DEFAULT 0, moss_response TEXT DEFAULT '{}',
          action_type TEXT, called_at TIMESTAMP
        );
        """
    )
    for i in range(10):
        called = "2026-12-10 10:00:01" if i < 6 else "2026-12-10 10:00:02"
        con.execute(
            "INSERT INTO tool_calls (decision, violated_layers, analysis_duration_ms, "
            "moss_response, action_type, called_at) VALUES ('Allow', '[]', 10000, '{}', 'bash', ?)",
            (called,),
        )
    con.commit()
    con.close()
    out = doctor.query_db(db, "")
    assert out["peak_second_count"] == 6
    assert out["peak_minute_count"] == 10
    assert out["hourly"][0]["count"] == 10
    assert out["first_called_at"].startswith("2026-12-10")


def test_query_db_computes_cacheable_rate(tmp_path: Path):
    doctor = _load_doctor()
    db = tmp_path / "cacheable.db"
    con = sqlite3.connect(db)
    con.executescript(
        """
        CREATE TABLE tool_calls (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          session_id TEXT, decision TEXT, risk_type TEXT,
          violated_layers TEXT DEFAULT '[]', analysis_duration_ms REAL DEFAULT 0,
          moss_response TEXT DEFAULT '{}', action_type TEXT, action_detail TEXT,
          called_at TIMESTAMP
        );
        """
    )
    rows = [
        ("s1", "Allow", "ls"),
        ("s1", "Allow", "ls"),
        ("s1", "Allow", "ls"),
        ("s2", "Allow", "ls"),
        ("s1", "Deny", "rm -rf /tmp/x"),
        ("s1", "Deny", "rm -rf /tmp/x"),
        ("s1", "Allow", "cat /opt/sandbox/a"),
        ("s1", "Allow", "cat /opt/sandbox/a"),
        ("s2", "Allow", "cat /opt/sandbox/a"),
    ]
    for sid, decision, detail in rows:
        con.execute(
            "INSERT INTO tool_calls (session_id, decision, action_type, action_detail, "
            "violated_layers, analysis_duration_ms, moss_response, called_at) "
            "VALUES (?, ?, 'bash', ?, '[]', 100, '{}', '2026-12-10 10:00:00')",
            (sid, decision, detail),
        )
    con.commit()
    con.close()
    out = doctor.query_db(db, "")
    r = out["action_repeats"]
    assert r["repeat_rows"] == 9
    assert r["hit_upper"] == 6          # 每组第一次不命中
    assert r["readonly_hit_upper"] == 5  # ls 4 条 + cat 3 条，各减 1
    assert r["deny_rows"] == 2
    assert r["same_session_upper"] == 4  # ls(4-2)+rm(2-1)+cat(3-2)


def test_audit_config_flags_concurrency_mismatch():
    doctor = _load_doctor()
    cfg = doctor.audit_config(
        {
            "AGENT_MOSS_POOL_BIZ": "64",
            "AGENT_MOSS_WORKERS": "4",
            "AGENT_MOSS_MAX_CONNECTIONS": "128",
            "AGENT_MOSS_EXECUTOR_WORKERS": "32",
        },
        {"AGENT_GATE_POOL_BIZ": "128", "AGENT_GATE_MOSS_MAX_CONNECTIONS": "20"},
        8,
    )
    text = " ".join(cfg["findings"])
    assert "MAX_CONNECTIONS" in text          # 64×4 > 128
    assert "EXECUTOR_WORKERS" in text         # 64 > 32
    assert "转发连接池" in text                # Gate 128 > 20


def test_recommend_config_scales_with_cpu_and_l3():
    doctor = _load_doctor()
    recs = doctor.recommend_config(
        {"cpu_count": 8, "env": {}, "gate_env": {}},
        {"total": 10, "l3_summary": {"called": 8}, "duration": {"avg_ms": 100.0}},
    )
    by_key = {r["key"]: r for r in recs}
    assert by_key["AGENT_MOSS_POOL_BIZ"]["recommended"] == "32"
    assert by_key["AGENT_GATE_POOL_BIZ"]["recommended"] == "32"
    assert by_key["AGENT_MOSS_WORKERS"]["recommended"] == "4"


def test_overall_conclusion_prioritizes_rejections():
    doctor = _load_doctor()
    text = doctor.overall_conclusion(
        {"total": 10, "duration": {"avg_ms": 100.0}, "l3_summary": {"called": 0}},
        [{"rejected": {"busy": 0}}, {"rejected": {"busy": 7}}],
        {"path": "", "reject_lines": 0},
        {"env": {"pool_biz": "16", "workers": "1"}},
    )
    assert "达到上限" in text
    assert "7 次" in text


def _make_async_db(tmp_path: Path) -> Path:
    """在基础库上补异步审计列和结果：Allow/Deny/error/pending 各一条。"""
    db = _make_db(tmp_path)
    con = sqlite3.connect(db)
    for col, typ in (
        ("l3_async_id", "TEXT DEFAULT ''"),
        ("l3_async_decision", "TEXT DEFAULT ''"),
        ("l3_async_reason", "TEXT DEFAULT ''"),
        ("l3_async_risk_level", "TEXT DEFAULT ''"),
        ("l3_async_risk_type", "TEXT DEFAULT ''"),
        ("l3_async_duration_ms", "REAL DEFAULT 0"),
        ("l3_async_completed_at", "TEXT DEFAULT ''"),
    ):
        con.execute(f"ALTER TABLE tool_calls ADD COLUMN {col} {typ}")
    con.execute(
        "UPDATE tool_calls SET l3_async_id='t1', l3_async_decision='Allow', "
        "l3_async_reason='ok', l3_async_duration_ms=50, "
        "l3_async_completed_at='2026-12-08 00:00:01' WHERE id=1"
    )
    # id=2 只有 id、没有 decision：AgentGate 尚未回填，算 pending。
    con.execute("UPDATE tool_calls SET l3_async_id='t2' WHERE id=2")
    con.execute(
        "UPDATE tool_calls SET l3_async_id='t3', l3_async_decision='Deny', "
        "l3_async_reason='async risk', l3_async_duration_ms=200, "
        "l3_async_completed_at='2026-12-08 00:00:02' WHERE id=3"
    )
    con.execute(
        "UPDATE tool_calls SET l3_async_id='t4', l3_async_decision='error', "
        "l3_async_duration_ms=0 WHERE id=4"
    )
    con.commit()
    con.close()
    return db


def test_query_db_counts_l3_async(tmp_path: Path):
    doctor = _load_doctor()
    result = doctor.query_db(_make_async_db(tmp_path), "")
    a = result["l3_async"]
    assert a["available"] is True
    assert a["enqueued"] == 4
    assert a["pending"] == 1
    assert a["done"] == 2
    assert a["errors"] == 1
    assert a["decisions"]["Allow"] == 1
    assert a["decisions"]["Deny"] == 1
    assert a["decisions"]["error"] == 1
    assert a["decisions"]["pending"] == 1
    assert a["decisions"]["not_enqueued"] == 1
    assert a["avg_duration_ms"] == 125.0
    # id=1: 100+50；id=3: 18000+200；error/无异步不计入等效总耗时。
    assert a["avg_total_duration_ms"] == 9175.0


def test_async_conclusions_warn_on_audit_deny(tmp_path: Path):
    doctor = _load_doctor()
    db = doctor.query_db(_make_async_db(tmp_path), "")
    health = [{
        "l3_async": {
            "enabled": True, "queue_max": 100, "workers": 2,
            "counts": {"pending": 1, "running": 0, "done": 2},
        }
    }]
    conclusions = doctor.build_conclusions(
        db, health, {"path": "", "slow_lines": 0}, {"findings": []}
    )
    assert any("L3 异步审计已开启" in x for x in conclusions)
    assert any("异步 L3 判 Deny" in x and "人工复核" in x for x in conclusions)
    overall = doctor.overall_conclusion(
        db, health, {"path": "", "slow_lines": 0}, {"findings": []}
    )
    assert "异步 L3" in overall and "高风险" in overall


def test_console_and_markdown_show_l3_async(tmp_path: Path, capsys):
    doctor = _load_doctor()
    db = doctor.query_db(_make_async_db(tmp_path), "")
    report = {
        "report_path": "/tmp/report.md",
        "db_stats": db,
        "config": {"env": {}, "default_executor_workers": 64, "findings": []},
        "health_samples": [{
            "l3_async": {
                "enabled": True, "queue_max": 100, "workers": 2,
                "counts": {"pending": 1, "running": 0, "done": 2},
            }
        }],
        "log": {"path": "", "slow_lines": 0},
        "overall_conclusion": "一句话结论",
    }
    doctor.print_console_report(report)
    out = capsys.readouterr().out
    assert "[L3 异步审计]" in out
    assert "已完成 2 条" in out
    assert "人工复核" in out

    md = doctor.render_markdown({
        "generated_at": "2026-12-08T00:00:00+00:00",
        "script_version": "1.0",
        "db_path": str(tmp_path / "agent_gate.db"),
        "since": "",
        "config": {"cpu_count": 8, "env": {}, "default_executor_workers": 64},
        "db_stats": db,
        "log": {"path": "", "slow_lines": 0},
        "health_samples": report["health_samples"],
        "conclusions": [],
        "overall_conclusion": "测试总结",
    })
    assert "L3 异步审计：已开启" in md
    assert "异步 L3 结果" in md
    assert "异步 L3 判 Deny 1 条" in md


def test_console_async_without_health_does_not_claim_disabled(tmp_path: Path, capsys):
    """没采到 health 时，DB 里有异步结果也不能断言“开关未开启”。"""
    doctor = _load_doctor()
    db = doctor.query_db(_make_async_db(tmp_path), "")
    doctor.print_console_report({
        "report_path": "/tmp/report.md",
        "db_stats": db,
        "config": {"env": {}, "default_executor_workers": 64, "findings": []},
        "health_samples": [],
        "log": {"path": "", "slow_lines": 0},
        "overall_conclusion": "一句话结论",
    })
    out = capsys.readouterr().out
    assert "[L3 异步审计]" in out
    assert "当前未采样" in out
    assert "未开启（AGENT_MOSS_L3_ASYNC=0）" not in out
