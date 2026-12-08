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
    assert "L3 实际调用占 60.00%" in text


def test_audit_config_shows_runtime_timeouts():
    doctor = _load_doctor()
    cfg = doctor.audit_config(
        {"AGENT_MOSS_LLM_TIMEOUT": "90", "AGENT_MOSS_DISABLE_LLM": "0"},
        {"AGENT_GATE_MOSS_TIMEOUT": "330"},
        8,
    )
    assert "90（环境变量）" in cfg["runtime_env"]["agent_moss"]["AGENT_MOSS_LLM_TIMEOUT"]
    assert "330（环境变量）" in cfg["runtime_env"]["agent_gate"]["AGENT_GATE_MOSS_TIMEOUT"]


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
    assert "[耗时]" in out
    assert "[L3 调用]" in out
    assert "[最慢工具 Top 5]" in out
    assert "[一句话结论]" in out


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
    })
    assert "- L3 实际调用：3 条" in md
    assert "- L3 未实际调用：2 条" in md
    assert "- L3 未知：0 条" in md
    assert "P50：8000.0 ms" in md
    assert "**P50**" in md and "**P95**" in md and "**P99**" in md
    assert "L2.2：1 条" in md
