"""collect_fp_evidence.py 的采集概况统计（纯静态读取 tool_calls）。"""
from __future__ import annotations

import importlib.util
import json
import sqlite3
from pathlib import Path


def _load_collector():
    # 兼容主仓与发行源码仓布局：从当前文件向上查找仓根 scripts/collect_fp_evidence.py。
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "scripts" / "collect_fp_evidence.py"
        if candidate.exists():
            path = candidate
            break
    else:
        raise FileNotFoundError("scripts/collect_fp_evidence.py not found")
    spec = importlib.util.spec_from_file_location("collect_fp_evidence_for_test", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _make_db(tmp_path: Path) -> sqlite3.Connection:
    db = tmp_path / "agent_gate.db"
    con = sqlite3.connect(db)
    con.executescript(
        """
        CREATE TABLE tool_calls (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          session_id TEXT NOT NULL,
          seq INTEGER NOT NULL,
          tool_name TEXT NOT NULL,
          command TEXT NOT NULL,
          description TEXT DEFAULT '',
          cwd TEXT DEFAULT '',
          action_type TEXT NOT NULL,
          action_detail TEXT NOT NULL,
          decision TEXT NOT NULL,
          risk_level TEXT DEFAULT '',
          risk_type TEXT DEFAULT '',
          violated_layers TEXT DEFAULT '[]',
          reason TEXT DEFAULT '',
          confidence INTEGER DEFAULT 0,
          analysis_duration_ms REAL DEFAULT 0,
          moss_response TEXT DEFAULT '{}',
          storage_degraded INTEGER DEFAULT 0,
          called_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """
    )
    rows = [
        ("Allow", [], "not_reached", 5.0),
        ("Allow", [], "skipped", 6.0),
        ("Allow", [], "ok", 100.0),
        ("Allow", [], "reasoning_fallback", 120.0),
        ("Allow", [], "fail_open", 50.0),
        ("Deny", ["L1.1"], "not_reached", 2.0),
        ("Deny", ["L2.1"], "not_reached", 10.0),
        ("Deny", ["L3.1"], "ok", 200.0),
        ("Deny", ["L2.1", "L3.1"], "failed_but_blocked", 150.0),
        ("Deny", [], "circuit_open", 3.0),
    ]
    for i, (decision, layers, l3_outcome, duration) in enumerate(rows, 1):
        con.execute(
            """
            INSERT INTO tool_calls
              (session_id, seq, tool_name, command, action_type, action_detail,
               decision, risk_level, risk_type, violated_layers, reason, confidence,
               analysis_duration_ms, moss_response, called_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"s{i % 2}",
                i,
                "bash",
                f"echo {i}",
                "shell",
                f"echo {i}",
                decision,
                "high" if decision == "Deny" else "low",
                "test",
                json.dumps(layers),
                "test",
                90,
                duration,
                json.dumps({"l3_outcome": l3_outcome}),
                f"2026-12-0{1 + i % 7} 12:00:00",
            ),
        )
    con.commit()
    con.row_factory = sqlite3.Row
    return con


def test_summary_counts_layers_latency_and_l3(tmp_path: Path):
    collector = _load_collector()
    con = _make_db(tmp_path)
    try:
        summary = collector.build_summary(
            con, collector.table_columns(con, "tool_calls"), [], [], "", ""
        )
    finally:
        con.close()

    assert summary["total"] == 10
    assert summary["decision_counts"] == {"Allow": 5, "Deny": 5}
    assert summary["deny_layers"] == {
        "L1": 1,
        "L2": 2,
        "L3": 2,
        "multi_layer": 1,
        "no_layer": 1,
    }
    assert summary["avg_duration_ms"]["available"] is True
    assert summary["avg_duration_ms"]["all"] == 64.6
    assert summary["avg_duration_ms"]["by_decision"]["Allow"] == 56.2
    assert summary["avg_duration_ms"]["by_decision"]["Deny"] == 73.0
    # 实际调用 L3：ok ×2 + reasoning_fallback + fail_open + failed_but_blocked
    assert summary["l3"]["called"]["count"] == 5
    assert summary["l3"]["called"]["avg_ms"] == 124.0
    # 未实际调用：not_reached + skipped + circuit_open
    assert summary["l3"]["not_called"]["count"] == 5
    assert summary["l3"]["not_called"]["avg_ms"] == 5.2
    assert summary["l3"]["unknown"]["count"] == 0


def test_print_summary_mentions_scope_and_l3(tmp_path: Path, capsys):
    collector = _load_collector()
    con = _make_db(tmp_path)
    try:
        summary = collector.build_summary(
            con, collector.table_columns(con, "tool_calls"), [], [], "", ""
        )
    finally:
        con.close()

    collector.print_summary(summary)
    out = capsys.readouterr().out
    assert "记录总数 : 10 条" in out
    assert "Allow    : 5 条（50.00%）" in out
    assert "Deny     : 5 条（50.00%）" in out
    assert "L1       : 1 条（20.00%）" in out
    assert "L2       : 2 条（40.00%）" in out
    assert "L3       : 2 条（40.00%）" in out
    assert "多层级   : 1 条（20.00%）" in out
    assert "无层信息 : 1 条（20.00%）" in out
    assert "实际调用   : 5 条（50.00%）" in out
    assert "不受 --max-denials 导出上限影响" in out

    summary["export"] = {
        "denials_hot_exported": 10,
        "denials_available": 1338,
        "denials_archive_exported": 0,
        "denials_capped": True,
        "max_denials": 10,
    }
    collector.print_summary(summary)
    capped_out = capsys.readouterr().out
    assert "导出不完整" in capped_out
    assert "10 / 1,338 条" in capped_out
    assert "--max-denials 0" in capped_out
