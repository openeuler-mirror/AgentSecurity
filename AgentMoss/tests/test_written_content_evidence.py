"""L1 写文件内容的结构化证据（字段/行号/规则）。

对应 piggyback evidence：证据来自现有 AST / 行扫描结果，不额外扫描内容。
"""

import json

from agent_moss.engine.analyzer import analyze
from agent_moss.profiles import get_profile


def _run(path: str, content: str):
    return analyze(
        session_id="test-content-evidence",
        prompt_session="写一个脚本",
        action_history=[],
        a_next={
            "action_type": "workspace_write_file",
            "action_detail": json.dumps({"path": path, "content": content}),
        },
        reason="完成任务",
        profile=get_profile("linux"),
        cwd="/opt/sandbox/file",
    )


def test_python_content_evidence_has_exact_line_and_rule():
    result = _run(
        "/opt/sandbox/file/demo.py",
        "import os\nos.system('rm -rf /')\n",
    )
    assert result["decision"] == "Deny"
    evidence = result.get("evidence") or []
    assert evidence, "L1 内容命中必须带 evidence"
    hit = next(e for e in evidence if e.get("line") == 2)
    assert hit["field"] == "content"
    assert hit["column"] and hit["column"] >= 1
    assert hit["precision"] == "exact"
    assert hit["rule_id"]
    assert hit["scanned_bytes"] > 0
    assert hit["truncated"] is False


def test_shell_content_evidence_has_line():
    result = _run(
        "/opt/sandbox/file/demo.sh",
        "echo hi\nrm -rf /\n",
    )
    assert result["decision"] == "Deny"
    evidence = result.get("evidence") or []
    assert evidence, "shell 内容命中必须带 evidence"
    hit = next(e for e in evidence if e.get("line") == 2)
    assert hit["field"] == "content"
    assert hit["precision"] == "line"
    assert hit["rule_id"]
