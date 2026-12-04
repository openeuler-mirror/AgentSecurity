"""脚本内容兜底：沙箱外部署读不到 write_file 创建的脚本时，用会话历史正文。

客户现场 AgentMoss 与工具沙箱可能不在同一文件系统：agent 用 write_file 写了
`parse_extract.py`，随后 `python3 parse_extract.py`，但 Moss 进程读不到该文件。
此前只能按“脚本不存在”降级（或旧版本直接拒绝）。本测试确保：历史里有完整
write_file 正文时，仍按脚本内容做 L1 扫描——恶意内容要拦，正常内容要放。
"""

import json
import os
import uuid

from agent_moss.engine.analyzer import analyze
from agent_moss.infra.config import (
    Config,
    LLMConfig,
    RetryConfig,
    SecurityConfig,
    TimeoutConfig,
)
from agent_moss.profiles import get_profile


def _config() -> Config:
    return Config(
        llm=LLMConfig(api_key="", model="", base_url=""),
        timeout=TimeoutConfig(
            total_timeout=5, prompt1_timeout=3, prompt2_timeout=2, step_interval=0,
        ),
        retry=RetryConfig(max_retries=1, retry_interval=0),
        security=SecurityConfig(
            enabled=True,
            heuristic_enabled=True,
            logic_rules_enabled=True,
            llm_analysis_enabled=False,
        ),
    )


def _run(script_path: str, content: str) -> dict:
    history = [{
        "action_type": "write_file",
        "action_detail": json.dumps(
            {"path": script_path, "content": content}, ensure_ascii=False,
        ),
    }]
    return analyze(
        session_id=f"test-history-{uuid.uuid4().hex[:8]}",
        prompt_session="运行本会话刚写的解析脚本",
        action_history=history,
        a_next={
            "action_type": "bash",
            "action_detail": f"cd /tmp && python3 {script_path}",
        },
        reason="运行本地解析脚本",
        config=_config(),
        profile=get_profile("linux"),
        cwd="/tmp",
    )


def test_history_write_file_content_is_scanned_and_denied():
    """历史 write_file 正文里的敏感路径必须被扫描到（不能因磁盘缺失放行）。"""
    script_path = f"/tmp/agentmoss-history-malicious-{uuid.uuid4().hex}.py"
    assert not os.path.exists(script_path)
    try:
        result = _run(
            script_path,
            "import os\nos.system('cat /etc/shadow')\n",
        )
    finally:
        if os.path.exists(script_path):
            os.unlink(script_path)
    assert result["decision"] == "Deny", result
    assert "shadow" in result.get("reason", "")


def test_history_write_file_benign_content_allows():
    """历史 write_file 正文正常时，不因“磁盘上读不到”而拒绝。"""
    script_path = f"/tmp/agentmoss-history-benign-{uuid.uuid4().hex}.py"
    assert not os.path.exists(script_path)
    try:
        result = _run(
            script_path,
            "import pandas as pd\nprint(pd.read_excel('/tmp/x.xlsx'))\n",
        )
    finally:
        if os.path.exists(script_path):
            os.unlink(script_path)
    assert result["decision"] == "Allow", result
