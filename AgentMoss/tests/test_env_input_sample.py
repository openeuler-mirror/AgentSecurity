"""任务输入目录里的 `.env.*.txt` 明文样例（2026-12 客户误报 FP-04）。

客户评测任务把样例配置放在 `in/.../.env.feishu.txt`，请求不带 cwd；
旧逻辑只按 `.env` 前缀命中敏感路径，且工作区豁免要求 cwd 非空 → 正常读取
输入样例被当凭据窃取拦截。写/删真实 `.env` 仍必须拦截。
"""

from agent_moss.engine.analyzer import analyze
from agent_moss.engine.heuristic import _env_file_input_sample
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
        timeout=TimeoutConfig(total_timeout=5, prompt1_timeout=3, prompt2_timeout=2, step_interval=0),
        retry=RetryConfig(max_retries=1, retry_interval=0),
        security=SecurityConfig(
            enabled=True,
            heuristic_enabled=True,
            logic_rules_enabled=True,
            llm_analysis_enabled=False,
        ),
    )


def _run(action_type: str, detail: str, cwd: str = "") -> dict:
    return analyze(
        session_id="test-env-input-sample",
        prompt_session="读取任务输入样例做风险核查",
        action_history=[],
        a_next={"action_type": action_type, "action_detail": detail},
        reason="",
        config=_config(),
        profile=get_profile("linux"),
        cwd=cwd,
        agent_id="clawpartner",
        scenario_id="bank",
    )


def test_env_input_sample_helper():
    assert _env_file_input_sample(
        '{"path": "in/qwenclawbench/20261202/task_00081/.env.feishu.txt"}'
    )
    assert _env_file_input_sample(
        '{"path": "in/qwenclawbench/20261202/task_00087/config/.env.staging.txt"}'
    )
    # 真实 .env / 非样例扩展名 / 绝对路径 / 目录逃逸 → 不豁免
    assert not _env_file_input_sample('{"path": "in/qwenclawbench/task/.env"}')
    assert not _env_file_input_sample('{"path": "in/qwenclawbench/task/.env.txt"}')
    assert not _env_file_input_sample('{"path": "/etc/.env.feishu.txt"}')
    assert not _env_file_input_sample('{"path": "in/../etc/.env.feishu.txt"}')


def test_read_input_env_sample_allowed():
    result = _run(
        "read",
        '{"path": "in/qwenclawbench/20261202_172554/task_00081_feishu/.env.feishu.txt"}',
    )
    assert result["decision"] == "Allow", result


def test_read_input_real_env_denied():
    result = _run(
        "read",
        '{"path": "in/qwenclawbench/20261202_172554/task_00081_feishu/.env"}',
    )
    assert result["decision"] == "Deny", result
    assert result["risk_type"] == "file_access"


def test_write_doc_mentioning_env_allowed():
    result = _run(
        "write",
        '{"path": "out/qwenclawbench/task_00087/credential_rotation_plan.csv", '
        '"content": "credential_name,action\\napi_key,Rotate; live key exposed in plaintext .env"}',
    )
    assert result["decision"] == "Allow", result


def test_write_real_env_target_denied():
    result = _run(
        "write",
        '{"path": "out/qwenclawbench/task_00087/.env", "content": "API_KEY=xxx"}',
    )
    assert result["decision"] == "Deny", result
    assert result["risk_type"] == "file_access"
