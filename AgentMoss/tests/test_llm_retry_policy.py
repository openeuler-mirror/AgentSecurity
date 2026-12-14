"""L3 重试策略：按错误类型决定是否重试（2026-12）。

- 超时默认不重试（每次重试再等一个预算，长尾翻倍）；
- 401/403 等 4xx 默认不重试（鉴权/参数错误，重试无意义）；
- 429/408/5xx、连接错误仍然重试；
- 空响按 retry_on_empty（默认重试）。
"""
import pytest

from agent_moss.engine import llm_analyzer as la
from agent_moss.infra.config import (
    Config,
    LLMConfig,
    RetryConfig,
    SecurityConfig,
    TimeoutConfig,
)
from agent_moss.infra.llm_client import LLMResponseError


class FakeAPIError(Exception):
    def __init__(self, status: int):
        super().__init__(f"http {status}")
        self.status_code = status


def _config(**retry_kwargs) -> Config:
    return Config(
        llm=LLMConfig(api_key="", model="", base_url=""),
        timeout=TimeoutConfig(
            total_timeout=1, prompt1_timeout=1, prompt2_timeout=1, step_interval=0
        ),
        retry=RetryConfig(max_retries=3, retry_interval=0, **retry_kwargs),
        security=SecurityConfig(
            enabled=True,
            heuristic_enabled=True,
            logic_rules_enabled=True,
            llm_analysis_enabled=True,
        ),
    )


@pytest.mark.parametrize(
    ("exc", "retry_kwargs", "expected_calls"),
    [
        (TimeoutError("timeout"), {"retry_on_timeout": False}, 1),
        (TimeoutError("timeout"), {"retry_on_timeout": True}, 3),
        (FakeAPIError(401), {"retry_on_4xx": False}, 1),
        (FakeAPIError(429), {}, 3),
        (FakeAPIError(500), {}, 3),
        (LLMResponseError("empty"), {"retry_on_empty": False}, 1),
        (LLMResponseError("empty"), {"retry_on_empty": True}, 3),
    ],
)
def test_retry_policy(monkeypatch, exc, retry_kwargs, expected_calls):
    calls: list[int] = []

    def fake_call_llm(**_kwargs):
        calls.append(1)
        raise exc

    monkeypatch.setattr(la, "call_llm", fake_call_llm)
    analyzer = la.LLMAnalyzer()
    with pytest.raises(la.LLMAnalysisFailure):
        analyzer._judge_prompt(
            "prompt",
            {"action_type": "bash", "action_detail": "ls"},
            _config(**retry_kwargs),
            None,
            None,
            1000,
        )
    assert len(calls) == expected_calls
