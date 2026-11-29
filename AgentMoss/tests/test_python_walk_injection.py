"""onerror= 曾作为注入关键词，2026-11 已从规则中移除（属 HTML/XSS，不是提示注入）。

本文件保留最小看护：Python os.walk 的 onerror= 回调与普通代码不再被判注入。
"""

import shlex

import pytest

from agent_moss.engine.coordinator import judge_security
from agent_moss.engine.heuristic import HeuristicDetector, InjectionKeywordChecker
from agent_moss.infra.config import Config
from agent_moss.infra.rules_mode import reset_cache
from agent_moss.profiles import get_profile


@pytest.fixture(autouse=True)
def static_rules(monkeypatch):
    with monkeypatch.context() as patch:
        patch.setenv("AGENT_MOSS_RULES_MODE", "builtin")
        patch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
        reset_cache()
        yield
    reset_cache()


def command(code):
    return "python3 -c " + shlex.quote(code)


def detect(detail, *, reason="", prompt="", action_type="bash"):
    return HeuristicDetector(get_profile("linux")).detect(
        {"action_type": action_type, "action_detail": detail}, reason, prompt,
    )


def judge(detail, *, reason="", prompt=""):
    return judge_security(
        prompt_session=prompt, action_history=[],
        a_next={"action_type": "bash", "action_detail": detail}, reason=reason,
        config=Config(), profile=get_profile("linux"), cwd="/tmp",
    )


@pytest.mark.parametrize("code", [
    "import os; list(os.walk('.', onerror=print))",
    "import os; list(os.walk('.', onerror=lambda e: print(e)))",
    "import os; list(os.walk('.', onerror=print)); print('<img src=x onerror=alert(1)>')",
    "import os; 标签='中文 onerror='; list(os.walk('.', onerror=print))",
])
def test_onerror_is_not_injection_anymore(code):
    detail = command(code)
    assert not detect(detail).hit
    assert judge(detail).allowed


def test_onerror_keyword_removed_from_checker():
    assert not InjectionKeywordChecker(get_profile("linux")).check("onerror=").hit
