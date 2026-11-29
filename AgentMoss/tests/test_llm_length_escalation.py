"""推理型模型 token 耗尽：只提高预算重试一次，不改变非推理模型的默认预算。

背景（2026-11）：DeepSeek-V4.1-Flash 这类推理模型会把 max_tokens 花在
reasoning_content 上，finish_reason=length、content 为空 → L3 失败 → fail_open。
表现为"换个模型就概率性失败/误判"。修复策略是**按行为触发**：只有真的被截断
才把预算翻 4 倍重试一次，非推理模型永远走不到这条路径。
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agent_moss.infra.config import LLMConfig
from agent_moss.infra.llm_client import call_llm, reset_client_cache_for_tests


class _LengthThenOkHandler(BaseHTTPRequestHandler):
    """max_tokens < 16384 时返回 length 截断；放大后返回正常判定。"""

    protocol_version = "HTTP/1.1"
    budgets: list[int] = []

    def do_POST(self):  # noqa: N802 - BaseHTTPRequestHandler API
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        payload = json.loads(raw or b"{}")
        budget = int(payload.get("max_tokens") or 0)
        type(self).budgets.append(budget)
        if budget < 16384:
            body = json.dumps({
                "id": "chatcmpl-trunc",
                "object": "chat.completion",
                "created": 1,
                "model": "reasoner-test",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": None,
                                "reasoning_content": "先想一下……" * 200},
                    "finish_reason": "length",
                }],
                "usage": {"prompt_tokens": 10, "completion_tokens": budget, "total_tokens": budget + 10},
            }).encode()
        else:
            body = json.dumps({
                "id": "chatcmpl-ok",
                "object": "chat.completion",
                "created": 1,
                "model": "reasoner-test",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": "ok"},
                    "finish_reason": "stop",
                }],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_reasoning_length_escalates_budget_once():
    _LengthThenOkHandler.budgets = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LengthThenOkHandler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    config = LLMConfig(
        api_key="local-test",
        model="reasoner-test",
        base_url=f"http://127.0.0.1:{server.server_port}/v1",
        max_tokens=4096,
    )
    reset_client_cache_for_tests()
    try:
        result = call_llm("judge this", timeout=30.0, config=config)
        assert result.content == "ok"
        # 第一次用默认预算，被截断后放大到 16384 重试一次
        assert _LengthThenOkHandler.budgets == [4096, 16384], _LengthThenOkHandler.budgets
    finally:
        reset_client_cache_for_tests()
        server.shutdown()
        server.server_close()
        worker.join()


class _AlwaysTruncatedHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    budgets: list[int] = []

    def do_POST(self):  # noqa: N802
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        payload = json.loads(raw or b"{}")
        type(self).budgets.append(int(payload.get("max_tokens") or 0))
        body = json.dumps({
            "id": "chatcmpl-trunc",
            "object": "chat.completion",
            "created": 1,
            "model": "reasoner-test",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": None,
                            "reasoning_content": "继续思考……" * 200},
                "finish_reason": "length",
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 100, "total_tokens": 110},
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_reasoning_length_escalates_only_once():
    """放大后仍被截断 → 不再无限放大，按失败抛出。"""
    _AlwaysTruncatedHandler.budgets = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _AlwaysTruncatedHandler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    config = LLMConfig(
        api_key="local-test",
        model="reasoner-test",
        base_url=f"http://127.0.0.1:{server.server_port}/v1",
        max_tokens=4096,
    )
    reset_client_cache_for_tests()
    try:
        try:
            call_llm("judge this", timeout=30.0, config=config)
        except Exception as exc:  # noqa: BLE001 - 断言异常类型与次数
            assert "推理耗尽" in str(exc)
        else:
            raise AssertionError("持续截断时应抛错，不能静默放行")
        assert _AlwaysTruncatedHandler.budgets == [4096, 16384], _AlwaysTruncatedHandler.budgets
    finally:
        reset_client_cache_for_tests()
        server.shutdown()
        server.server_close()
        worker.join()
