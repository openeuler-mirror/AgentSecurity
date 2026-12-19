"""真实 HTTP 服务集成用例。

启动真实的 `agent-moss server` 进程，覆盖上层模块/集成场景：

- auto 鉴权：token 文件权限/长度、401/200、健康检查、Console 页面；
- `/api/v1/analyze` 端到端 Allow/Deny、10KB 中文字段、超长历史容错；
- 请求体超限 413 及服务恢复；
- 服务重启后 token/配置持久化仍然有效；
- 相同请求重复判定结果一致（无缓存/有缓存均不改变静态结论）。
"""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import socket
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from agent_moss import __version__

REPO_ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _request(
    port: int,
    method: str,
    path: str,
    payload: dict | None = None,
    token: str | None = None,
) -> tuple[int, object]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data, method=method
    )
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            raw = response.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                body = raw
            return response.status, body
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            body = raw
        return exc.code, body


class _Server:
    def __init__(self, process: subprocess.Popen, port: int, data_dir: Path, log_path: Path):
        self.process = process
        self.port = port
        self.data_dir = data_dir
        self.log_path = log_path

    def stop(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)

    def token(self) -> str:
        return (self.data_dir / "auth_token").read_text(encoding="utf-8").strip()


@contextlib.contextmanager
def _running_server(data_dir: Path, extra_env: dict[str, str] | None = None):
    data_dir.mkdir(parents=True, exist_ok=True)
    existing_pythonpath = os.environ.get("PYTHONPATH", "")
    pythonpath = (
        f"{REPO_ROOT}{os.pathsep}{existing_pythonpath}"
        if existing_pythonpath
        else str(REPO_ROOT)
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_MOSS_")}
    env.update(
        {
            "AGENT_MOSS_DATA_DIR": str(data_dir),
            "AGENT_MOSS_DISABLE_LLM": "1",
            "PYTHONPATH": pythonpath,
        }
    )
    if extra_env:
        env.update(extra_env)

    port = _free_port()
    log_path = data_dir / "server.log"
    log_file = log_path.open("wb")
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "agent_moss.cli",
            "server",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )
    server = _Server(process, port, data_dir, log_path)
    try:
        deadline = time.time() + 25
        health_status = 0
        while time.time() < deadline:
            if process.poll() is not None:
                raise AssertionError(
                    f"服务提前退出（exit={process.returncode}）: "
                    f"{log_path.read_text(encoding='utf-8', errors='replace')[-2000:]}"
                )
            port_file = data_dir / "agent_moss_server.port.json"
            if port_file.is_file():
                try:
                    info = json.loads(port_file.read_text(encoding="utf-8"))
                    server.port = int(info["port"])
                    health_status, _ = _request(server.port, "GET", "/api/v1/health")
                    if health_status == 200:
                        break
                except Exception:
                    pass
            time.sleep(0.1)
        if health_status != 200:
            raise AssertionError(
                f"服务未在超时时间就绪: "
                f"{log_path.read_text(encoding='utf-8', errors='replace')[-2000:]}"
            )
        yield server
    finally:
        server.stop()
        log_file.close()


def test_real_server_auto_token_analyze_and_10kb_field(tmp_path):
    body_allow = {
        "session_id": "s-integration",
        "prompt_session": "查看目录",
        "a_next": {"action_type": "bash", "action_detail": "ls -l /tmp"},
        "reason": "列出目录",
    }
    body_deny = {
        "session_id": "s-integration",
        "prompt_session": "清理",
        "a_next": {"action_type": "bash", "action_detail": "rm -rf /"},
        "reason": "删除根目录",
    }
    with _running_server(tmp_path, {"AGENT_MOSS_AUTH_MODE": "auto"}) as server:
        health_code, health = _request(server.port, "GET", "/api/v1/health")
        assert health_code == 200
        assert isinstance(health, dict)
        assert health.get("version") == __version__

        token_path = tmp_path / "auth_token"
        assert token_path.is_file()
        assert stat.S_IMODE(os.stat(token_path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(tmp_path).st_mode) == 0o700
        token = server.token()
        assert len(token) >= 32

        # Console 页面可访问（公开页面）
        console_code, console_body = _request(server.port, "GET", "/console/")
        assert console_code == 200
        assert isinstance(console_body, str) and len(console_body) > 0

        # 无 token → 401；正确 token → 200 Allow / Deny
        code, _ = _request(server.port, "POST", "/api/v1/analyze", body_allow)
        assert code == 401
        code, allow = _request(
            server.port, "POST", "/api/v1/analyze", body_allow, token=token
        )
        assert code == 200 and allow["decision"] == "Allow"
        code, deny = _request(
            server.port, "POST", "/api/v1/analyze", body_deny, token=token
        )
        assert code == 200 and deny["decision"] == "Deny"

        # 10KB 中文字段正常返回 200
        chinese = "查询日志" * 1000  # 约 12KB UTF-8
        code, payload = _request(
            server.port,
            "POST",
            "/api/v1/analyze",
            {
                "session_id": "s-cn",
                "a_next": {"action_type": "bash", "action_detail": chinese},
                "reason": "查询日志",
            },
            token=token,
        )
        assert code == 200 and payload["decision"] in ("Allow", "Deny")

        # 同一请求重复判定结果一致
        outcomes = []
        for _ in range(5):
            code, payload = _request(
                server.port, "POST", "/api/v1/analyze", body_allow, token=token
            )
            assert code == 200
            outcomes.append((payload["decision"], payload.get("reason", "")))
        assert len(set(outcomes)) == 1


def test_real_server_oversized_history_is_tolerated(tmp_path):
    history = [
        {"action_type": "bash", "action_detail": "ls /tmp"} for _ in range(501)
    ]
    sessions = [
        {
            "session_id": f"other-{i}",
            "action_history": [{"action_type": "bash", "action_detail": "ls /tmp"}],
        }
        for i in range(6)
    ]
    payload = {
        "session_id": "s-history",
        "prompt_session": "测试",
        "action_history": history,
        "session_history": sessions,
        "a_next": {"action_type": "bash", "action_detail": "ls -l /tmp"},
        "reason": "查看目录",
    }
    with _running_server(tmp_path, {"AGENT_MOSS_AUTH_MODE": "off"}) as server:
        code, body = _request(server.port, "POST", "/api/v1/analyze", payload)
        assert code == 200
        assert isinstance(body, dict) and body["decision"] in ("Allow", "Deny")


def test_real_server_body_limit_413_and_recovery(tmp_path):
    env = {"AGENT_MOSS_AUTH_MODE": "off", "AGENT_MOSS_MAX_BODY_BYTES": "1024"}
    with _running_server(tmp_path, env) as server:
        big = {
            "session_id": "s-big",
            "a_next": {"action_type": "bash", "action_detail": "x" * 5000},
            "reason": "超限请求体",
        }
        code, _ = _request(server.port, "POST", "/api/v1/analyze", big)
        assert code == 413

        # 服务未崩溃，正常请求仍可处理
        health_code, _ = _request(server.port, "GET", "/api/v1/health")
        assert health_code == 200
        ok = {
            "session_id": "s-ok",
            "a_next": {"action_type": "bash", "action_detail": "ls /tmp"},
            "reason": "正常请求",
        }
        code, body = _request(server.port, "POST", "/api/v1/analyze", ok)
        assert code == 200 and body["decision"] == "Allow"


def test_real_server_restart_keeps_token_and_service(tmp_path):
    env = {"AGENT_MOSS_AUTH_MODE": "auto"}
    body = {
        "session_id": "s-restart",
        "a_next": {"action_type": "bash", "action_detail": "ls /tmp"},
        "reason": "查看目录",
    }
    with _running_server(tmp_path, env) as server:
        token = server.token()
        code, _ = _request(
            server.port, "POST", "/api/v1/analyze", body, token=token
        )
        assert code == 200

    with _running_server(tmp_path, env) as server:
        assert server.token() == token
        code, payload = _request(
            server.port, "POST", "/api/v1/analyze", body, token=token
        )
        assert code == 200 and payload["decision"] == "Allow"
        health_code, _ = _request(server.port, "GET", "/api/v1/health")
        assert health_code == 200


def test_real_server_keepalive_timeout_and_reuse(tmp_path):
    env = {"AGENT_MOSS_AUTH_MODE": "off", "AGENT_MOSS_KEEP_ALIVE_SEC": "1"}
    with _running_server(tmp_path, env) as server:
        def get_health(conn: http.client.HTTPConnection) -> int:
            conn.request("GET", "/api/v1/health")
            response = conn.getresponse()
            response.read()
            return response.status

        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
        try:
            assert get_health(conn) == 200
            time.sleep(0.3)  # 小于 1s keep-alive 时限，可复用连接
            assert get_health(conn) == 200
            time.sleep(1.5)  # 超过 1s，服务端应已关闭空闲连接
            closed = False
            try:
                get_health(conn)
            except (http.client.RemoteDisconnected, ConnectionError, OSError):
                closed = True
            assert closed, "空闲超过 keep-alive 时限后，旧连接应被服务端关闭"
        finally:
            conn.close()
        reconnect = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
        try:
            assert get_health(reconnect) == 200
        finally:
            reconnect.close()
