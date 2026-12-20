"""Tests for mounting the Gate router without the Gate application factory."""

import json
import socket
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from fastapi import FastAPI

from agent_gate.shared import collector
from agent_gate.shared.collector import network_info
from agent_gate.shared.normalizer import Normalizer
from agent_gate.shared.server import routes
from agent_gate.shared.server.models import NetworkInfo
from agent_gate.shared.storage.db import Database
from agent_gate.shared.storage.repository import Repository


@pytest.mark.parametrize("network_enabled", [True, False])
async def test_standalone_router_with_default_collector(tmp_path, monkeypatch, network_enabled):
    config = {
        "system_info": True,
        "process_info": False,
        "env_info": False,
        "network_info": network_enabled,
        "user_info": False,
    }
    monkeypatch.setattr(collector, "get_config", lambda: SimpleNamespace(collector=config))
    monkeypatch.setattr(collector, "_orchestrator", None)
    monkeypatch.setattr(network_info, "_get_interfaces", lambda: ["test0"])
    monkeypatch.setattr(network_info, "_count_active_connections", lambda: 7)
    monkeypatch.setattr(socket, "gethostname", lambda: "gate-host")
    resolve = Mock(return_value=[(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.10", 0))])
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(routes, "_review_counter", 0)
    monkeypatch.delenv("AGENT_GATE_MOSS_GATE_TOKEN", raising=False)

    db = Database(str(tmp_path / "audit.db"))
    db.init_schema()
    try:
        repo = Repository(db)
        moss = SimpleNamespace(analyze=AsyncMock(return_value={"decision": "Allow"}))
        app = FastAPI()
        app.include_router(routes.router)
        app.dependency_overrides[routes.get_repo] = lambda: repo
        app.dependency_overrides[routes.get_normalizer] = lambda: Normalizer(repo)
        app.dependency_overrides[routes.get_moss_client] = lambda: moss

        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://gate.test") as client:
            response = await client.post("/api/v1/analyze", json={
                "agent_type": "generic",
                "instance_id": "router-mount-test",
                "session_id": "mounted",
                "tool_name": "bash",
                "command": "pwd",
            })

        assert response.status_code == 200
        assert response.json()["decision"] == "Allow"
        moss.analyze.assert_awaited_once()
        network = response.json()["collected_context"]["network"]
        if network_enabled:
            assert network == {"interfaces": ["test0"], "active_connections": 7, "has_public_ip": True}
            resolve.assert_called_once_with("gate-host", None)
        else:
            assert network == NetworkInfo().model_dump()
            resolve.assert_not_called()
        assert network == json.loads(repo.get_latest_snapshot("mounted")["network_info"])
    finally:
        db.close()
