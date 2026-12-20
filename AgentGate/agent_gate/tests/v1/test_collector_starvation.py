"""Keep local system collection available when account queries stall."""

import json
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx

from agent_gate.shared import collector
from agent_gate.shared.normalizer import Normalizer
from agent_gate.shared.server import routes
from agent_gate.shared.server.app import create_app
from agent_gate.shared.storage.db import Database
from agent_gate.shared.storage.repository import Repository


async def test_stalled_account_queries_leave_capacity_for_system_info(tmp_path, monkeypatch):
    config = SimpleNamespace(collector={
        "timeout": 0.08,
        "system_info": True,
        "process_info": False,
        "env_info": False,
        "network_info": False,
        "user_info": True,
    })
    monkeypatch.setattr(collector, "get_config", lambda: config)
    monkeypatch.setattr(collector, "_orchestrator", None)
    monkeypatch.setattr(collector, "_pool", None)
    monkeypatch.setattr(routes, "_review_counter", 0)
    monkeypatch.setattr(collector.SystemInfoCollector, "collect", lambda: {
        "os": {"system": "linux", "hostname": "gate-host"},
    })

    release = threading.Event()
    accounts_started = []
    hostnames = []

    def stalled_account_query():
        accounts_started.append(threading.get_ident())
        release.wait(5)
        return {"user": {"username": "test-user"}}

    monkeypatch.setattr(collector.UserInfoCollector, "collect", stalled_account_query)

    db = Database(str(tmp_path / "audit.db"))
    try:
        db.init_schema()
        repo = Repository(db)
        moss = SimpleNamespace(analyze=AsyncMock(return_value={"decision": "Allow"}))
        app = create_app()
        app.dependency_overrides[routes.get_repo] = lambda: repo
        app.dependency_overrides[routes.get_normalizer] = lambda: Normalizer(repo)
        app.dependency_overrides[routes.get_moss_client] = lambda: moss

        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://gate.test") as client:
                for index in range(6):
                    session_id = f"stalled-account-{index}"
                    response = await client.post("/api/v1/analyze", json={
                        "agent_type": "generic",
                        "session_id": session_id,
                        "tool_name": "bash",
                        "command": "pwd",
                        "metadata": {"hostname": "caller-host"},
                    })
                    assert response.status_code == 200
                    assert response.json()["decision"] == "Allow"
                    context = response.json()["collected_context"]
                    assert context["user"]["username"] == ""
                    snapshot = repo.get_latest_snapshot(session_id)
                    assert context["os"] == json.loads(snapshot["os_info"])
                    hostnames.append(context["os"]["hostname"])

        assert hostnames == ["gate-host"] * 6
        assert 0 < len(accounts_started) < 5
    finally:
        release.set()
        db.close()
