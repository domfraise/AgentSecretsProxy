"""MCP endpoint: bearer-token auth, and a full tool round trip with the real MCP client."""

import asyncio
import hashlib
import json
import socket

import httpx
import pytest
import uvicorn
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

from agent_secrets_proxy.channels import DashboardChannel
from agent_secrets_proxy.config import AgentConfig
from agent_secrets_proxy.mcp_server import BearerAuth, build_mcp
from agent_secrets_proxy.models import Status

from .conftest import make_broker

TOKEN = "asp_test_token"
AGENTS = [AgentConfig(name="claude", token_sha256=hashlib.sha256(TOKEN.encode()).hexdigest())]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
async def mcp_server(db):
    ch = DashboardChannel()
    broker = make_broker(db, {"dashboard": ch})
    await broker.start()
    app = BearerAuth(build_mcp(broker).streamable_http_app(
        stateless_http=True, json_response=True, host="127.0.0.1"), AGENTS)
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning",
                                           lifespan="on"))
    task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.02)
    yield broker, ch, f"http://127.0.0.1:{port}/mcp"
    server.should_exit = True
    await task
    await broker.stop()


async def test_no_or_wrong_token_is_401(mcp_server):
    _, _, url = mcp_server
    async with httpx.AsyncClient() as c:
        assert (await c.post(url, json={})).status_code == 401
        r = await c.post(url, json={}, headers={"Authorization": "Bearer wrong"})
        assert r.status_code == 401


def _payload(result) -> dict:
    if result.structured_content:
        sc = result.structured_content
        return sc
    return json.loads(result.content[0].text)


async def test_round_trip_with_mcp_client(mcp_server):
    broker, ch, url = mcp_server
    headers = {"Authorization": f"Bearer {TOKEN}"}
    http = create_mcp_http_client(headers=headers)
    async with http, streamable_http_client(url, http_client=http) as (read, write, *_):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = {t.name for t in (await session.list_tools()).tools}
            assert {"list_capabilities", "request", "status", "cancel"} <= tools

            caps = _payload(await session.call_tool("list_capabilities", {}))
            assert [a["action"] for a in caps["actions"]] == ["ask"]

            # Approve from the "dashboard" shortly after the request is made.
            async def approve_soon():
                for _ in range(100):
                    pending = broker.db.list_requests(status=[Status.PENDING])
                    if pending:
                        await ch.decide(pending[0].id, True, approver="dashboard:dom")
                        return
                    await asyncio.sleep(0.02)

            approver = asyncio.create_task(approve_soon())
            res = _payload(await session.call_tool("request", {
                "action": "ask", "params": {"question": "Deploy?"}, "reason": "tests pass",
                "wait_seconds": 5}))
            await approver
            assert res.get("status") == "succeeded", res
            assert res["result"] == {"approved": True}

            st = _payload(await session.call_tool("status", {"request_id": res["request_id"]}))
            assert st["status"] == "succeeded"
            assert broker.db.get_request(res["request_id"]).agent == "claude"
