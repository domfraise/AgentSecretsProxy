"""MCP interface for agents (streamable HTTP, localhost only).

Each agent authenticates with a bearer token. The token only identifies the agent; it grants
nothing by itself, since every action still goes through policy and approval.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from mcp.server.mcpserver import Context, MCPServer

from .broker import Broker, RequestError
from .config import AgentConfig

MAX_WAIT_S = 240

INSTRUCTIONS = """\
AgentSecretsProxy carries out actions that need a human's approval or a secret you are not
allowed to see. Call list_capabilities first. Then call `request` with the action, its params
and a clear reason; the human sees your reason labelled as claimed by you. `request` waits up to
wait_seconds for a decision. If the result is still pending, call `status` with the request_id
and wait_seconds to keep waiting. A `succeeded` status means approved and done; `denied`,
`expired` and `auto_denied` mean do not proceed.
"""


class BearerAuth:
    """ASGI middleware: maps `Authorization: Bearer <token>` to an agent name, or returns 401."""

    def __init__(self, app, agents: list[AgentConfig]):
        self.app = app
        self.agents = {a.token_sha256: a.name for a in agents}

    def _agent_for(self, scope) -> str | None:
        for k, v in scope.get("headers", []):
            if k == b"authorization":
                value = v.decode("latin-1")
                if value.lower().startswith("bearer "):
                    digest = hashlib.sha256(value[7:].strip().encode()).hexdigest()
                    for known, name in self.agents.items():
                        if hmac.compare_digest(known, digest):
                            return name
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        agent = self._agent_for(scope)
        if agent is None:
            body = json.dumps({"error": "unauthorized"}).encode()
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"www-authenticate", b"Bearer")]})
            await send({"type": "http.response.body", "body": body})
            return
        scope.setdefault("state", {})["asp_agent"] = agent
        await self.app(scope, receive, send)


def _agent(ctx: Context) -> str:
    request = ctx.request_context.request
    agent = getattr(getattr(request, "state", None), "asp_agent", None)
    if not agent:
        raise RuntimeError("unauthenticated")
    return agent


def build_mcp(broker: Broker) -> MCPServer:
    mcp = MCPServer("agent-secrets-proxy", instructions=INSTRUCTIONS)

    def _own(request_id: str, agent: str):
        rec = broker.db.get_request(request_id)
        if rec is None or rec.agent != agent:
            raise ValueError(f"no request {request_id!r}")
        return rec

    @mcp.tool()
    async def list_capabilities(ctx: Context) -> dict[str, Any]:
        """List the actions you can request, their parameters and approval rules."""
        _agent(ctx)
        return broker.capabilities()

    @mcp.tool()
    async def request(action: str, params: dict[str, Any], reason: str, ctx: Context,
                      wait_seconds: int = 120) -> dict[str, Any]:
        """Request an action. Waits up to wait_seconds (max 240) for it to be decided and run."""
        agent = _agent(ctx)
        try:
            rec = await broker.submit(agent, action, params, reason)
        except RequestError as e:
            return {"status": "invalid", "detail": str(e)}
        rec = await broker.wait(rec.id, min(max(wait_seconds, 0), MAX_WAIT_S))
        return rec.public()

    @mcp.tool()
    async def status(request_id: str, ctx: Context, wait_seconds: int = 0) -> dict[str, Any]:
        """Get a request's status, optionally waiting up to wait_seconds (max 240) for it to finish."""
        agent = _agent(ctx)
        _own(request_id, agent)
        rec = await broker.wait(request_id, min(max(wait_seconds, 0), MAX_WAIT_S))
        return rec.public()

    @mcp.tool()
    async def cancel(request_id: str, ctx: Context) -> dict[str, Any]:
        """Cancel one of your pending requests."""
        agent = _agent(ctx)
        _own(request_id, agent)
        rec = await broker.cancel(request_id, by=f"agent:{agent}")
        return rec.public()

    return mcp
