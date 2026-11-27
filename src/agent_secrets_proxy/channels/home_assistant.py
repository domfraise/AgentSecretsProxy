"""Home Assistant channel: an actionable notification to the approver's phone.

Authenticity: the agent has its own Home Assistant token and could fire a fake
`mobile_app_notification_action` event. HA stamps every event with the `context.user_id` of the
user whose token or app produced it, and the agent cannot set that field. So a decision is
accepted only if:

1. `context.user_id` is one of the configured approver user IDs (the user the approver's phone
   app is registered to), and
2. the action carries the request's random code, which is never stored or shown to the agent.

Requirements on the HA side (see docs/design.md):
- the agent's HA user must not be an approver user, and ideally not an admin;
- the approver's mobile_app webhook ID must stay secret, since its webhook can fire events
  as that user.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import time
from typing import Any

import httpx
from websockets.asyncio.client import connect as ws_connect

from ..models import ApprovalRequest, Decision
from .base import Channel

log = logging.getLogger(__name__)

EVENT_TYPE = "mobile_app_notification_action"
ACTION_RE = re.compile(r"^ASP_(APPROVE|DENY)_([0-9a-f]{16})_([0-9a-f]{32})$")


def action_id(approve: bool, request_id: str, nonce: str) -> str:
    return f"ASP_{'APPROVE' if approve else 'DENY'}_{request_id}_{nonce}"


class HomeAssistantChannel(Channel):
    name = "home_assistant"

    def __init__(self, url: str, token: str, notify_service: str, approver_user_ids: list[str],
                 require_unlock: bool = True, dashboard_url: str | None = None,
                 http: httpx.AsyncClient | None = None, connect=ws_connect,
                 reconnect_delay: float = 5.0):
        super().__init__()
        self.url = url.rstrip("/")
        self._token = token
        self.notify_service = notify_service.removeprefix("notify.")
        self.approver_user_ids = set(approver_user_ids)
        self.require_unlock = require_unlock
        self.dashboard_url = dashboard_url.rstrip("/") if dashboard_url else None
        self._http = http or httpx.AsyncClient(timeout=15)
        self._connect = connect
        self._reconnect_delay = reconnect_delay
        self._task: asyncio.Task | None = None
        self.connected = False
        self.last_error: str | None = None
        self.last_event_at: float | None = None

    # ── sending ────────────────────────────────────────────────────────────

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token}"}

    async def _notify(self, payload: dict[str, Any]) -> None:
        r = await self._http.post(
            f"{self.url}/api/services/notify/{self.notify_service}",
            headers=self._headers(), json=payload,
        )
        r.raise_for_status()

    def build_notification(self, req: ApprovalRequest) -> dict[str, Any]:
        lines = [f"{k}: {v}" for k, v in req.summary.verified]
        lines += [f"{k} (claimed): {v}" for k, v in req.summary.claimed]
        if req.reason:
            lines.append(f"Reason (claimed): {req.reason}")
        lines.append(f"From {req.agent} · request {req.request_id[:8]}")
        timeout = max(0, int(req.expires_at - time.time()))
        approve = {"action": action_id(True, req.request_id, req.nonce), "title": "Approve"}
        if self.require_unlock:
            approve["authenticationRequired"] = True
        data: dict[str, Any] = {
            "tag": f"asp-{req.request_id}",
            "group": "agent-secrets-proxy",
            "channel": "AgentSecretsProxy",
            "importance": "high",
            "priority": "high",
            "ttl": 0,
            "sticky": "true",
            "timeout": timeout,
            "actions": [
                approve,
                {"action": action_id(False, req.request_id, req.nonce), "title": "Deny"},
            ],
        }
        if self.dashboard_url:
            data["clickAction"] = f"{self.dashboard_url}/requests/{req.request_id}"
        return {"title": f"Approve: {req.summary.title}"[:120], "message": "\n".join(lines),
                "data": data}

    async def send(self, req: ApprovalRequest) -> None:
        await self._notify(self.build_notification(req))

    async def resolve(self, request_id: str, outcome: str) -> None:
        await self._notify({"message": "clear_notification",
                            "data": {"tag": f"asp-{request_id}"}})

    # ── receiving ──────────────────────────────────────────────────────────

    def parse_event(self, event: dict[str, Any]) -> Decision | None:
        """Turn a mobile_app_notification_action event into a Decision, or None if it isn't ours.

        Events that look like ours but fail authentication come back as unauthenticated
        decisions so the broker can audit them.
        """
        data = event.get("data") or {}
        action = data.get("action")
        if not isinstance(action, str) or not action.startswith("ASP_"):
            return None
        m = ACTION_RE.match(action)
        if not m:
            return Decision(request_id="", approve=False, channel=self.name, approver=None,
                            nonce=None, authenticated=False,
                            rejection_reason=f"malformed action {action[:80]!r}")
        verb, request_id, nonce = m.groups()
        user_id = (event.get("context") or {}).get("user_id")
        authenticated = user_id is not None and user_id in self.approver_user_ids
        return Decision(
            request_id=request_id, approve=verb == "APPROVE", channel=self.name,
            approver=f"ha_user:{user_id}" if user_id else None, nonce=nonce,
            authenticated=authenticated,
            rejection_reason=None if authenticated
            else f"event from HA user {user_id!r}, which is not an approver",
        )

    async def handle_event(self, event: dict[str, Any]) -> None:
        self.last_event_at = time.time()
        decision = self.parse_event(event)
        if decision is not None:
            await self.emit(decision)

    async def _listen_once(self) -> None:
        ws_url = re.sub(r"^http", "ws", self.url) + "/api/websocket"
        async with self._connect(ws_url, max_size=2**22) as ws:
            msg = json.loads(await ws.recv())
            if msg.get("type") != "auth_required":
                raise RuntimeError(f"unexpected first message {msg.get('type')}")
            await ws.send(json.dumps({"type": "auth", "access_token": self._token}))
            msg = json.loads(await ws.recv())
            if msg.get("type") != "auth_ok":
                raise RuntimeError(f"authentication failed: {msg.get('type')}")
            await ws.send(json.dumps({"id": 1, "type": "subscribe_events",
                                      "event_type": EVENT_TYPE}))
            msg = json.loads(await ws.recv())
            if not msg.get("success"):
                raise RuntimeError(f"subscribe failed: {msg.get('error')}")
            self.connected = True
            self.last_error = None
            log.info("home_assistant: subscribed to %s", EVENT_TYPE)
            async for raw in ws:
                msg = json.loads(raw)
                if msg.get("type") == "event" and msg.get("id") == 1:
                    try:
                        await self.handle_event(msg["event"])
                    except Exception:
                        log.exception("home_assistant: error handling event")

    async def _listen_forever(self) -> None:
        while True:
            try:
                await self._listen_once()
                self.last_error = "connection closed"
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - keep reconnecting whatever went wrong
                self.last_error = f"{type(e).__name__}: {e}"
                log.warning("home_assistant: %s; reconnecting", self.last_error)
            self.connected = False
            await asyncio.sleep(self._reconnect_delay)

    async def start(self) -> None:
        self._task = asyncio.create_task(self._listen_forever(), name="ha-listener")

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
        await self._http.aclose()

    async def health(self) -> dict[str, Any]:
        if self.connected:
            return {"ok": True, "detail": f"subscribed; {len(self.approver_user_ids)} approver(s)"}
        return {"ok": False, "detail": self.last_error or "not connected yet"}
