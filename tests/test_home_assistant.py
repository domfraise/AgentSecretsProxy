"""Home Assistant channel, including the test that a forged approval is rejected.

The agent has its own HA token, so it can fire `mobile_app_notification_action` events itself.
HA stamps those with the agent's user ID in `context.user_id`. These tests check that only events
stamped with an approver's user ID can approve anything.
"""

import asyncio
import json

import httpx
import pytest
from websockets.asyncio.server import serve

from agent_secrets_proxy.channels.home_assistant import HomeAssistantChannel, action_id
from agent_secrets_proxy.models import Status

from .conftest import ASK, make_broker

APPROVER = "a" * 32  # the HA user the approver's phone app is registered to
AGENT = "b" * 32  # the HA user behind the agent's own token
TOKEN = "asp-ha-token"


def event(action: str, user_id: str | None) -> dict:
    return {"event_type": "mobile_app_notification_action", "data": {"action": action},
            "origin": "LOCAL", "context": {"id": "ctx", "parent_id": None, "user_id": user_id}}


class FakeHA:
    """Minimal HA: websocket auth + subscribe_events, and REST notify calls recorded."""

    def __init__(self):
        self.events: asyncio.Queue = asyncio.Queue()
        self.notifications: list[dict] = []
        self.subscribed = asyncio.Event()

    async def ws_handler(self, ws):
        await ws.send(json.dumps({"type": "auth_required"}))
        msg = json.loads(await ws.recv())
        if msg.get("access_token") != TOKEN:
            await ws.send(json.dumps({"type": "auth_invalid"}))
            return
        await ws.send(json.dumps({"type": "auth_ok"}))
        sub = json.loads(await ws.recv())
        assert sub["type"] == "subscribe_events"
        assert sub["event_type"] == "mobile_app_notification_action"
        await ws.send(json.dumps({"id": sub["id"], "type": "result", "success": True}))
        self.subscribed.set()
        closed = asyncio.ensure_future(ws.wait_closed())
        try:
            while True:
                get = asyncio.ensure_future(self.events.get())
                done, _ = await asyncio.wait({get, closed}, return_when=asyncio.FIRST_COMPLETED)
                if closed in done:
                    get.cancel()
                    return
                await ws.send(json.dumps({"id": sub["id"], "type": "event", "event": get.result()}))
        finally:
            closed.cancel()

    def transport(self) -> httpx.MockTransport:
        def handle(request: httpx.Request) -> httpx.Response:
            assert request.headers["authorization"] == f"Bearer {TOKEN}"
            assert request.url.path == "/api/services/notify/mobile_app_pixel_10"
            self.notifications.append(json.loads(request.content))
            return httpx.Response(200, json=[])

        return httpx.MockTransport(handle)


@pytest.fixture
async def ha_setup(db):
    fake = FakeHA()
    async with serve(fake.ws_handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        ch = HomeAssistantChannel(
            url=f"http://127.0.0.1:{port}", token=TOKEN, notify_service="notify.mobile_app_pixel_10",
            approver_user_ids=[APPROVER], dashboard_url="http://dash.example",
            http=httpx.AsyncClient(transport=fake.transport()), reconnect_delay=0.05,
        )
        broker = make_broker(db, {"home_assistant": ch})
        await broker.start()
        await asyncio.wait_for(fake.subscribed.wait(), 5)
        yield broker, ch, fake
        await broker.stop()


def actions_of(notification: dict) -> dict[str, str]:
    return {a["title"]: a["action"] for a in notification["data"]["actions"]}


async def settle():
    for _ in range(20):
        await asyncio.sleep(0.01)


async def test_notification_contents(ha_setup):
    broker, ch, fake = ha_setup
    rec = await broker.submit("claude", "ask", ASK, "HA has been flaky since the update")
    n = fake.notifications[0]
    assert n["title"].startswith("Approve: Restart Home Assistant?")
    assert "(claimed)" in n["message"]
    assert n["data"]["tag"] == f"asp-{rec.id}"
    assert n["data"]["clickAction"] == f"http://dash.example/requests/{rec.id}"
    acts = actions_of(n)
    assert acts["Approve"].startswith(f"ASP_APPROVE_{rec.id}_")
    approve = next(a for a in n["data"]["actions"] if a["title"] == "Approve")
    assert approve["authenticationRequired"] is True


async def test_forged_approval_from_agent_user_is_rejected(ha_setup):
    broker, ch, fake = ha_setup
    rec = await broker.submit("claude", "ask", ASK, "r")
    approve = actions_of(fake.notifications[0])["Approve"]

    # The agent fires the exact approve action with its own token: HA stamps the agent's user.
    await fake.events.put(event(approve, AGENT))
    await settle()
    assert broker.db.get_request(rec.id).status == Status.PENDING
    rejected = [e for e in broker.db.audit_for(rec.id) if e["event"] == "decision_rejected"]
    assert rejected and AGENT in rejected[0]["data"]["reason"]

    # Events with no user at all (e.g. fired by an automation) are rejected too.
    await fake.events.put(event(approve, None))
    await settle()
    assert broker.db.get_request(rec.id).status == Status.PENDING

    # The real approver's tap goes through.
    await fake.events.put(event(approve, APPROVER))
    rec = await broker.wait(rec.id, 2)
    assert rec.status == Status.SUCCEEDED
    assert rec.decided_by == f"ha_user:{APPROVER}"


async def test_guessed_code_is_ignored(ha_setup):
    broker, ch, fake = ha_setup
    rec = await broker.submit("claude", "ask", ASK, "r")
    await fake.events.put(event(action_id(True, rec.id, "f" * 32), APPROVER))
    await settle()
    assert broker.db.get_request(rec.id).status == Status.PENDING
    assert any(e["event"] == "decision_ignored" for e in broker.db.audit_for(rec.id))


async def test_code_for_another_request_does_not_approve_this_one(ha_setup):
    broker, ch, fake = ha_setup
    r1 = await broker.submit("claude", "ask", ASK, "r")
    r2 = await broker.submit("claude", "ask", ASK, "r")
    code_r1 = actions_of(fake.notifications[0])["Approve"].rsplit("_", 1)[1]
    await fake.events.put(event(action_id(True, r2.id, code_r1), APPROVER))
    await settle()
    assert broker.db.get_request(r2.id).status == Status.PENDING
    assert broker.db.get_request(r1.id).status == Status.PENDING


async def test_deny_and_notification_cleared(ha_setup):
    broker, ch, fake = ha_setup
    rec = await broker.submit("claude", "ask", ASK, "r")
    await fake.events.put(event(actions_of(fake.notifications[0])["Deny"], APPROVER))
    rec = await broker.wait(rec.id, 2)
    assert rec.status == Status.DENIED
    await settle()
    assert fake.notifications[-1] == {"message": "clear_notification",
                                      "data": {"tag": f"asp-{rec.id}"}}


async def test_unrelated_events_are_ignored(ha_setup):
    broker, ch, fake = ha_setup
    rec = await broker.submit("claude", "ask", ASK, "r")
    await fake.events.put(event("OPEN_GARAGE", APPROVER))
    await fake.events.put(event("ASP_APPROVE_garbage", APPROVER))
    await settle()
    assert broker.db.get_request(rec.id).status == Status.PENDING


async def test_health(ha_setup):
    broker, ch, fake = ha_setup
    h = await ch.health()
    assert h["ok"]


def test_parse_event_unit():
    ch = HomeAssistantChannel("http://ha", "t", "mobile_app_x", [APPROVER],
                              http=httpx.AsyncClient())
    rid, nonce = "0123456789abcdef", "c" * 32
    d = ch.parse_event(event(action_id(True, rid, nonce), APPROVER))
    assert d.authenticated and d.approve and d.request_id == rid and d.nonce == nonce
    d = ch.parse_event(event(action_id(True, rid, nonce), AGENT))
    assert not d.authenticated
    assert ch.parse_event(event("SOMETHING_ELSE", APPROVER)) is None
