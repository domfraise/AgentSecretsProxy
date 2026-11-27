import asyncio

import pytest

from agent_secrets_proxy.broker import RequestError
from agent_secrets_proxy.channels import DashboardChannel
from agent_secrets_proxy.channels.base import Channel
from agent_secrets_proxy.models import Decision, Status

from .conftest import ASK, make_broker


def events(db, request_id):
    return [e["event"] for e in db.audit_for(request_id)]


async def test_approve_via_dashboard(dash_broker):
    broker, ch = dash_broker
    rec = await broker.submit("claude", "ask", ASK, "routine maintenance")
    assert rec.status == Status.PENDING and rec.channels == ["dashboard"]
    assert await ch.decide(rec.id, True, approver="dashboard:dom")
    rec = await broker.wait(rec.id, 2)
    assert rec.status == Status.SUCCEEDED
    assert rec.result == {"approved": True}
    assert rec.decided_channel == "dashboard"
    assert events(broker.db, rec.id) == [
        "created", "precheck", "policy", "sent", "decided", "executing", "succeeded"]


async def test_deny(dash_broker):
    broker, ch = dash_broker
    rec = await broker.submit("claude", "ask", ASK, "why not")
    await ch.decide(rec.id, False, approver="dashboard:dom")
    rec = await broker.wait(rec.id, 2)
    assert rec.status == Status.DENIED
    assert rec.result is None


async def test_invalid_params_are_rejected(dash_broker):
    broker, _ = dash_broker
    with pytest.raises(RequestError):
        await broker.submit("claude", "ask", {"question": ""}, "x")
    with pytest.raises(RequestError):
        await broker.submit("claude", "ask", {**ASK, "extra": 1}, "x")
    with pytest.raises(RequestError):
        await broker.submit("claude", "nope", ASK, "x")
    with pytest.raises(RequestError):
        await broker.submit("claude", "ask", ASK, "  ")


async def test_expiry(db):
    ch = DashboardChannel()
    broker = make_broker(db, {"dashboard": ch}, timeout_s=0.2)
    await broker.start()
    rec = await broker.submit("claude", "ask", ASK, "r")
    rec = await broker.wait(rec.id, 2)
    assert rec.status == Status.EXPIRED
    assert not ch.is_pending(rec.id)  # the channel was told to clear it
    # A late decision is ignored.
    assert not await ch.decide(rec.id, True, approver="dashboard:dom")
    await broker.stop()


async def test_max_pending(db):
    broker = make_broker(db, {"dashboard": DashboardChannel()}, max_pending=1)
    await broker.start()
    first = await broker.submit("claude", "ask", ASK, "r")
    second = await broker.submit("claude", "ask", ASK, "r")
    assert first.status == Status.PENDING
    assert second.status == Status.AUTO_DENIED
    await broker.stop()


async def test_cooldown_after_deny(db):
    ch = DashboardChannel()
    broker = make_broker(db, {"dashboard": ch}, cooldown_after_deny_s=600)
    await broker.start()
    rec = await broker.submit("claude", "ask", ASK, "r")
    await ch.decide(rec.id, False, approver="dashboard:dom")
    await broker.wait(rec.id, 2)
    again = await broker.submit("claude", "ask", ASK, "please")
    assert again.status == Status.AUTO_DENIED
    assert "cooling down" in again.status_detail
    await broker.stop()


async def test_cancel(dash_broker):
    broker, ch = dash_broker
    rec = await broker.submit("claude", "ask", ASK, "r")
    rec = await broker.cancel(rec.id, by="agent:claude")
    assert rec.status == Status.CANCELLED
    assert not ch.is_pending(rec.id)


async def test_unauthenticated_decision_is_ignored_and_audited(dash_broker):
    broker, _ = dash_broker
    rec = await broker.submit("claude", "ask", ASK, "r")
    nonce = broker._nonces[rec.id]
    await broker.handle_decision(Decision(rec.id, True, "dashboard", "x", nonce,
                                          authenticated=False, rejection_reason="forged"))
    assert broker.db.get_request(rec.id).status == Status.PENDING
    assert "decision_rejected" in events(broker.db, rec.id)


async def test_wrong_nonce_is_ignored(dash_broker):
    broker, _ = dash_broker
    rec = await broker.submit("claude", "ask", ASK, "r")
    await broker.handle_decision(Decision(rec.id, True, "dashboard", "x", "0" * 32,
                                          authenticated=True))
    assert broker.db.get_request(rec.id).status == Status.PENDING
    assert "decision_ignored" in events(broker.db, rec.id)


async def test_decision_from_channel_not_offered_is_ignored(db):
    dash = DashboardChannel()

    class Other(DashboardChannel):
        name = "other"

    other = Other()
    broker = make_broker(db, {"dashboard": dash, "other": other}, channels=["dashboard"])
    await broker.start()
    rec = await broker.submit("claude", "ask", ASK, "r")
    nonce = broker._nonces[rec.id]
    await broker.handle_decision(Decision(rec.id, True, "other", "x", nonce, authenticated=True))
    assert broker.db.get_request(rec.id).status == Status.PENDING
    await broker.stop()


async def test_second_decision_after_first_is_ignored(dash_broker):
    broker, ch = dash_broker
    rec = await broker.submit("claude", "ask", ASK, "r")
    nonce = broker._nonces[rec.id]
    await ch.decide(rec.id, False, approver="dashboard:dom")
    await broker.handle_decision(Decision(rec.id, True, "dashboard", "x", nonce, authenticated=True))
    rec = await broker.wait(rec.id, 2)
    assert rec.status == Status.DENIED


async def test_failing_channel_does_not_block_others(db):
    class Broken(Channel):
        name = "broken"

        async def send(self, req):
            raise ConnectionError("down")

        async def resolve(self, request_id, outcome):
            pass

        async def health(self):
            return {"ok": False, "detail": "down"}

    dash = DashboardChannel()
    broker = make_broker(db, {"broken": Broken(), "dashboard": dash})
    await broker.start()
    rec = await broker.submit("claude", "ask", ASK, "r")
    assert rec.status == Status.PENDING
    assert "send_failed" in events(db, rec.id)
    await dash.decide(rec.id, True, approver="dashboard:dom")
    assert (await broker.wait(rec.id, 2)).status == Status.SUCCEEDED
    await broker.stop()


async def test_all_channels_failing_denies(db):
    class Broken(Channel):
        name = "broken"

        async def send(self, req):
            raise ConnectionError("down")

        async def resolve(self, request_id, outcome):
            pass

        async def health(self):
            return {"ok": False, "detail": "down"}

    broker = make_broker(db, {"broken": Broken()})
    await broker.start()
    rec = await broker.submit("claude", "ask", ASK, "r")
    assert rec.status == Status.AUTO_DENIED
    await broker.stop()


async def test_restart_expires_pending(db):
    broker = make_broker(db, {"dashboard": DashboardChannel()})
    await broker.start()
    rec = await broker.submit("claude", "ask", ASK, "r")
    await broker.stop()
    broker2 = make_broker(db, {"dashboard": DashboardChannel()})
    await broker2.start()
    assert db.get_request(rec.id).status == Status.EXPIRED
    await broker2.stop()


async def test_wait_returns_pending_after_timeout(dash_broker):
    broker, _ = dash_broker
    rec = await broker.submit("claude", "ask", ASK, "r")
    rec = await broker.wait(rec.id, 0.1)
    assert rec.status == Status.PENDING


async def test_concurrent_submissions_respect_max_pending(db):
    broker = make_broker(db, {"dashboard": DashboardChannel()}, max_pending=1)
    await broker.start()
    recs = await asyncio.gather(*(broker.submit("claude", "ask", ASK, "r") for _ in range(5)))
    assert sum(r.status == Status.PENDING for r in recs) == 1
    await broker.stop()
