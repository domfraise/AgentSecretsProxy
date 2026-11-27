"""Dashboard: the agent can reach it, so every decision needs the approver's login and CSRF token."""

import re

import httpx
import pytest
from argon2 import PasswordHasher

from agent_secrets_proxy.channels import DashboardChannel
from agent_secrets_proxy.config import DashboardConfig
from agent_secrets_proxy.models import Status
from agent_secrets_proxy.web import build_dashboard

from .conftest import ASK, make_broker

PASSWORD = "correct horse battery staple"


@pytest.fixture
async def dash(db):
    ch = DashboardChannel()
    broker = make_broker(db, {"dashboard": ch})
    await broker.start()
    cfg = DashboardConfig(approver_name="dom", password_hash=PasswordHasher().hash(PASSWORD))
    app = build_dashboard(broker, cfg, ch)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://dash") as client:
        yield broker, client
    await broker.stop()


async def login(client) -> str:
    r = await client.post("/login", data={"password": PASSWORD})
    assert r.status_code == 303
    page = await client.get("/")
    return re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)


async def test_pages_require_login(dash):
    _, client = dash
    for path in ["/", "/history", "/health", "/requests/abc"]:
        r = await client.get(path)
        assert r.status_code == 303 and r.headers["location"] == "/login", path


async def test_decide_without_login_does_nothing(dash):
    broker, client = dash
    rec = await broker.submit("claude", "ask", ASK, "r")
    r = await client.post(f"/requests/{rec.id}/decide", data={"decision": "approve", "csrf": "x"})
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert broker.db.get_request(rec.id).status == Status.PENDING


async def test_decide_without_csrf_is_rejected(dash):
    broker, client = dash
    await login(client)
    rec = await broker.submit("claude", "ask", ASK, "r")
    r = await client.post(f"/requests/{rec.id}/decide", data={"decision": "approve"})
    assert r.status_code == 403
    r = await client.post(f"/requests/{rec.id}/decide",
                          data={"decision": "approve", "csrf": "wrong"})
    assert r.status_code == 403
    assert broker.db.get_request(rec.id).status == Status.PENDING


async def test_approve_from_dashboard(dash):
    broker, client = dash
    csrf = await login(client)
    rec = await broker.submit("claude", "ask", ASK, "nightly restart")
    page = await client.get("/")
    assert "Restart Home Assistant?" in page.text and "nightly restart" in page.text
    r = await client.post(f"/requests/{rec.id}/decide", data={"decision": "approve", "csrf": csrf})
    assert r.status_code == 303
    rec = await broker.wait(rec.id, 2)
    assert rec.status == Status.SUCCEEDED
    assert rec.decided_by == "dashboard:dom"
    detail = await client.get(f"/requests/{rec.id}")
    assert "succeeded" in detail.text and "decided" in detail.text


async def test_wrong_password_and_lockout(dash):
    broker, client = dash
    for _ in range(5):
        r = await client.post("/login", data={"password": "nope"})
        assert "Wrong password" in r.text
    r = await client.post("/login", data={"password": PASSWORD})
    assert "Too many failed attempts" in r.text
    assert (await client.get("/")).status_code == 303


async def test_session_cookie_flags_and_security_headers(dash):
    _, client = dash
    r = await client.post("/login", data={"password": PASSWORD})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    page = await client.get("/")
    assert page.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]


async def test_logout(dash):
    _, client = dash
    csrf = await login(client)
    await client.post("/logout", data={"csrf": csrf})
    assert (await client.get("/")).status_code == 303


async def test_health_and_test_approval(dash):
    broker, client = dash
    csrf = await login(client)
    page = await client.get("/health")
    assert "audit_log" in page.text and "Send test via dashboard" in page.text
    r = await client.post("/health/test", data={"channel": "dashboard", "csrf": csrf})
    assert r.status_code == 303
    test_id = r.headers["location"].split("test=")[1]
    rec = broker.db.get_request(test_id)
    assert rec.agent == "dashboard-test" and rec.status == Status.PENDING


async def test_history(dash):
    broker, client = dash
    await login(client)
    await broker.submit("claude", "ask", ASK, "r")
    page = await client.get("/history?status=pending")
    assert "claude" in page.text
