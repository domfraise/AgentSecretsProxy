"""Web Push channel: only a tap signed by an enrolled device's key can decide a request."""

import base64
import json
import os
import re
import stat

import httpx
import pytest
from argon2 import PasswordHasher
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from agent_secrets_proxy.channels import DashboardChannel
from agent_secrets_proxy.channels.web_push import WebPushChannel, signed_message
from agent_secrets_proxy.config import DashboardConfig
from agent_secrets_proxy.models import Status
from agent_secrets_proxy.web import build_dashboard

from .conftest import ASK, make_broker

PASSWORD = "correct horse battery staple"
SUBSCRIPTION = {"endpoint": "https://fcm.googleapis.com/fcm/send/abc",
                "keys": {"p256dh": "BPk", "auth": "xyz"}}


class FakePhone:
    """Stands in for Chrome on the Pixel: holds a private key that never leaves it."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.device_id = None

    @property
    def public_spki_b64(self) -> str:
        der = self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(der).decode()

    def sign(self, request_id: str, decision: str, challenge: str) -> str:
        der = self.key.sign(signed_message(request_id, decision, challenge),
                            ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()


class FakePushService:
    def __init__(self):
        self.sent: list[dict] = []
        self.fail_status: int | None = None

    async def __call__(self, subscription_info, data, vapid_private_key, vapid_claims, ttl,
                       timeout):
        assert vapid_claims["sub"].startswith("https://")
        if self.fail_status:
            from pywebpush import WebPushException

            raise WebPushException("gone", response=httpx.Response(self.fail_status))
        self.sent.append({"to": subscription_info["endpoint"], **json.loads(data)})
        return httpx.Response(201)

    def approvals(self):
        return [p for p in self.sent if p["type"] == "approval"]


@pytest.fixture
async def setup(db, tmp_path):
    push = FakePushService()
    wp = WebPushChannel(db, tmp_path / "vapid.pem", "https://asp.example", sender=push)
    dash = DashboardChannel()
    broker = make_broker(db, {"web_push": wp, "dashboard": dash})
    await broker.start()
    phone = FakePhone()
    phone.device_id = wp.enrol("Pixel", phone.public_spki_b64, SUBSCRIPTION)
    yield broker, wp, dash, push, phone
    await broker.stop()


async def test_vapid_key_created_private_and_reused(tmp_path, db):
    path = tmp_path / "k" / "vapid.pem"
    a = WebPushChannel(db, path, "https://x").application_server_key
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert WebPushChannel(db, path, "https://x").application_server_key == a
    assert len(base64.urlsafe_b64decode(a + "==")) == 65  # uncompressed P-256 point


async def test_signed_approve(setup):
    broker, wp, _, push, phone = setup
    rec = await broker.submit("claude", "ask", ASK, "r")
    payload = push.approvals()[0]
    assert payload["request_id"] == rec.id and "Restart Home Assistant?" in payload["title"]
    ok, msg = await wp.handle_signed_decision(
        rec.id, "approve", phone.device_id, phone.sign(rec.id, "approve", payload["challenge"]))
    assert ok, msg
    rec = await broker.wait(rec.id, 2)
    assert rec.status == Status.SUCCEEDED
    assert rec.decided_by == "device:Pixel" and rec.decided_channel == "web_push"


async def test_signed_deny(setup):
    broker, wp, _, push, phone = setup
    rec = await broker.submit("claude", "ask", ASK, "r")
    ch = push.approvals()[0]["challenge"]
    ok, _ = await wp.handle_signed_decision(rec.id, "deny", phone.device_id,
                                            phone.sign(rec.id, "deny", ch))
    assert ok
    assert (await broker.wait(rec.id, 2)).status == Status.DENIED


async def test_signature_from_another_key_is_rejected(setup):
    broker, wp, _, push, phone = setup
    rec = await broker.submit("claude", "ask", ASK, "r")
    ch = push.approvals()[0]["challenge"]
    impostor = FakePhone()
    ok, msg = await wp.handle_signed_decision(rec.id, "approve", phone.device_id,
                                              impostor.sign(rec.id, "approve", ch))
    assert not ok and msg == "bad signature"
    assert broker.db.get_request(rec.id).status == Status.PENDING
    assert any(e["event"] == "decision_rejected" for e in broker.db.audit_for(rec.id))


async def test_signed_deny_cannot_be_replayed_as_approve(setup):
    broker, wp, _, push, phone = setup
    rec = await broker.submit("claude", "ask", ASK, "r")
    ch = push.approvals()[0]["challenge"]
    ok, msg = await wp.handle_signed_decision(rec.id, "approve", phone.device_id,
                                              phone.sign(rec.id, "deny", ch))
    assert not ok and msg == "bad signature"


async def test_wrong_challenge_is_rejected(setup):
    broker, wp, _, push, phone = setup
    rec = await broker.submit("claude", "ask", ASK, "r")
    ok, msg = await wp.handle_signed_decision(rec.id, "approve", phone.device_id,
                                              phone.sign(rec.id, "approve", "0" * 32))
    assert not ok and msg == "bad signature"


async def test_signature_for_another_request_is_rejected(setup):
    broker, wp, _, push, phone = setup
    r1 = await broker.submit("claude", "ask", ASK, "r")
    r2 = await broker.submit("claude", "ask", ASK, "r")
    ch1 = push.approvals()[0]["challenge"]
    sig = phone.sign(r1.id, "approve", ch1)
    ok, _ = await wp.handle_signed_decision(r2.id, "approve", phone.device_id, sig)
    assert not ok
    assert broker.db.get_request(r2.id).status == Status.PENDING


async def test_replay_after_decision_is_rejected(setup):
    broker, wp, _, push, phone = setup
    rec = await broker.submit("claude", "ask", ASK, "r")
    ch = push.approvals()[0]["challenge"]
    sig = phone.sign(rec.id, "approve", ch)
    assert (await wp.handle_signed_decision(rec.id, "approve", phone.device_id, sig))[0]
    ok, msg = await wp.handle_signed_decision(rec.id, "approve", phone.device_id, sig)
    assert not ok and "no pending" in msg


async def test_revoked_and_unknown_devices_are_rejected(setup):
    broker, wp, _, push, phone = setup
    rec = await broker.submit("claude", "ask", ASK, "r")
    ch = push.approvals()[0]["challenge"]
    sig = phone.sign(rec.id, "approve", ch)
    assert (await wp.handle_signed_decision(rec.id, "approve", "nope", sig)) == (
        False, "unknown device")
    broker.db.revoke_device(phone.device_id, "lost phone")
    assert (await wp.handle_signed_decision(rec.id, "approve", phone.device_id, sig)) == (
        False, "device revoked")
    assert broker.db.get_request(rec.id).status == Status.PENDING


async def test_garbage_signature_is_rejected(setup):
    broker, wp, _, push, phone = setup
    rec = await broker.submit("claude", "ask", ASK, "r")
    for sig in ["", "not base64!", base64.b64encode(b"x" * 64).decode()]:
        ok, _ = await wp.handle_signed_decision(rec.id, "approve", phone.device_id, sig)
        assert not ok


async def test_gone_subscription_revokes_device(db, tmp_path):
    push = FakePushService()
    push.fail_status = 410
    wp = WebPushChannel(db, tmp_path / "v.pem", "https://x", sender=push)
    broker = make_broker(db, {"web_push": wp})
    await broker.start()
    phone = FakePhone()
    device_id = wp.enrol("Pixel", phone.public_spki_b64, SUBSCRIPTION)
    rec = await broker.submit("claude", "ask", ASK, "r")
    assert rec.status == Status.AUTO_DENIED
    assert db.get_device(device_id)["revoked_at"] is not None
    await broker.stop()


async def test_no_devices_means_channel_unavailable(db, tmp_path):
    wp = WebPushChannel(db, tmp_path / "v.pem", "https://x", sender=FakePushService())
    broker = make_broker(db, {"web_push": wp})
    await broker.start()
    assert (await broker.submit("claude", "ask", ASK, "r")).status == Status.AUTO_DENIED
    assert not (await wp.health())["ok"]
    await broker.stop()


async def test_decided_elsewhere_clears_the_phone(setup):
    broker, wp, dash, push, phone = setup
    rec = await broker.submit("claude", "ask", ASK, "r")
    await dash.decide(rec.id, True, approver="dashboard:dom")
    await broker.wait(rec.id, 2)
    for _ in range(20):
        if any(p["type"] == "resolve" for p in push.sent):
            break
        import asyncio
        await asyncio.sleep(0.01)
    resolves = [p for p in push.sent if p["type"] == "resolve"]
    assert resolves and resolves[0]["outcome"] == "approved"


async def test_enrol_rejects_bad_input(setup):
    _, wp, _, _, _ = setup
    with pytest.raises(ValueError):
        wp.enrol("x", "not-a-key", SUBSCRIPTION)
    with pytest.raises(ValueError):
        wp.enrol("x", FakePhone().public_spki_b64, {"endpoint": "http://insecure", "keys": {}})


# ── over HTTP ──────────────────────────────────────────────────────────────


@pytest.fixture
async def http_setup(setup):
    broker, wp, dash, push, phone = setup
    cfg = DashboardConfig(approver_name="dom", password_hash=PasswordHasher().hash(PASSWORD))
    app = build_dashboard(broker, cfg, dash, web_push=wp)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="https://asp.example") as client:
        yield broker, wp, push, phone, client


async def test_enrol_endpoint_requires_login_and_csrf(http_setup):
    _, _, _, _, client = http_setup
    body = {"name": "Other", "public_key": FakePhone().public_spki_b64,
            "subscription": SUBSCRIPTION}
    assert (await client.post("/devices/enrol", json=body)).status_code == 401
    await client.post("/login", data={"password": PASSWORD})
    page = await client.get("/devices")
    assert "Enable approvals on this phone" in page.text
    assert (await client.post("/devices/enrol", json=body)).status_code == 403
    csrf = re.search(r'data-csrf="([^"]+)"', page.text).group(1)
    r = await client.post("/devices/enrol", json=body, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200 and r.json()["device_id"]


async def test_push_decide_endpoint(http_setup):
    broker, _, push, phone, client = http_setup
    rec = await broker.submit("claude", "ask", ASK, "r")
    ch = push.approvals()[0]["challenge"]
    bad = await client.post("/push/decide", json={
        "request_id": rec.id, "decision": "approve", "device_id": phone.device_id,
        "signature": FakePhone().sign(rec.id, "approve", ch)})
    assert bad.status_code == 403
    good = await client.post("/push/decide", json={
        "request_id": rec.id, "decision": "approve", "device_id": phone.device_id,
        "signature": phone.sign(rec.id, "approve", ch)})
    assert good.status_code == 200
    assert (await broker.wait(rec.id, 2)).status == Status.SUCCEEDED


async def test_service_worker_and_manifest_served(http_setup):
    _, _, _, _, client = http_setup
    sw = await client.get("/sw.js")
    assert sw.status_code == 200 and "javascript" in sw.headers["content-type"]
    assert "asp-approval|" in sw.text
    assert (await client.get("/manifest.webmanifest")).json()["short_name"] == "ASP"


async def test_real_encryption_round_trip(db, tmp_path):
    """Send through the real pywebpush to a local endpoint and decrypt like a browser would."""
    import http_ece
    from aiohttp import web

    received = {}

    async def endpoint(request):
        received["body"] = await request.read()
        received["headers"] = dict(request.headers)
        return web.Response(status=201)

    app = web.Application()
    app.router.add_post("/push", endpoint)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    # The browser's subscription keys.
    ua_key = ec.generate_private_key(ec.SECP256R1())
    auth = os.urandom(16)
    b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()  # noqa: E731
    sub = {"endpoint": f"http://127.0.0.1:{port}/push",
           "keys": {"p256dh": b64u(ua_key.public_key().public_bytes(
               serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)),
                    "auth": b64u(auth)}}

    from agent_secrets_proxy.config import vapid_subject_from_url

    subject = vapid_subject_from_url("https://node-01.tail7aa9c6.ts.net:8443")
    wp = WebPushChannel(db, tmp_path / "v.pem", subject)
    broker = make_broker(db, {"web_push": wp})
    await broker.start()
    db.add_device("dev1", "Pixel", FakePhone().public_spki_b64, sub)  # bypass https check
    rec = await broker.submit("claude", "ask", ASK, "r")
    await broker.stop()
    await runner.cleanup()

    assert received["headers"]["Content-Encoding"] == "aes128gcm"
    assert received["headers"]["Authorization"].startswith("vapid t=")
    assert wp.application_server_key in received["headers"]["Authorization"]
    plain = http_ece.decrypt(received["body"], private_key=ua_key, auth_secret=auth,
                             version="aes128gcm")
    payload = json.loads(plain)
    assert payload["type"] == "approval" and payload["request_id"] == rec.id
    assert len(payload["challenge"]) == 32
    assert db.get_request(rec.id).status == Status.PENDING  # the send succeeded
