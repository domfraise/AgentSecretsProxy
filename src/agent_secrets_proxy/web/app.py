"""Dashboard: approve or deny requests, and check what happened.

Every page needs the approver's login. The agent runs on the same host and can reach this
service, so login, CSRF tokens and strict cookies are what stop it from approving its own
requests through the dashboard.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import FastAPI, Form, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from ..broker import Broker, RequestError
from ..channels.dashboard import DashboardChannel
from ..channels.web_push import WebPushChannel
from ..config import DashboardConfig
from ..models import FINAL_STATUSES, Status

HERE = Path(__file__).parent
COOKIE = "asp_session"
LOCKOUT_WINDOW_S = 15 * 60
LOCKOUT_FAILURES = 5

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; img-src 'self'; script-src 'self'; "
        "connect-src 'self'; worker-src 'self'; manifest-src 'self'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _fmt_ts(ts: float | None) -> str:
    if ts is None:
        return "—"
    return datetime.fromtimestamp(ts).strftime("%d %b %H:%M:%S")


def build_dashboard(broker: Broker, cfg: DashboardConfig,
                    dashboard_channel: DashboardChannel | None,
                    clock=time.time, web_push: WebPushChannel | None = None) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.filters["ts"] = _fmt_ts
    templates.env.globals["final_statuses"] = {str(s) for s in FINAL_STATUSES}
    hasher = PasswordHasher()
    db = broker.db

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    def session_for(request: Request) -> dict[str, Any] | None:
        token = request.cookies.get(COOKIE)
        if not token:
            return None
        return db.get_session(_hash_token(token))

    def check_csrf(session: dict[str, Any], token: str) -> bool:
        return bool(token) and hmac.compare_digest(session["csrf"], token)

    def render(request: Request, name: str, session: dict[str, Any] | None, **ctx: Any):
        ctx.update(request=request, csrf=session["csrf"] if session else "",
                   approver=cfg.approver_name, logged_in=session is not None,
                   web_push_enabled=web_push is not None)
        return templates.TemplateResponse(request, name, ctx)

    def summary_for(rec):
        ex = broker.executors.get(rec.action)
        return ex.summary(rec.params, rec.facts) if ex else None

    def to_login() -> RedirectResponse:
        return RedirectResponse("/login", status_code=303)

    # ── auth ───────────────────────────────────────────────────────────────

    @app.get("/login", response_class=HTMLResponse)
    async def login_form(request: Request):
        return render(request, "login.html", None, error=None)

    @app.post("/login")
    async def login(request: Request, password: str = Form("")):
        now = clock()
        if db.failed_logins_since(now - LOCKOUT_WINDOW_S) >= LOCKOUT_FAILURES:
            db.audit("login_locked_out")
            return render(request, "login.html", None,
                          error="Too many failed attempts. Try again in 15 minutes.")
        ok = False
        if cfg.password_hash:
            try:
                ok = hasher.verify(cfg.password_hash, password)
            except (VerificationError, InvalidHashError):
                ok = False
        db.record_login(ok)
        db.audit("login", ok=ok, client=request.client.host if request.client else None)
        if not ok:
            return render(request, "login.html", None, error="Wrong password.")
        token = secrets.token_urlsafe(32)
        db.create_session(_hash_token(token), secrets.token_urlsafe(24), cfg.session_ttl_s)
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie(COOKIE, token, max_age=cfg.session_ttl_s, httponly=True,
                        samesite="strict", secure=cfg.cookie_secure, path="/")
        return resp

    @app.post("/logout")
    async def logout(request: Request, csrf: str = Form("")):
        session = session_for(request)
        if session and check_csrf(session, csrf):
            db.delete_session(session["token_hash"])
        resp = to_login()
        resp.delete_cookie(COOKIE, path="/")
        return resp

    # ── pages ──────────────────────────────────────────────────────────────

    @app.get("/", response_class=HTMLResponse)
    async def pending(request: Request):
        session = session_for(request)
        if not session:
            return to_login()
        recs = db.list_requests(status=[Status.PENDING, Status.APPROVED, Status.EXECUTING])
        items = [(r, summary_for(r)) for r in recs]
        return render(request, "pending.html", session, items=items, now=clock(),
                      dashboard_enabled=dashboard_channel is not None)

    @app.get("/history", response_class=HTMLResponse)
    async def history(request: Request, status: str = "", action: str = "", page: int = 1):
        session = session_for(request)
        if not session:
            return to_login()
        page = max(page, 1)
        statuses = [status] if status in {str(s) for s in Status} else None
        recs = db.list_requests(status=statuses, action=action or None, limit=51,
                                offset=(page - 1) * 50)
        return render(request, "history.html", session, items=recs[:50], has_more=len(recs) > 50,
                      page=page, status=status, action=action,
                      statuses=[str(s) for s in Status], actions=sorted(broker.executors))

    @app.get("/requests/{request_id}", response_class=HTMLResponse)
    async def request_detail(request: Request, request_id: str):
        session = session_for(request)
        if not session:
            return to_login()
        rec = db.get_request(request_id)
        if rec is None:
            return Response("Not found", status_code=404)
        can_decide = (rec.status == Status.PENDING and dashboard_channel is not None
                      and "dashboard" in rec.channels)
        return render(request, "request.html", session, rec=rec, summary=summary_for(rec),
                      timeline=db.audit_for(request_id), can_decide=can_decide, now=clock())

    @app.post("/requests/{request_id}/decide")
    async def decide(request: Request, request_id: str, decision: str = Form(""),
                     csrf: str = Form("")):
        session = session_for(request)
        if not session:
            return to_login()
        if not check_csrf(session, csrf):
            db.audit("dashboard_csrf_rejected", request_id)
            return Response("Invalid CSRF token", status_code=403)
        if decision not in ("approve", "deny") or dashboard_channel is None:
            return Response("Bad request", status_code=400)
        await dashboard_channel.decide(request_id, decision == "approve",
                                       approver=f"dashboard:{cfg.approver_name}")
        return RedirectResponse(f"/requests/{request_id}", status_code=303)

    @app.get("/health", response_class=HTMLResponse)
    async def health(request: Request, test: str = ""):
        session = session_for(request)
        if not session:
            return to_login()
        test_rec = db.get_request(test) if test else None
        return render(request, "health.html", session, health=await broker.health(),
                      channels=sorted(broker.channels), audit=db.recent_audit(30),
                      test_rec=test_rec)

    @app.post("/health/test")
    async def send_test(request: Request, channel: str = Form(""), csrf: str = Form("")):
        session = session_for(request)
        if not session:
            return to_login()
        if not check_csrf(session, csrf):
            return Response("Invalid CSRF token", status_code=403)
        if channel not in broker.channels:
            return Response("Unknown channel", status_code=400)
        try:
            rec = await broker.submit(
                agent="dashboard-test", action="ask",
                params={"question": f"Test approval via {channel}",
                        "details": "Sent from the dashboard Health page."},
                reason="Checking the approval loop works", channels_override=[channel])
        except RequestError as e:
            return Response(f"Could not create test request: {e}", status_code=400)
        return RedirectResponse(f"/health?test={rec.id}", status_code=303)

    # ── web push devices ───────────────────────────────────────────────────

    @app.get("/sw.js")
    async def service_worker():
        return FileResponse(HERE / "static" / "sw.js", media_type="application/javascript",
                            headers={"Service-Worker-Allowed": "/"})

    @app.get("/manifest.webmanifest")
    async def manifest():
        return JSONResponse({
            "name": "AgentSecretsProxy", "short_name": "ASP", "start_url": "/",
            "display": "standalone", "background_color": "#161615", "theme_color": "#161615",
        }, media_type="application/manifest+json")

    @app.get("/devices", response_class=HTMLResponse)
    async def devices(request: Request):
        session = session_for(request)
        if not session:
            return to_login()
        return render(request, "devices.html", session,
                      devices=db.list_devices(include_revoked=True),
                      vapid_key=web_push.application_server_key if web_push else None)

    @app.post("/devices/enrol")
    async def enrol(request: Request):
        session = session_for(request)
        if not session:
            return JSONResponse({"error": "login required"}, status_code=401)
        if not check_csrf(session, request.headers.get("x-csrf-token", "")):
            return JSONResponse({"error": "invalid CSRF token"}, status_code=403)
        if web_push is None:
            return JSONResponse({"error": "web push is disabled"}, status_code=400)
        try:
            body = await request.json()
            device_id = web_push.enrol(str(body.get("name", "")), str(body.get("public_key", "")),
                                       body.get("subscription") or {})
        except (ValueError, TypeError, AttributeError) as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return JSONResponse({"device_id": device_id})

    @app.post("/devices/{device_id}/revoke")
    async def revoke(request: Request, device_id: str, csrf: str = Form("")):
        session = session_for(request)
        if not session:
            return to_login()
        if not check_csrf(session, csrf):
            return Response("Invalid CSRF token", status_code=403)
        db.revoke_device(device_id, f"revoked by {cfg.approver_name}")
        db.audit("device_revoked", device_id=device_id)
        return RedirectResponse("/devices", status_code=303)

    @app.post("/push/decide")
    async def push_decide(request: Request):
        """Called by the phone's service worker. Authenticated by the device signature, not
        by a login session."""
        if web_push is None:
            return JSONResponse({"error": "web push is disabled"}, status_code=404)
        try:
            body = await request.json()
            args = [str(body[k]) for k in ("request_id", "decision", "device_id", "signature")]
        except (ValueError, KeyError, TypeError):
            return JSONResponse({"error": "bad request"}, status_code=400)
        ok, message = await web_push.handle_signed_decision(*args)
        return JSONResponse({"ok": ok, "message": message}, status_code=200 if ok else 403)

    return app
