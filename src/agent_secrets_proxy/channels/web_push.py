"""Web Push channel: Approve and Deny buttons in the phone's notification shade.

Authenticity: when a phone is enrolled (behind the dashboard login), it creates an ECDSA P-256
key pair in the browser with a non-extractable private key and registers only the public key.
Each notification carries a random one-time challenge. Tapping a button makes the service worker
sign `asp-approval|<request_id>|<approve|deny>|<challenge>` with the device key and post it back.
A decision counts only if the signature verifies against an enrolled, unrevoked device and the
challenge matches the one sent for that request. The challenge is used once.

The agent can't produce a valid decision without the device's private key, which never leaves
the phone's browser. Push payloads are end-to-end encrypted (RFC 8291), so the push service
can't read the challenge either.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import secrets
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from py_vapid import Vapid
from pywebpush import WebPushException, webpush_async

from ..db import Database
from ..models import ApprovalRequest, Decision
from .base import Channel

log = logging.getLogger(__name__)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def load_or_create_vapid_key(path: str | Path) -> ec.EllipticCurvePrivateKey:
    p = Path(path)
    if p.exists():
        key = serialization.load_pem_private_key(p.read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError(f"{p} is not an EC private key")
        return key
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    p.parent.mkdir(parents=True, exist_ok=True)
    p.touch(mode=0o600)
    p.write_bytes(pem)
    return key


def signed_message(request_id: str, decision: str, challenge: str) -> bytes:
    return f"asp-approval|{request_id}|{decision}|{challenge}".encode()


def load_device_public_key(spki_b64: str) -> ec.EllipticCurvePublicKey:
    key = serialization.load_der_public_key(base64.b64decode(spki_b64, validate=True))
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise ValueError("device key must be ECDSA P-256")
    return key


def verify_webcrypto_signature(public_key: ec.EllipticCurvePublicKey, signature: bytes,
                               message: bytes) -> bool:
    """WebCrypto ECDSA signatures are raw r||s (IEEE P1363), not DER."""
    if len(signature) != 64:
        return False
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    try:
        public_key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


class WebPushChannel(Channel):
    name = "web_push"

    def __init__(self, db: Database, vapid_key_path: str | Path, subject: str,
                 dashboard_url: str | None = None, sender=webpush_async):
        super().__init__()
        self.db = db
        self._key = load_or_create_vapid_key(vapid_key_path)
        self._vapid = Vapid.from_pem(self._key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        self.subject = subject
        self.dashboard_url = dashboard_url.rstrip("/") if dashboard_url else None
        self._send = sender
        # request_id -> (challenge, broker nonce, expires_at). In memory only.
        self._pending: dict[str, tuple[str, str, float]] = {}
        # Requests decided by a tap on a device: the phone already shows the outcome.
        self._decided_here: set[str] = set()
        self.last_error: str | None = None

    @property
    def application_server_key(self) -> str:
        """The VAPID public key in the form PushManager.subscribe() wants."""
        raw = self._key.public_key().public_bytes(serialization.Encoding.X962,
                                                  serialization.PublicFormat.UncompressedPoint)
        return b64url(raw)

    # ── enrolment ──────────────────────────────────────────────────────────

    def enrol(self, name: str, public_key_spki_b64: str, subscription: dict[str, Any]) -> str:
        """Register a device. Caller must have checked the dashboard login and CSRF token."""
        load_device_public_key(public_key_spki_b64)  # validates
        endpoint = subscription.get("endpoint")
        keys = subscription.get("keys") or {}
        if not isinstance(endpoint, str) or not endpoint.startswith("https://"):
            raise ValueError("subscription endpoint must be https")
        if not keys.get("p256dh") or not keys.get("auth"):
            raise ValueError("subscription keys missing")
        device_id = secrets.token_hex(8)
        clean_name = (name or "phone").strip()[:60] or "phone"
        self.db.add_device(device_id, clean_name, public_key_spki_b64,
                           {"endpoint": endpoint, "keys": {"p256dh": keys["p256dh"],
                                                           "auth": keys["auth"]}})
        self.db.audit("device_enrolled", device_id=device_id, name=clean_name)
        return device_id

    # ── sending ────────────────────────────────────────────────────────────

    async def _push(self, device: dict[str, Any], payload: dict[str, Any], ttl: int) -> None:
        try:
            await self._send(subscription_info=device["subscription"], data=json.dumps(payload),
                             vapid_private_key=self._vapid,
                             vapid_claims={"sub": self.subject}, ttl=ttl, timeout=15)
        except WebPushException as e:
            status = getattr(getattr(e, "response", None), "status", None) or getattr(
                getattr(e, "response", None), "status_code", None)
            if status in (404, 410):
                self.db.revoke_device(device["id"], f"subscription gone ({status})")
                self.db.audit("device_subscription_gone", device_id=device["id"], status=status)
            raise

    async def send(self, req: ApprovalRequest) -> None:
        devices = self.db.list_devices()
        if not devices:
            raise RuntimeError("no enrolled devices")
        challenge = secrets.token_hex(16)
        self._pending[req.request_id] = (challenge, req.nonce, req.expires_at)
        lines = [f"{k}: {v}" for k, v in req.summary.verified]
        lines += [f"{k} (claimed): {v}" for k, v in req.summary.claimed]
        if req.reason:
            lines.append(f"Reason (claimed): {req.reason}")
        lines.append(f"From {req.agent}")
        payload = {
            "type": "approval",
            "request_id": req.request_id,
            "challenge": challenge,
            "title": f"Approve: {req.summary.title}"[:120],
            "body": "\n".join(lines)[:1000],
            "expires_at": req.expires_at,
            "url": f"/requests/{req.request_id}",
        }
        ttl = max(60, int(req.expires_at - time.time()))
        delivered = 0
        errors = []
        for device in devices:
            try:
                await self._push(device, payload, ttl)
                delivered += 1
            except Exception as e:  # noqa: BLE001 - one bad device must not block the others
                errors.append(f"{device['name']}: {type(e).__name__}")
        if not delivered:
            self._pending.pop(req.request_id, None)
            self.last_error = "; ".join(errors)
            raise RuntimeError(f"push failed for every device: {self.last_error}")
        self.last_error = "; ".join(errors) or None

    async def resolve(self, request_id: str, outcome: str) -> None:
        self._pending.pop(request_id, None)
        if request_id in self._decided_here:
            self._decided_here.discard(request_id)
            return
        for device in self.db.list_devices():
            try:
                await self._push(device, {"type": "resolve", "request_id": request_id,
                                          "outcome": outcome}, ttl=600)
            except Exception as e:  # noqa: BLE001
                log.info("web_push: could not clear %s on %s: %s", request_id, device["name"], e)

    # ── receiving ──────────────────────────────────────────────────────────

    async def handle_signed_decision(self, request_id: str, decision: str, device_id: str,
                                     signature_b64: str) -> tuple[bool, str]:
        """Verify a signed tap from a device. Returns (accepted, message)."""
        if decision not in ("approve", "deny"):
            return False, "bad decision"
        problem = None
        device = self.db.get_device(device_id) if isinstance(device_id, str) else None
        pending = self._pending.get(request_id)
        if device is None:
            problem = "unknown device"
        elif device["revoked_at"] is not None:
            problem = "device revoked"
        elif pending is None:
            problem = "no pending push approval for this request"
        else:
            try:
                sig = base64.b64decode(signature_b64, validate=True)
                ok = verify_webcrypto_signature(load_device_public_key(device["public_key"]), sig,
                                                signed_message(request_id, decision, pending[0]))
            except (ValueError, binascii.Error):
                ok = False
            if not ok:
                problem = "bad signature"
        if problem:
            await self.emit(Decision(request_id=request_id, approve=decision == "approve",
                                     channel=self.name, approver=f"device:{device_id}"[:80],
                                     nonce=None, authenticated=False, rejection_reason=problem))
            return False, problem
        self._pending.pop(request_id, None)  # one use only
        self._decided_here.add(request_id)
        self.db.touch_device(device_id)
        await self.emit(Decision(request_id=request_id, approve=decision == "approve",
                                 channel=self.name, approver=f"device:{device['name']}",
                                 nonce=pending[1], authenticated=True))
        return True, "ok"

    async def health(self) -> dict[str, Any]:
        devices = self.db.list_devices()
        if not devices:
            return {"ok": False, "detail": "no enrolled devices"}
        detail = f"{len(devices)} device(s): " + ", ".join(d["name"] for d in devices)
        if self.last_error:
            return {"ok": False, "detail": f"{detail}; last error: {self.last_error}"}
        return {"ok": True, "detail": detail}
