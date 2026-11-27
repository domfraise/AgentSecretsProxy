"""The broker: runs each request through pre-check, policy, approval and execution."""

from __future__ import annotations

import asyncio
import hmac
import logging
import secrets
import time
from typing import Any

from .channels.base import Channel
from .db import Database
from .executors.base import Executor, ExecutorError
from .models import (
    ApprovalRequest,
    Decision,
    InvalidTransition,
    RequestRecord,
    Status,
)
from .policy import PolicyEngine

log = logging.getLogger(__name__)


class RequestError(Exception):
    """Shown to the agent: the request could not be created."""


class Broker:
    def __init__(self, db: Database, policy: PolicyEngine, executors: dict[str, Executor],
                 channels: dict[str, Channel], clock=time.time):
        self.db = db
        self.policy = policy
        self.executors = executors
        self.channels = channels
        self._clock = clock
        self._nonces: dict[str, str] = {}  # in memory only: never stored or shown to the agent
        self._params: dict[str, dict[str, Any]] = {}  # unredacted params, in memory only
        self._waiters: dict[str, asyncio.Event] = {}
        self._timers: dict[str, asyncio.Task] = {}
        self._tasks: set[asyncio.Task] = set()
        self._lock = asyncio.Lock()
        for ch in channels.values():
            ch.bind(self.handle_decision)

    # ── lifecycle ──────────────────────────────────────────────────────────

    async def start(self) -> None:
        # Pending requests can't survive a restart: their codes lived in memory.
        for rec in self.db.list_requests(status=[Status.PENDING, Status.APPROVED], limit=10_000):
            self.db.transition(rec.id, Status.EXPIRED if rec.status == Status.PENDING
                               else Status.CANCELLED, status_detail="service restarted")
            self.db.audit("expired_on_restart", rec.id, previous=str(rec.status))
        for rec in self.db.list_requests(status=[Status.EXECUTING], limit=10_000):
            self.db.transition(rec.id, Status.FAILED, status_detail="service restarted mid-run")
            self.db.audit("failed_on_restart", rec.id)
        for ch in self.channels.values():
            await ch.start()
        self.db.audit("service_started", channels=sorted(self.channels))

    async def stop(self) -> None:
        for t in list(self._timers.values()) + list(self._tasks):
            t.cancel()
        for ch in self.channels.values():
            await ch.stop()
        self.db.audit("service_stopped")

    def _spawn(self, coro) -> asyncio.Task:
        t = asyncio.create_task(coro)
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)
        return t

    def _signal(self, request_id: str) -> None:
        ev = self._waiters.get(request_id)
        if ev:
            ev.set()

    # ── agent API ──────────────────────────────────────────────────────────

    def capabilities(self) -> dict[str, Any]:
        actions = []
        for name, ex in self.executors.items():
            p = self.policy.for_action(name)
            if p is None or p.require_approval == "deny":
                continue
            cap = ex.capabilities()
            cap["approval"] = p.require_approval
            cap["timeout_s"] = p.timeout_s
            actions.append(cap)
        return {"actions": actions}

    async def submit(self, agent: str, action: str, params: dict[str, Any], reason: str,
                     channels_override: list[str] | None = None) -> RequestRecord:
        executor = self.executors.get(action)
        if executor is None:
            raise RequestError(f"unknown action {action!r}")
        if not isinstance(params, dict):
            raise RequestError("params must be an object")
        if not isinstance(reason, str) or not reason.strip():
            raise RequestError("reason is required")
        try:
            clean = executor.validate(params)
        except ExecutorError as e:
            raise RequestError(str(e)) from e

        now = self._clock()
        rec = RequestRecord(id=secrets.token_hex(8), created_at=now, agent=agent, action=action,
                            params=executor.redact(clean), reason=reason.strip()[:1000],
                            status=Status.PENDING)

        async with self._lock:
            policy_cfg = self.policy.for_action(action)
            # Evaluate before inserting, so the open-request count excludes this one. Both happen
            # under the lock so two concurrent requests can't both slip under max_pending.
            verdict_pre = self.policy.evaluate(action, self.db, now)
            self.db.insert_request(rec)
            self.db.audit("created", rec.id, agent=agent, action=action, params=rec.params,
                          reason=rec.reason)
            self._waiters[rec.id] = asyncio.Event()

        if verdict_pre.kind == "auto_deny" or policy_cfg is None:
            return self._auto_deny(rec.id, verdict_pre.reason, verdict_pre.rules)

        try:
            facts = await executor.precheck(clean)
        except ExecutorError as e:
            return self._auto_deny(rec.id, f"pre-check failed: {e}", ["precheck"])
        self.db.update_request(rec.id, facts=facts)
        self.db.audit("precheck", rec.id, facts=facts)

        denial = executor.policy_check(clean, facts, policy_cfg)
        verdict = verdict_pre
        if denial:
            return self._auto_deny(rec.id, denial, verdict_pre.rules + ["executor_check"])
        self.db.audit("policy", rec.id, verdict=verdict.kind, reason=verdict.reason,
                      rules=verdict.rules)

        self._params[rec.id] = clean
        if verdict.kind == "auto_approve":
            self.db.transition(rec.id, Status.APPROVED, decided_by="policy",
                               decided_channel="policy", decided_at=self._clock())
            self._spawn(self._execute(rec.id))
            return self.db.get_request(rec.id)  # type: ignore[return-value]

        channels = channels_override or verdict.channels
        channels = [c for c in channels if c in self.channels]
        if not channels:
            return self._auto_deny(rec.id, "no approval channel available", verdict.rules)
        expires = self._clock() + verdict.timeout_s
        nonce = secrets.token_hex(16)
        self._nonces[rec.id] = nonce
        self.db.update_request(rec.id, channels=channels, expires_at=expires)

        summary = executor.summary(clean, facts)
        areq = ApprovalRequest(request_id=rec.id, action=action, agent=agent, reason=rec.reason,
                               summary=summary, expires_at=expires, nonce=nonce)
        delivered = []
        for name in channels:
            try:
                await self.channels[name].send(areq)
                delivered.append(name)
                self.db.audit("sent", rec.id, channel=name)
            except Exception as e:  # noqa: BLE001 - a failing channel must not block the others
                log.warning("channel %s failed to send %s: %s", name, rec.id, e)
                self.db.audit("send_failed", rec.id, channel=name, error=f"{type(e).__name__}: {e}")
        if not delivered:
            self._nonces.pop(rec.id, None)
            self._params.pop(rec.id, None)
            return self._auto_deny(rec.id, "no approval channel could be reached", verdict.rules)

        self._timers[rec.id] = asyncio.create_task(self._expire_after(rec.id, verdict.timeout_s))
        return self.db.get_request(rec.id)  # type: ignore[return-value]

    def _auto_deny(self, request_id: str, reason: str, rules: list[str]) -> RequestRecord:
        self.db.audit("auto_denied", request_id, reason=reason, rules=rules)
        rec = self.db.transition(request_id, Status.AUTO_DENIED, status_detail=reason)
        self._signal(request_id)
        return rec

    async def wait(self, request_id: str, max_wait: float) -> RequestRecord | None:
        rec = self.db.get_request(request_id)
        if rec is None or rec.final or max_wait <= 0:
            return rec
        ev = self._waiters.setdefault(request_id, asyncio.Event())
        deadline = self._clock() + max_wait
        while True:
            ev.clear()  # clear before reading, so a signal between read and wait isn't lost
            rec = self.db.get_request(request_id)
            if rec is None or rec.final:
                return rec
            remaining = deadline - self._clock()
            if remaining <= 0:
                return rec
            try:
                await asyncio.wait_for(ev.wait(), remaining)
            except TimeoutError:
                return self.db.get_request(request_id)

    async def cancel(self, request_id: str, by: str) -> RequestRecord | None:
        async with self._lock:
            rec = self.db.get_request(request_id)
            if rec is None or rec.status not in (Status.PENDING, Status.APPROVED):
                return rec
            rec = self.db.transition(request_id, Status.CANCELLED, status_detail=f"cancelled by {by}")
            self.db.audit("cancelled", request_id, by=by)
        await self._cleanup(request_id, "cancelled")
        return rec

    # ── decisions ──────────────────────────────────────────────────────────

    async def handle_decision(self, d: Decision) -> None:
        if not d.authenticated:
            log.warning("rejected decision from %s for %s: %s", d.channel, d.request_id,
                        d.rejection_reason)
            self.db.audit("decision_rejected", d.request_id or None, channel=d.channel,
                          approver=d.approver, reason=d.rejection_reason)
            return
        async with self._lock:
            rec = self.db.get_request(d.request_id)
            expected = self._nonces.get(d.request_id)
            problem = None
            if rec is None:
                problem = "unknown request"
            elif rec.status != Status.PENDING:
                problem = f"request is {rec.status}"
            elif d.channel not in rec.channels:
                problem = f"channel {d.channel} was not offered this request"
            elif expected is None or d.nonce is None or not hmac.compare_digest(expected, d.nonce):
                problem = "code does not match"
            if problem:
                self.db.audit("decision_ignored", d.request_id or None, channel=d.channel,
                              approver=d.approver, approve=d.approve, reason=problem)
                return
            now = self._clock()
            self.db.audit("decided", d.request_id, approve=d.approve, channel=d.channel,
                          approver=d.approver)
            new = Status.APPROVED if d.approve else Status.DENIED
            self.db.transition(d.request_id, new, expected=Status.PENDING, decided_by=d.approver,
                               decided_channel=d.channel, decided_at=now,
                               status_detail=None if d.approve else f"denied via {d.channel}")
            self._nonces.pop(d.request_id, None)
        timer = self._timers.pop(d.request_id, None)
        if timer:
            timer.cancel()
        self._spawn(self._resolve_channels(d.request_id, "approved" if d.approve else "denied"))
        if d.approve:
            self._spawn(self._execute(d.request_id))
        else:
            self._params.pop(d.request_id, None)
            self._signal(d.request_id)

    async def _expire_after(self, request_id: str, seconds: float) -> None:
        await asyncio.sleep(seconds)
        async with self._lock:
            rec = self.db.get_request(request_id)
            if rec is None or rec.status != Status.PENDING:
                return
            self.db.transition(request_id, Status.EXPIRED, status_detail="no answer in time")
            self.db.audit("expired", request_id)
        self._timers.pop(request_id, None)
        await self._cleanup(request_id, "expired")

    async def _cleanup(self, request_id: str, outcome: str) -> None:
        self._nonces.pop(request_id, None)
        self._params.pop(request_id, None)
        timer = self._timers.pop(request_id, None)
        if timer and timer is not asyncio.current_task():
            timer.cancel()
        await self._resolve_channels(request_id, outcome)
        self._signal(request_id)

    async def _resolve_channels(self, request_id: str, outcome: str) -> None:
        rec = self.db.get_request(request_id)
        for name in rec.channels if rec else []:
            ch = self.channels.get(name)
            if ch is None:
                continue
            try:
                await ch.resolve(request_id, outcome)
            except Exception as e:  # noqa: BLE001
                log.warning("channel %s failed to resolve %s: %s", name, request_id, e)

    async def _execute(self, request_id: str) -> None:
        rec = self.db.get_request(request_id)
        params = self._params.pop(request_id, None)
        if rec is None or params is None:
            return
        executor = self.executors[rec.action]
        try:
            self.db.transition(request_id, Status.EXECUTING, expected=Status.APPROVED)
        except InvalidTransition:
            return  # cancelled in the meantime
        self.db.audit("executing", request_id)
        try:
            result = await executor.execute(params, rec.facts)
        except Exception as e:  # noqa: BLE001 - report any failure to the agent
            msg = str(e) if isinstance(e, ExecutorError) else f"{type(e).__name__}"
            log.warning("execution of %s failed: %s", request_id, e)
            self.db.transition(request_id, Status.FAILED, status_detail=msg)
            self.db.audit("failed", request_id, error=msg)
        else:
            self.db.transition(request_id, Status.SUCCEEDED, result=result)
            self.db.audit("succeeded", request_id, result=result)
        self._signal(request_id)

    # ── health ─────────────────────────────────────────────────────────────

    async def health(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for name, ch in self.channels.items():
            try:
                out[name] = await ch.health()
            except Exception as e:  # noqa: BLE001
                out[name] = {"ok": False, "detail": f"{type(e).__name__}: {e}"}
        ok, bad, n = self.db.verify_audit()
        out["audit_log"] = {"ok": ok, "detail": f"{n} entries" + ("" if ok else f"; broken at {bad}")}
        return out
