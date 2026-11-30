"""SQLite storage: requests, a hash-chained append-only audit log, and dashboard sessions."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .models import RequestRecord, Status, check_transition

GENESIS_HASH = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    agent TEXT NOT NULL,
    action TEXT NOT NULL,
    params TEXT NOT NULL,
    reason TEXT NOT NULL,
    facts TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    status_detail TEXT,
    channels TEXT NOT NULL DEFAULT '[]',
    decided_by TEXT,
    decided_channel TEXT,
    decided_at REAL,
    result TEXT,
    expires_at REAL,
    updated_at REAL
);
CREATE INDEX IF NOT EXISTS requests_status ON requests(status);
CREATE INDEX IF NOT EXISTS requests_action_created ON requests(action, created_at);

CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    request_id TEXT,
    event TEXT NOT NULL,
    data TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    csrf TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS login_attempts (
    ts REAL NOT NULL,
    ok INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at REAL NOT NULL,
    public_key TEXT NOT NULL,      -- base64 SPKI of the device's ECDSA P-256 key
    subscription TEXT NOT NULL,    -- JSON push subscription
    last_used_at REAL,
    revoked_at REAL,
    revoked_reason TEXT
);
"""


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def chain_hash(prev_hash: str, seq: int, ts: float, request_id: str | None, event: str,
               data: str) -> str:
    material = f"{prev_hash}|{seq}|{ts!r}|{request_id or ''}|{event}|{data}"
    return hashlib.sha256(material.encode()).hexdigest()


class Database:
    def __init__(self, path: str | Path, clock=time.time):
        self._clock = clock
        self._lock = threading.RLock()
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.executescript(SCHEMA)

    def close(self) -> None:
        self._conn.close()

    # ── audit ──────────────────────────────────────────────────────────────

    def audit(self, event: str, request_id: str | None = None, **data: Any) -> None:
        with self._lock:
            row = self._conn.execute(
                "SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq = (row["seq"] + 1) if row else 1
            prev = row["hash"] if row else GENESIS_HASH
            ts = self._clock()
            payload = canonical(data)
            h = chain_hash(prev, seq, ts, request_id, event, payload)
            self._conn.execute(
                "INSERT INTO audit (seq, ts, request_id, event, data, prev_hash, hash)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (seq, ts, request_id, event, payload, prev, h),
            )

    def verify_audit(self) -> tuple[bool, int | None, int]:
        """Return (ok, first_bad_seq, rows_checked)."""
        prev = GENESIS_HASH
        expected_seq = 1
        count = 0
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit ORDER BY seq").fetchall()
        for r in rows:
            count += 1
            if r["seq"] != expected_seq or r["prev_hash"] != prev:
                return False, r["seq"], count
            h = chain_hash(prev, r["seq"], r["ts"], r["request_id"], r["event"], r["data"])
            if h != r["hash"]:
                return False, r["seq"], count
            prev = h
            expected_seq += 1
        return True, None, count

    def audit_for(self, request_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, ts, event, data FROM audit WHERE request_id = ? ORDER BY seq",
                (request_id,),
            ).fetchall()
        return [
            {"seq": r["seq"], "ts": r["ts"], "event": r["event"], "data": json.loads(r["data"])}
            for r in rows
        ]

    def recent_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, ts, request_id, event, data FROM audit ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {"seq": r["seq"], "ts": r["ts"], "request_id": r["request_id"], "event": r["event"],
             "data": json.loads(r["data"])}
            for r in rows
        ]

    # ── requests ───────────────────────────────────────────────────────────

    def insert_request(self, rec: RequestRecord) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO requests (id, created_at, agent, action, params, reason, facts, status,"
                " status_detail, channels, expires_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (rec.id, rec.created_at, rec.agent, rec.action, canonical(rec.params), rec.reason,
                 canonical(rec.facts), str(rec.status), rec.status_detail,
                 canonical(rec.channels), rec.expires_at, rec.created_at),
            )

    def update_request(self, request_id: str, **fields: Any) -> None:
        allowed = {"facts", "status_detail", "channels", "decided_by", "decided_channel",
                   "decided_at", "result", "expires_at"}
        bad = set(fields) - allowed
        if bad:
            raise ValueError(f"cannot update {bad}")
        cols, vals = [], []
        for k, v in fields.items():
            cols.append(f"{k} = ?")
            vals.append(canonical(v) if k in ("facts", "channels", "result") else v)
        cols.append("updated_at = ?")
        vals.append(self._clock())
        vals.append(request_id)
        with self._lock:
            self._conn.execute(f"UPDATE requests SET {', '.join(cols)} WHERE id = ?", vals)  # noqa: S608

    def transition(self, request_id: str, new: Status, expected: Status | None = None,
                   **fields: Any) -> RequestRecord:
        """Move a request to a new status, enforcing the state machine. Atomic under the lock."""
        with self._lock:
            rec = self.get_request(request_id)
            if rec is None:
                raise KeyError(request_id)
            if expected is not None and rec.status != expected:
                from .models import InvalidTransition

                raise InvalidTransition(f"expected {expected}, found {rec.status}")
            check_transition(rec.status, new)
            self._conn.execute(
                "UPDATE requests SET status = ?, updated_at = ? WHERE id = ?",
                (str(new), self._clock(), request_id),
            )
            if fields:
                self.update_request(request_id, **fields)
            return self.get_request(request_id)  # type: ignore[return-value]

    @staticmethod
    def _row_to_request(r: sqlite3.Row) -> RequestRecord:
        return RequestRecord(
            id=r["id"],
            created_at=r["created_at"],
            agent=r["agent"],
            action=r["action"],
            params=json.loads(r["params"]),
            reason=r["reason"],
            status=Status(r["status"]),
            facts=json.loads(r["facts"]),
            status_detail=r["status_detail"],
            channels=json.loads(r["channels"]),
            decided_by=r["decided_by"],
            decided_channel=r["decided_channel"],
            decided_at=r["decided_at"],
            result=json.loads(r["result"]) if r["result"] else None,
            expires_at=r["expires_at"],
            updated_at=r["updated_at"],
        )

    def get_request(self, request_id: str) -> RequestRecord | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM requests WHERE id = ?", (request_id,)).fetchone()
        return self._row_to_request(r) if r else None

    def list_requests(self, status: list[str] | None = None, action: str | None = None,
                      limit: int = 100, offset: int = 0) -> list[RequestRecord]:
        where, vals = [], []
        if status:
            where.append(f"status IN ({','.join('?' * len(status))})")
            vals.extend(status)
        if action:
            where.append("action = ?")
            vals.append(action)
        sql = "SELECT * FROM requests"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        vals.extend([limit, offset])
        with self._lock:
            rows = self._conn.execute(sql, vals).fetchall()
        return [self._row_to_request(r) for r in rows]

    # history queries used by the policy engine
    def count_open(self, action: str) -> int:
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM requests WHERE action = ? AND status IN (?, ?, ?)",
                (action, Status.PENDING, Status.APPROVED, Status.EXECUTING),
            ).fetchone()[0]

    def last_denied_at(self, action: str) -> float | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT MAX(decided_at) FROM requests WHERE action = ? AND status = ?",
                (action, Status.DENIED),
            ).fetchone()
        return r[0]

    def count_since(self, action: str, since: float) -> int:
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM requests WHERE action = ? AND created_at >= ?",
                (action, since),
            ).fetchone()[0]

    # ── dashboard sessions ─────────────────────────────────────────────────

    def create_session(self, token_hash: str, csrf: str, ttl_s: int) -> None:
        now = self._clock()
        with self._lock:
            self._conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
            self._conn.execute(
                "INSERT INTO sessions (token_hash, created_at, expires_at, csrf) VALUES (?,?,?,?)",
                (token_hash, now, now + ttl_s, csrf),
            )

    def get_session(self, token_hash: str) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM sessions WHERE token_hash = ? AND expires_at >= ?",
                (token_hash, self._clock()),
            ).fetchone()
        return dict(r) if r else None

    def delete_session(self, token_hash: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def record_login(self, ok: bool) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO login_attempts (ts, ok) VALUES (?, ?)", (self._clock(), int(ok))
            )

    # ── push devices ───────────────────────────────────────────────────────

    def add_device(self, device_id: str, name: str, public_key: str,
                   subscription: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO devices (id, name, created_at, public_key, subscription)"
                " VALUES (?, ?, ?, ?, ?)",
                (device_id, name, self._clock(), public_key, canonical(subscription)),
            )

    @staticmethod
    def _row_to_device(r: sqlite3.Row) -> dict[str, Any]:
        d = dict(r)
        d["subscription"] = json.loads(d["subscription"])
        return d

    def get_device(self, device_id: str) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
        return self._row_to_device(r) if r else None

    def list_devices(self, include_revoked: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM devices"
        if not include_revoked:
            sql += " WHERE revoked_at IS NULL"
        with self._lock:
            rows = self._conn.execute(sql + " ORDER BY created_at").fetchall()
        return [self._row_to_device(r) for r in rows]

    def revoke_device(self, device_id: str, reason: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE devices SET revoked_at = ?, revoked_reason = ?"
                " WHERE id = ? AND revoked_at IS NULL",
                (self._clock(), reason, device_id),
            )

    def touch_device(self, device_id: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE devices SET last_used_at = ? WHERE id = ?",
                               (self._clock(), device_id))

    def failed_logins_since(self, since: float) -> int:
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE ok = 0 AND ts >= ?", (since,)
            ).fetchone()[0]
