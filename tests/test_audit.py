import sqlite3

import pytest

from agent_secrets_proxy.db import Database


def test_chain_verifies(db):
    for i in range(5):
        db.audit("event", f"req{i}", n=i)
    ok, bad, n = db.verify_audit()
    assert ok and bad is None and n == 5


def test_updates_and_deletes_are_blocked(db):
    db.audit("event", "r1", n=1)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db._conn.execute("UPDATE audit SET event = 'x'")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db._conn.execute("DELETE FROM audit")


def test_tampering_is_detected(tmp_path):
    db = Database(tmp_path / "a.db")
    for i in range(3):
        db.audit("decided", "r", approve=False, n=i)
    # Someone with write access to the file drops the triggers and rewrites a decision.
    db._conn.execute("DROP TRIGGER audit_no_update")
    db._conn.execute("UPDATE audit SET data = '{\"approve\":true,\"n\":1}' WHERE seq = 2")
    ok, bad, _ = db.verify_audit()
    assert not ok and bad == 2


def test_deleting_a_row_is_detected(tmp_path):
    db = Database(tmp_path / "a.db")
    for i in range(3):
        db.audit("e", n=i)
    db._conn.execute("DROP TRIGGER audit_no_delete")
    db._conn.execute("DELETE FROM audit WHERE seq = 2")
    ok, bad, _ = db.verify_audit()
    assert not ok and bad == 3
