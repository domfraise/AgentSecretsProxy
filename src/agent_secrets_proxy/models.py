"""Core data types."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Status(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    EXECUTING = "executing"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    DENIED = "denied"
    EXPIRED = "expired"
    CANCELLED = "cancelled"
    AUTO_DENIED = "auto_denied"


FINAL_STATUSES = frozenset(
    {
        Status.SUCCEEDED,
        Status.FAILED,
        Status.DENIED,
        Status.EXPIRED,
        Status.CANCELLED,
        Status.AUTO_DENIED,
    }
)

# Allowed transitions of the request state machine.
TRANSITIONS: dict[Status, frozenset[Status]] = {
    Status.PENDING: frozenset(
        {Status.APPROVED, Status.DENIED, Status.EXPIRED, Status.CANCELLED, Status.AUTO_DENIED}
    ),
    Status.APPROVED: frozenset({Status.EXECUTING, Status.CANCELLED}),
    Status.EXECUTING: frozenset({Status.SUCCEEDED, Status.FAILED}),
}


class InvalidTransition(Exception):
    pass


def check_transition(current: Status, new: Status) -> None:
    if new not in TRANSITIONS.get(current, frozenset()):
        raise InvalidTransition(f"{current} -> {new}")


@dataclass
class RequestRecord:
    id: str
    created_at: float
    agent: str
    action: str
    params: dict[str, Any]  # already redacted by the executor
    reason: str
    status: Status
    facts: dict[str, Any] = field(default_factory=dict)
    status_detail: str | None = None
    channels: list[str] = field(default_factory=list)
    decided_by: str | None = None
    decided_channel: str | None = None
    decided_at: float | None = None
    result: dict[str, Any] | None = None
    expires_at: float | None = None
    updated_at: float | None = None

    @property
    def final(self) -> bool:
        return self.status in FINAL_STATUSES

    def public(self) -> dict[str, Any]:
        """What the agent is allowed to see about its request."""
        return {
            "request_id": self.id,
            "action": self.action,
            "status": str(self.status),
            "detail": self.status_detail,
            "decided_channel": self.decided_channel,
            "result": self.result,
            "expires_at": self.expires_at,
        }


@dataclass
class ApprovalSummary:
    """What an approver sees. `claimed` comes from the agent, `verified` from ASP's own checks."""

    title: str
    claimed: list[tuple[str, str]] = field(default_factory=list)
    verified: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class ApprovalRequest:
    request_id: str
    action: str
    agent: str
    reason: str
    summary: ApprovalSummary
    expires_at: float
    nonce: str


@dataclass
class Decision:
    """A decision reported by a channel.

    `authenticated` is the channel's verdict on whether the decision really came from an approver.
    Unauthenticated decisions are audited and ignored by the broker.
    """

    request_id: str
    approve: bool
    channel: str
    approver: str | None
    nonce: str | None
    authenticated: bool
    rejection_reason: str | None = None
