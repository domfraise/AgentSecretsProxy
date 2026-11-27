"""Approval channel interface.

A channel delivers approval requests to the approver and reports decisions back. Each channel is
responsible for authenticating decisions: proving they came from the approver and not from the
agent, which runs on the same host.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from typing import Any

from ..models import ApprovalRequest, Decision

DecisionSink = Callable[[Decision], Awaitable[None]]


class Channel(ABC):
    name: str

    def __init__(self) -> None:
        self._sink: DecisionSink | None = None

    def bind(self, sink: DecisionSink) -> None:
        self._sink = sink

    async def emit(self, decision: Decision) -> None:
        if self._sink is None:
            raise RuntimeError(f"channel {self.name} is not bound to a broker")
        await self._sink(decision)

    async def start(self) -> None:  # noqa: B027 - optional hook
        pass

    async def stop(self) -> None:  # noqa: B027 - optional hook
        pass

    @abstractmethod
    async def send(self, req: ApprovalRequest) -> None:
        """Deliver an approval request. Raise on failure."""

    @abstractmethod
    async def resolve(self, request_id: str, outcome: str) -> None:
        """The request is no longer pending (decided elsewhere, expired): clear or update it."""

    @abstractmethod
    async def health(self) -> dict[str, Any]:
        """Return {"ok": bool, "detail": str}."""
