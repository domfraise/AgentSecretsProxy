"""Dashboard channel. Decisions come from the web UI, behind the approver's login."""

from __future__ import annotations

from typing import Any

from ..models import ApprovalRequest, Decision
from .base import Channel


class DashboardChannel(Channel):
    name = "dashboard"

    def __init__(self) -> None:
        super().__init__()
        self._nonces: dict[str, str] = {}

    async def send(self, req: ApprovalRequest) -> None:
        # Nothing to push: pending requests are listed on the dashboard. Keep the nonce so a
        # decision made in the UI can be matched to this exact request.
        self._nonces[req.request_id] = req.nonce

    async def resolve(self, request_id: str, outcome: str) -> None:
        self._nonces.pop(request_id, None)

    def is_pending(self, request_id: str) -> bool:
        return request_id in self._nonces

    async def decide(self, request_id: str, approve: bool, approver: str) -> bool:
        """Called by the web UI after it has checked the login session and CSRF token."""
        nonce = self._nonces.get(request_id)
        if nonce is None:
            return False
        await self.emit(Decision(request_id=request_id, approve=approve, channel=self.name,
                                 approver=approver, nonce=nonce, authenticated=True))
        return True

    async def health(self) -> dict[str, Any]:
        return {"ok": True, "detail": f"{len(self._nonces)} pending"}
