"""Executor interface: the actions ASP carries out on an agent's behalf."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ClassVar

from ..config import ActionPolicyConfig
from ..models import ApprovalSummary


class ExecutorError(Exception):
    """Raised for invalid parameters or a failed check. The message is shown to the agent."""


class Executor(ABC):
    name: ClassVar[str]
    description: ClassVar[str]
    # A JSON-schema-like description of the parameters, shown to the agent.
    params_schema: ClassVar[dict[str, Any]]

    @abstractmethod
    def validate(self, params: dict[str, Any]) -> dict[str, Any]:
        """Check and normalise the agent's parameters. Raise ExecutorError if they are invalid."""

    def redact(self, params: dict[str, Any]) -> dict[str, Any]:
        """Parameters as stored and displayed. Must never contain secret values."""
        return params

    async def precheck(self, params: dict[str, Any]) -> dict[str, Any]:
        """Facts ASP verifies for itself before anyone is asked."""
        return {}

    def policy_check(self, params: dict[str, Any], facts: dict[str, Any],
                     policy: ActionPolicyConfig) -> str | None:
        """Executor-specific policy (amount caps, domains). Return a denial reason or None."""
        return None

    @abstractmethod
    def summary(self, params: dict[str, Any], facts: dict[str, Any]) -> ApprovalSummary:
        """What the approver sees."""

    @abstractmethod
    async def execute(self, params: dict[str, Any], facts: dict[str, Any]) -> dict[str, Any]:
        """Carry out the action. Must re-check `facts` and must not return secret values."""

    def capabilities(self) -> dict[str, Any]:
        return {"action": self.name, "description": self.description,
                "params": self.params_schema}
