"""Deterministic policy engine. No LLM is involved in any decision."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Protocol

from .config import ActionPolicyConfig


class History(Protocol):
    def count_open(self, action: str) -> int: ...
    def last_denied_at(self, action: str) -> float | None: ...
    def count_since(self, action: str, since: float) -> int: ...


@dataclass
class Verdict:
    kind: Literal["auto_deny", "auto_approve", "needs_approval"]
    reason: str
    channels: list[str] = field(default_factory=list)
    timeout_s: int = 0
    rules: list[str] = field(default_factory=list)  # which rules were evaluated, for the audit log


class PolicyEngine:
    def __init__(self, policies: dict[str, ActionPolicyConfig], enabled_channels: list[str]):
        self.policies = policies
        self.enabled_channels = enabled_channels

    def for_action(self, action: str) -> ActionPolicyConfig | None:
        return self.policies.get(action)

    def evaluate(self, action: str, history: History, now: float,
                 extra_denial: str | None = None) -> Verdict:
        """Decide what happens to a new request.

        The request being evaluated must not yet be stored, so `count_open` excludes it.
        `extra_denial` lets an executor's own checks (amount caps, domains) deny the request.
        """
        rules: list[str] = []
        p = self.policies.get(action)
        if p is None:
            return Verdict("auto_deny", f"no policy for action {action!r}", rules=["no_policy"])

        rules.append(f"require_approval={p.require_approval}")
        if p.require_approval == "deny":
            return Verdict("auto_deny", "policy denies this action", rules=rules)

        if extra_denial:
            rules.append("executor_check")
            return Verdict("auto_deny", extra_denial, rules=rules)

        open_now = history.count_open(action)
        rules.append(f"max_pending={p.max_pending} (open={open_now})")
        if open_now >= p.max_pending:
            return Verdict(
                "auto_deny", f"too many open {action} requests ({open_now})", rules=rules
            )

        if p.cooldown_after_deny_s:
            last = history.last_denied_at(action)
            rules.append(f"cooldown_after_deny={p.cooldown_after_deny_s}s")
            if last is not None and now - last < p.cooldown_after_deny_s:
                wait = int(p.cooldown_after_deny_s - (now - last))
                return Verdict(
                    "auto_deny", f"cooling down after a denial; try again in {wait}s", rules=rules
                )

        if p.max_per_hour is not None:
            n = history.count_since(action, now - 3600)
            rules.append(f"max_per_hour={p.max_per_hour} (last hour={n})")
            if n >= p.max_per_hour:
                return Verdict("auto_deny", "hourly limit reached", rules=rules)

        if p.require_approval == "never":
            return Verdict("auto_approve", "policy approves without asking", rules=rules)

        wanted = p.channels if p.channels is not None else self.enabled_channels
        channels = [c for c in wanted if c in self.enabled_channels]
        rules.append(f"channels={channels}")
        if not channels:
            return Verdict("auto_deny", "no approval channel available", rules=rules)
        return Verdict("needs_approval", "approval required", channels=channels,
                       timeout_s=p.timeout_s, rules=rules)
