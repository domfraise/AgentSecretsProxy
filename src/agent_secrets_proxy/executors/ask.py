"""`ask`: approve or deny only. The agent carries out the action itself."""

from __future__ import annotations

from typing import Any

from ..models import ApprovalSummary
from .base import Executor, ExecutorError

MAX_QUESTION = 300
MAX_DETAILS = 2000


class AskExecutor(Executor):
    name = "ask"
    description = (
        "Ask the human to approve or deny something you will then do yourself. "
        "A succeeded request means approved."
    )
    params_schema = {
        "question": {"type": "string", "required": True, "max_length": MAX_QUESTION},
        "details": {"type": "string", "required": False, "max_length": MAX_DETAILS},
    }

    def validate(self, params: dict[str, Any]) -> dict[str, Any]:
        unknown = set(params) - {"question", "details"}
        if unknown:
            raise ExecutorError(f"unknown parameters: {sorted(unknown)}")
        q = params.get("question")
        if not isinstance(q, str) or not q.strip():
            raise ExecutorError("question is required")
        if len(q) > MAX_QUESTION:
            raise ExecutorError(f"question is longer than {MAX_QUESTION} characters")
        d = params.get("details", "")
        if not isinstance(d, str):
            raise ExecutorError("details must be a string")
        if len(d) > MAX_DETAILS:
            raise ExecutorError(f"details is longer than {MAX_DETAILS} characters")
        out = {"question": q.strip()}
        if d.strip():
            out["details"] = d.strip()
        return out

    def summary(self, params: dict[str, Any], facts: dict[str, Any]) -> ApprovalSummary:
        claimed = [("Question", params["question"])]
        if "details" in params:
            claimed.append(("Details", params["details"]))
        return ApprovalSummary(title=params["question"], claimed=claimed)

    async def execute(self, params: dict[str, Any], facts: dict[str, Any]) -> dict[str, Any]:
        return {"approved": True}
