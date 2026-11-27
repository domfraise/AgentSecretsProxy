from .ask import AskExecutor
from .base import Executor, ExecutorError

__all__ = ["AskExecutor", "Executor", "ExecutorError", "default_executors"]


def default_executors() -> dict[str, Executor]:
    executors: list[Executor] = [AskExecutor()]
    return {e.name: e for e in executors}
