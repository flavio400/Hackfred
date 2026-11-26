from __future__ import annotations

import contextvars
from typing import Callable, Optional

from .models import Operation

_runner_var: "contextvars.ContextVar[Optional[Callable[[Operation], None]]]" = (
    contextvars.ContextVar("operation_runner", default=None)
)


def set_operation_runner(fn: "Callable[[Operation], None] | None") -> contextvars.Token:
    return _runner_var.set(fn)


def reset_operation_runner(token: contextvars.Token) -> None:
    _runner_var.reset(token)


def schedule_operation(op: Operation) -> bool:
    runner = _runner_var.get()
    if runner is None:
        return False
    runner(op)
    return True
