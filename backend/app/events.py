from __future__ import annotations

import contextvars
from typing import Callable

_sink: contextvars.ContextVar["Callable[[dict], None] | None"] = contextvars.ContextVar(
    "agent_event_sink", default=None
)

# Sink globale usato dai task in background (es. mass analysis) quando non c'è
# un sink per-request attivo nel contesto corrente.
_global_sink: "Callable[[dict], None] | None" = None


def set_event_sink(fn: Callable[[dict], None]) -> contextvars.Token:
    return _sink.set(fn)


def reset_event_sink(token: contextvars.Token) -> None:
    _sink.reset(token)


def set_global_event_sink(fn: Callable[[dict], None] | None) -> None:
    global _global_sink
    _global_sink = fn


def emit_event(event: dict) -> None:
    fn = _sink.get()
    if fn is None:
        fn = _global_sink
    if fn is None:
        return
    try:
        fn(event)
    except Exception:
        pass
