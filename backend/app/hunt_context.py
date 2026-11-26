from __future__ import annotations

import contextvars

current_hunt_id: "contextvars.ContextVar[str | None]" = contextvars.ContextVar(
    "current_hunt_id", default=None
)


def set_current_hunt_id(hunt_id: str | None) -> contextvars.Token:
    return current_hunt_id.set(hunt_id)


def reset_current_hunt_id(token: contextvars.Token) -> None:
    current_hunt_id.reset(token)
