from __future__ import annotations

import contextvars
import threading
from typing import Optional

current_chain_stop_event: "contextvars.ContextVar[Optional[threading.Event]]" = (
    contextvars.ContextVar("current_chain_stop_event", default=None)
)

_stop_events_lock = threading.Lock()
_stop_events: dict[str, threading.Event] = {}


def register_stop_handle(chain_id: str) -> threading.Event:
    with _stop_events_lock:
        event = _stop_events.get(chain_id)
        if event is None:
            event = threading.Event()
            _stop_events[chain_id] = event
        return event


def unregister_stop_handle(chain_id: str) -> None:
    with _stop_events_lock:
        _stop_events.pop(chain_id, None)


def request_stop(chain_id: str) -> bool:
    with _stop_events_lock:
        event = _stop_events.get(chain_id)
    if event is None:
        return False
    event.set()
    return True


def request_stop_all() -> list[str]:
    with _stop_events_lock:
        chain_ids = list(_stop_events.keys())
        for event in _stop_events.values():
            event.set()
    return chain_ids


def request_stop_batch(chain_ids: list[str]) -> list[str]:
    stopped: list[str] = []
    for chain_id in chain_ids:
        if request_stop(chain_id):
            stopped.append(chain_id)
    return stopped


def request_stop_batch_by_id(batch_id: str, store=None) -> list[str]:
    if store is None:
        from .store import store as _default_store

        store = _default_store

    batch = store.get_chain_batch(batch_id)
    if batch is None:
        return []
    return request_stop_batch(batch.chain_ids)


def set_current_chain_stop_event(
    event: "threading.Event | None",
) -> contextvars.Token:
    return current_chain_stop_event.set(event)


def reset_current_chain_stop_event(token: contextvars.Token) -> None:
    current_chain_stop_event.reset(token)


def is_stop_requested() -> bool:
    event = current_chain_stop_event.get()
    if event is None:
        return False
    return event.is_set()
