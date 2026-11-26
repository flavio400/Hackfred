from __future__ import annotations

import asyncio
import threading
from typing import Optional

from .config import settings

_hunt_semaphore: asyncio.Semaphore | None = None
_hunt_semaphore_init_lock = threading.Lock()


def _get_hunt_semaphore() -> asyncio.Semaphore:
    global _hunt_semaphore
    if _hunt_semaphore is None:
        with _hunt_semaphore_init_lock:
            if _hunt_semaphore is None:
                _hunt_semaphore = asyncio.Semaphore(settings.max_concurrent_hunts)
    return _hunt_semaphore


async def acquire_hunt_slot() -> None:
    await _get_hunt_semaphore().acquire()


def release_hunt_slot() -> None:
    _get_hunt_semaphore().release()


class _HuntSlot:
    async def __aenter__(self) -> "_HuntSlot":
        await acquire_hunt_slot()
        return self

    async def __aexit__(self, *exc_info) -> None:
        release_hunt_slot()


def hunt_slot() -> _HuntSlot:
    return _HuntSlot()


if settings.max_concurrent_hunt_llm_turns != 1:
    raise RuntimeError(
        "hunt_scheduler: il gate di priorità condiviso supporta solo "
        "settings.max_concurrent_hunt_llm_turns == 1 (trovato "
        f"{settings.max_concurrent_hunt_llm_turns!r}). Alzare quel valore "
        "richiede prima di generalizzare _LLMPriorityGate a più slot "
        "concorrenti, vedi il commento sopra."
    )

HIGH_PRIORITY = "high"
LOW_PRIORITY = "low"
_VALID_PRIORITIES = (HIGH_PRIORITY, LOW_PRIORITY)


class _LLMPriorityGate:
    def __init__(self) -> None:
        self._condition = threading.Condition()
        self._owner_thread_id: Optional[int] = None
        self._owner_depth: int = 0
        self._high_waiters: int = 0

    def _acquire(self, priority: str) -> None:
        if priority not in _VALID_PRIORITIES:
            raise ValueError(
                f"priority deve essere {HIGH_PRIORITY!r} o {LOW_PRIORITY!r}, "
                f"ricevuto {priority!r}"
            )
        ident = threading.get_ident()
        with self._condition:
            if self._owner_thread_id == ident:
                self._owner_depth += 1
                return

            if priority == HIGH_PRIORITY:
                if self._owner_thread_id is None:
                    pass
                else:
                    self._high_waiters += 1
                    try:
                        while self._owner_thread_id is not None:
                            self._condition.wait()
                    finally:
                        self._high_waiters -= 1
            else:
                while self._owner_thread_id is not None or self._high_waiters > 0:
                    self._condition.wait()

            self._owner_thread_id = ident
            self._owner_depth = 1

    def _release(self) -> None:
        ident = threading.get_ident()
        with self._condition:
            if self._owner_thread_id != ident:
                # design, stesso principio "un bug di questo tipo va
                raise RuntimeError(
                    "_LLMPriorityGate._release chiamato da un thread che "
                    "non detiene lo slot (nessun acquire corrispondente su "
                    "questo thread)"
                )
            self._owner_depth -= 1
            if self._owner_depth == 0:
                self._owner_thread_id = None
                self._condition.notify_all()


_llm_priority_gate = _LLMPriorityGate()


class _PrioritySlot:
    def __init__(self, priority: str) -> None:
        self._priority = priority

    def __enter__(self) -> "_PrioritySlot":
        _llm_priority_gate._acquire(self._priority)
        return self

    def __exit__(self, *exc_info) -> None:
        _llm_priority_gate._release()


def llm_priority_slot(priority: str = HIGH_PRIORITY) -> _PrioritySlot:
    return _PrioritySlot(priority)


def llm_turn_slot() -> _PrioritySlot:
    return llm_priority_slot(HIGH_PRIORITY)
