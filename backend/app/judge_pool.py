from __future__ import annotations

import atexit
import json
import logging
import threading
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from typing import Callable, Iterator, Optional

from .config import settings
from .events import emit_event
from .llm_client import llm_client_micro_judge, llm_client_verdict
from .verdict import MicroJudgeResult, _MICRO_JUDGE_CLIENTS, run_micro_judge

logger = logging.getLogger("hackfred.judge_pool")

MICRO_JUDGE_ROLE = "micro_judge"
if MICRO_JUDGE_ROLE not in _MICRO_JUDGE_CLIENTS:
    _MICRO_JUDGE_CLIENTS[MICRO_JUDGE_ROLE] = llm_client_micro_judge


def _emit_pool_event(event: dict) -> None:
    event = dict(event)
    event.setdefault("ts", time.time())
    try:
        emit_event(event)
    except Exception:  # noqa: BLE001
        logger.exception("judge_pool: emit_event ha sollevato, ignorata")


def _model_for_role(role: str) -> str:
    client = _MICRO_JUDGE_CLIENTS.get(role)
    return getattr(client, "model", None) or llm_client_micro_judge.model




class _PhaseGate:
    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._active_20b = 0
        self._active_micro = 0

    def _phase_counts(self) -> tuple[int, int]:
        with self._cond:
            return self._active_20b, self._active_micro

    @contextmanager
    def _slot(self, is_20b: bool) -> Iterator[None]:
        if not bool(getattr(settings, "judge_phase_mutex_enabled", True)):
            yield
            return
        with self._cond:
            while (self._active_micro if is_20b else self._active_20b) > 0:
                self._cond.wait()
            if is_20b:
                self._active_20b += 1
            else:
                self._active_micro += 1
        try:
            yield
        finally:
            with self._cond:
                if is_20b:
                    self._active_20b -= 1
                else:
                    self._active_micro -= 1
                self._cond.notify_all()


_PHASE_GATE = _PhaseGate()


@contextmanager
def subagent_20b_phase() -> Iterator[None]:
    with _PHASE_GATE._slot(is_20b=True):
        yield


@contextmanager
def micro_judge_phase() -> Iterator[None]:
    with _PHASE_GATE._slot(is_20b=False):
        yield


def phase_counts() -> tuple[int, int]:
    return _PHASE_GATE._phase_counts()



_executor: Optional[ThreadPoolExecutor] = None
_executor_lock = threading.Lock()
_shutting_down = False


def _get_executor() -> ThreadPoolExecutor:
    global _executor
    with _executor_lock:
        if _executor is None:
            _executor = ThreadPoolExecutor(
                max_workers=max(1, int(getattr(settings, "judge_pool_workers", 3))),
                thread_name_prefix="micro_judge",
            )
            atexit.register(shutdown_judge_pool)
        return _executor


def shutdown_judge_pool(wait: bool = True) -> None:
    global _executor, _shutting_down
    with _executor_lock:
        if _executor is None or _shutting_down:
            return
        _shutting_down = True
        executor = _executor
        _executor = None
    try:
        executor.shutdown(wait=wait)
    except Exception:  # noqa: BLE001
        logger.exception("judge_pool: errore durante lo shutdown, ignorato")
    finally:
        with _executor_lock:
            _shutting_down = False


def _run_micro_judge_task(
    *,
    instance_id: str,
    role: str,
    system_prompt: str,
    user_payload: dict,
    json_schema: Optional[str],
    validators: Optional[list[Callable[[dict], Optional[str]]]],
    max_retries: Optional[int],
    temperature: Optional[float] = None,
    seed: Optional[int] = None,
    json_slot: Optional[str] = None,
) -> dict:
    
    started_at = time.time()
    _emit_pool_event(
        {
            "type": "micro_judge_start",
            "role": role,
            "instance_id": instance_id,
            "model": _model_for_role(role),
            "ts": time.time(),
        }
    )
    try:
        with micro_judge_phase():
            result: MicroJudgeResult = run_micro_judge(
                role=role,
                system_prompt=system_prompt,
                user_payload=user_payload,
                json_schema=json_schema,
                validators=validators,
                max_retries=max_retries,
                ensemble_n=1,
                temperature=temperature,
                seed=seed,
                json_slot=json_slot,
            )
    except Exception as exc:  # noqa: BLE001 - telemetria, poi rilancia
        _emit_pool_event(
            {
                "type": "micro_judge_error",
                "role": role,
                "instance_id": instance_id,
                "elapsed_seconds": round(time.time() - started_at, 3),
                "error_type": type(exc).__name__,
                "error": str(exc)[:400],
                "ts": time.time(),
            }
        )
        raise
    _emit_pool_event(
        {
            "type": "micro_judge_end",
            "role": role,
            "instance_id": instance_id,
            "elapsed_seconds": round(time.time() - started_at, 3),
            "ok": result.ok,
            # Esito del validatore/parse: la reason di run_micro_judge è
            "validator_outcome": result.reason if not result.ok else "accepted",
            "ts": time.time(),
        }
    )
    return {
        "ok": result.ok,
        "data": result.data,
        "reason": result.reason,
        "instance_id": instance_id,
    }


def submit_micro_judge(
    *,
    role: str = MICRO_JUDGE_ROLE,
    system_prompt: str,
    user_payload: dict,
    json_schema: Optional[str] = None,
    validators: Optional[list[Callable[[dict], Optional[str]]]] = None,
    max_retries: Optional[int] = None,
    decision_field: str = "verdict",
    ensemble_n: int = 1,
    json_slot: Optional[str] = None,
) -> Future:
    
    executor = _get_executor()
    instance_id = f"mj_{uuid.uuid4().hex[:10]}"
    if int(ensemble_n or 1) > 1:
        return executor.submit(
            _run_ensemble_task,
            instance_id=instance_id,
            role=role,
            system_prompt=system_prompt,
            user_payload=user_payload,
            json_schema=json_schema,
            validators=validators,
            max_retries=max_retries,
            decision_field=decision_field,
            ensemble_n=int(ensemble_n),
            json_slot=json_slot,
        )
    return executor.submit(
        _run_micro_judge_task,
        instance_id=instance_id,
        role=role,
        system_prompt=system_prompt,
        user_payload=user_payload,
        json_schema=json_schema,
        validators=validators,
        max_retries=max_retries,
        json_slot=json_slot,
    )


def run_micro_judge_sync(
    *,
    role: str = MICRO_JUDGE_ROLE,
    system_prompt: str,
    user_payload: dict,
    json_schema: Optional[str] = None,
    validators: Optional[list[Callable[[dict], Optional[str]]]] = None,
    max_retries: Optional[int] = None,
    decision_field: str = "verdict",
    ensemble_n: int = 1,
    json_slot: Optional[str] = None,
) -> dict:
    
    if int(ensemble_n or 1) > 1:
        return run_micro_judge_ensemble(
            role=role,
            system_prompt=system_prompt,
            user_payload=user_payload,
            json_schema=json_schema,
            validators=validators,
            max_retries=max_retries,
            decision_field=decision_field,
            ensemble_n=int(ensemble_n),
            json_slot=json_slot,
        )
    instance_id = f"mj_{uuid.uuid4().hex[:10]}"
    return _run_micro_judge_task(
        instance_id=instance_id,
        role=role,
        system_prompt=system_prompt,
        user_payload=user_payload,
        json_schema=json_schema,
        validators=validators,
        max_retries=max_retries,
        json_slot=json_slot,
    )


_ARBITER_ADDENDUM = (
    "\n\nRUOLO DI ARBITRAGGIO: oltre al compito sopra, ti vengono mostrate "
    "le opinioni dei giudici precedenti nel campo 'opinioni_dei_giudici' "
    "del messaggio utente (alcune possono essere mancanti/invalidhe). "
    "Le opinioni NON sostituiscono il tuo giudizio e NON ti vincolano: "
    "decidi TU, solo sulla base dell'evidenza letterale e delle regole "
    "sopra. Rispondi SOLO con lo stesso oggetto JSON richiesto sopra, "
    "senza testo prima o dopo."
)


def _in_pool_thread() -> bool:
    return threading.current_thread().name.startswith("micro_judge")


def _vote_key(value: object) -> str:
    try:
        return json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
    except Exception:  # noqa: BLE001 - difensivo, mai bloccare il voto
        return str(value)


def _run_ensemble_task(
    *,
    instance_id: str,
    role: str,
    system_prompt: str,
    user_payload: dict,
    json_schema: Optional[str],
    validators: Optional[list[Callable[[dict], Optional[str]]]],
    max_retries: Optional[int],
    decision_field: str,
    ensemble_n: int,
    json_slot: Optional[str] = None,
) -> dict:
    
    return run_micro_judge_ensemble(
        role=role,
        system_prompt=system_prompt,
        user_payload=user_payload,
        json_schema=json_schema,
        validators=validators,
        max_retries=max_retries,
        decision_field=decision_field,
        ensemble_n=ensemble_n,
        instance_id=instance_id,
        json_slot=json_slot,
    )


def run_micro_judge_ensemble(
    *,
    role: str = MICRO_JUDGE_ROLE,
    system_prompt: str,
    user_payload: dict,
    json_schema: Optional[str] = None,
    validators: Optional[list[Callable[[dict], Optional[str]]]] = None,
    max_retries: Optional[int] = None,
    decision_field: str = "verdict",
    ensemble_n: int = 1,
    instance_id: Optional[str] = None,
    json_slot: Optional[str] = None,
) -> dict:
    
    n = max(1, int(ensemble_n or 1))
    if n <= 1:
        return _run_micro_judge_task(
            instance_id=instance_id or f"mj_{uuid.uuid4().hex[:10]}",
            role=role,
            system_prompt=system_prompt,
            user_payload=user_payload,
            json_schema=json_schema,
            validators=validators,
            max_retries=max_retries,
            json_slot=json_slot,
        )

    if instance_id is None:
        instance_id = f"mj_{uuid.uuid4().hex[:10]}"
    threshold = float(getattr(settings, "micro_judge_escalation_threshold", 0.67))
    ensemble_temperature = float(
        getattr(settings, "micro_judge_ensemble_temperature", 0.3)
    )
    started_at = time.time()
    _emit_pool_event(
        {
            "type": "micro_judge_start",
            "role": role,
            "instance_id": instance_id,
            "model": _model_for_role(role),
            "ensemble_n": n,
            "ts": time.time(),
        }
    )

    member_kwargs = {
        "role": role,
        "system_prompt": system_prompt,
        "user_payload": user_payload,
        "json_schema": json_schema,
        "validators": validators,
        "max_retries": max_retries,
        "json_slot": json_slot,
    }

    def _run_member(member_id: str, seed: int) -> dict:
        return _run_micro_judge_task(
            instance_id=member_id,
            temperature=ensemble_temperature,
            seed=seed,
            **member_kwargs,
        )

    if _in_pool_thread():
        members = [
            _run_member(f"{instance_id}_m{i}", i) for i in range(n)
        ]
    else:
        executor = _get_executor()
        futures = [
            executor.submit(_run_member, f"{instance_id}_m{i}", i)
            for i in range(n)
        ]
        members = [f.result() for f in futures]

    counts: dict[str, int] = {}
    first_index: dict[str, int] = {}
    for position, m in enumerate(members):
        data = m.get("data") if m.get("ok") else None
        if not isinstance(data, dict):
            continue
        key = _vote_key(data.get(decision_field))
        if key not in counts:
            counts[key] = 0
            first_index[key] = position
        counts[key] += 1
    winner_key: Optional[str] = None
    winner_count = 0
    for key, count in counts.items():
        if count > winner_count or (
            count == winner_count and first_index[key] < first_index[winner_key or key]
        ):
            winner_key = key
            winner_count = count
    agreement = (winner_count / n) if n else 0.0

    result: dict
    escalated = False
    if winner_key is not None and winner_count > 0 and agreement >= threshold:
        representative = next(
            m
            for m in members
            if m.get("ok")
            and isinstance(m.get("data"), dict)
            and _vote_key(m["data"].get(decision_field)) == winner_key
        )
        result = {
            "ok": True,
            "data": representative["data"],
            "reason": "",
        }
        validator_outcome = "majority"
    else:
        escalated = True
        opinions = [
            {
                "instance_id": m.get("instance_id"),
                "seed": i,
                "ok": m.get("ok"),
                "data": m.get("data"),
                "reason": m.get("reason"),
            }
            for i, m in enumerate(members)
        ]
        arbiter_payload = dict(user_payload)
        arbiter_payload["opinioni_dei_giudici"] = opinions
        arbiter_system = system_prompt.rstrip() + _ARBITER_ADDENDUM
        with subagent_20b_phase():
            arbiter = run_micro_judge(
                role="verdetto",
                system_prompt=arbiter_system,
                user_payload=arbiter_payload,
                json_schema=json_schema,
                validators=validators,
                max_retries=max_retries,
                ensemble_n=1,
                json_slot=json_slot,
            )
        _emit_pool_event(
            {
                "type": "micro_judge_escalated",
                "role": role,
                "instance_id": instance_id,
                "decision_field": decision_field,
                "ensemble_n": n,
                "agreement": round(agreement, 4),
                "threshold": threshold,
                # dati parsati, reason dei falliti, seed di ogni copia.
                "opinions": opinions,
                "arbiter_model": llm_client_verdict.model,
                "arbiter_ok": arbiter.ok,
                "arbiter_reason": (arbiter.reason or "")[:400],
                "ts": time.time(),
            }
        )
        if not arbiter.ok:
            from .escalation import escalate_micro_judge

            escalated_result = escalate_micro_judge(
                role=role,
                system_prompt=system_prompt,
                user_payload=user_payload,
                json_slot=json_slot,
                validators=validators,
                decision_field=decision_field,
                trigger_reason=f"arbiter fallito: {arbiter.reason or 'nessun motivo'}",
            )
            if escalated_result is not None and escalated_result.ok:
                arbiter = escalated_result
        result = {
            "ok": arbiter.ok,
            "data": arbiter.data,
            "reason": arbiter.reason or "",
        }
        validator_outcome = (
            "arbiter:accepted" if arbiter.ok else f"arbiter:{arbiter.reason or 'rejected'}"
        )

    outcome = {
        **result,
        "instance_id": instance_id,
        "decision_field": decision_field,
        "ensemble_n": n,
        "agreement": round(agreement, 4),
        "escalated": escalated,
    }
    _emit_pool_event(
        {
            "type": "micro_judge_end",
            "role": role,
            "instance_id": instance_id,
            "elapsed_seconds": round(time.time() - started_at, 3),
            "ok": bool(outcome.get("ok")),
            "validator_outcome": validator_outcome,
            "ensemble_n": n,
            "agreement": round(agreement, 4),
            "escalated": escalated,
            "ts": time.time(),
        }
    )
    return outcome
