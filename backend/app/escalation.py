
from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Optional

from .config import settings
from .events import emit_event
from .llm_client import HIGH_PRIORITY, LLMClient

logger = logging.getLogger("hackfred.escalation")

ESCALATION_ROLE_PREFIX = "escalation"

_client_lock = threading.Lock()
_client_cache: dict[tuple, LLMClient] = {}


def _emit(event: dict) -> None:
    event = dict(event)
    event.setdefault("ts", time.time())
    try:
        emit_event(event)
    except Exception:  # noqa: BLE001 - telemetria, mai fatale
        logger.exception("escalation: emit_event ha sollevato, ignorata")


def is_enabled() -> bool:
    if not bool(getattr(settings, "escalation_enabled", False)):
        return False
    return bool(str(getattr(settings, "escalation_model", "") or "").strip())


def _config_key() -> tuple:
    return (
        str(getattr(settings, "escalation_model", "") or ""),
        str(getattr(settings, "escalation_base_url", "") or ""),
        str(getattr(settings, "escalation_api_key", "") or ""),
        int(getattr(settings, "escalation_timeout_seconds", 120)),
        int(getattr(settings, "escalation_num_ctx", 16384)),
        int(getattr(settings, "escalation_num_predict", 1024)),
        float(getattr(settings, "escalation_temperature", 0.0)),
    )


def get_client() -> Optional[LLMClient]:
    if not is_enabled():
        return None
    key = _config_key()
    with _client_lock:
        cached = _client_cache.get(key)
        if cached is not None:
            return cached
        model = key[0]
        num_predict = key[5]
        client = LLMClient(
            model=model,
            request_timeout_seconds=int(key[3]),
            num_ctx=int(key[4]),
            base_url=(key[1] or None),
            api_key=(key[2] or None),
            temperature=float(key[6]),
            role=f"{ESCALATION_ROLE_PREFIX}:{model}",
            priority=HIGH_PRIORITY,
            num_predict=num_predict if num_predict > 0 else None,
        )
        _client_cache[key] = client
        return client


def register_role(client: LLMClient) -> str:
    from .micro_judge import _MICRO_JUDGE_CLIENTS

    role = f"{ESCALATION_ROLE_PREFIX}:{client.model}"
    _MICRO_JUDGE_CLIENTS.setdefault(role, client)
    return role


def escalate_micro_judge(
    *,
    role: str,
    system_prompt: str,
    user_payload: dict,
    json_slot: Optional[str] = None,
    validators: Optional[list[Callable[[dict], Optional[str]]]] = None,
    decision_field: str = "verdict",
    trigger_reason: str = "",
) -> Optional[Any]:
    if not is_enabled():
        _emit(
            {
                "type": "escalation_skipped",
                "role": role,
                "reason": (
                    "escalation disabilitata"
                    if not bool(getattr(settings, "escalation_enabled", False))
                    else "escalation_model non configurato"
                ),
                "trigger_reason": (trigger_reason or "")[:400],
            }
        )
        return None

    client = get_client()
    if client is None:
        return None

    from .micro_judge import run_micro_judge

    esc_role = register_role(client)
    started_at = time.time()
    _emit(
        {
            "type": "escalation_start",
            "role": role,
            "escalation_role": esc_role,
            "model": client.model,
            "trigger_reason": (trigger_reason or "")[:400],
            "json_slot": json_slot or "",
        }
    )
    try:
        result = run_micro_judge(
            role=esc_role,
            system_prompt=system_prompt,
            user_payload=user_payload,
            json_schema=None,
            validators=validators,
            max_retries=0,
            decision_field=decision_field,
            ensemble_n=1,
            json_slot=json_slot,
        )
    except Exception as exc:  # noqa: BLE001 - escalation mai fatale
        logger.exception("escalation: chiamata al modello remoto fallita")
        _emit(
            {
                "type": "escalation_end",
                "role": role,
                "escalation_role": esc_role,
                "model": client.model,
                "ok": False,
                "reason": f"errore di trasporto: {type(exc).__name__}",
                "elapsed_seconds": round(time.time() - started_at, 3),
            }
        )
        return None

    _emit(
        {
            "type": "escalation_end",
            "role": role,
            "escalation_role": esc_role,
            "model": client.model,
            "ok": bool(result.ok),
            "reason": (result.reason or "")[:400],
            "elapsed_seconds": round(time.time() - started_at, 3),
        }
    )
    return result


def describe_config() -> dict:
    return {
        "enabled": bool(getattr(settings, "escalation_enabled", False)),
        "configured": is_enabled(),
        "model": str(getattr(settings, "escalation_model", "") or ""),
        "base_url_set": bool(str(getattr(settings, "escalation_base_url", "") or "")),
        "timeout_seconds": int(getattr(settings, "escalation_timeout_seconds", 120)),
    }
