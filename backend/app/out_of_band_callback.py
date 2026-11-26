from __future__ import annotations

import hashlib
import hmac
import logging
import time
from dataclasses import dataclass
from typing import Any, Optional

from . import kill_switch
from .config import settings

logger = logging.getLogger("hackfred.out_of_band_callback")

try:
    import requests
except Exception:
    requests = None

_FALLBACK_SECRET = b"hackfred-out-of-band-callback-default-pepper"




def token_for_hop(chain_id: str, edge_id: str) -> str:
    secret = (settings.oob_callback_token_secret or "").encode("utf-8") or _FALLBACK_SECRET
    material = f"{chain_id}:{edge_id}".encode("utf-8")
    digest = hmac.new(secret, material, hashlib.sha256).hexdigest()
    return digest[:32]


def is_channel_configured() -> bool:
    return bool((settings.oob_callback_domain or "").strip())


def callback_host(token: str) -> Optional[str]:
    domain = (settings.oob_callback_domain or "").strip().strip(".")
    if not domain:
        return None
    return f"{token}.{domain}"


def callback_url(token: str) -> Optional[str]:
    host = callback_host(token)
    if host is None:
        return None
    scheme = (settings.oob_callback_scheme or "http").strip() or "http"
    return f"{scheme}://{host}/"


def placeholders_for_hop(chain_id: str, edge_id: str) -> tuple[str, dict[str, str]]:
    token = token_for_hop(chain_id, edge_id)
    placeholders = {
        "oob_callback_token": token,
        "oob_callback": callback_host(token) or "",
        "oob_callback_url": callback_url(token) or "",
    }
    return token, placeholders




def check_listener_reachable() -> bool:
    if not is_channel_configured():
        logger.info("check_listener_reachable: oob_callback_domain non configurato, fail-closed")
        return False

    if requests is None:
        logger.warning(
            "check_listener_reachable: libreria 'requests' non disponibile, fail-closed"
        )
        return False

    domain = settings.oob_callback_domain.strip().strip(".")
    scheme = (settings.oob_callback_scheme or "http").strip() or "http"
    path = settings.oob_callback_health_path or "/"
    if not path.startswith("/"):
        path = "/" + path
    health_url = f"{scheme}://{domain}{path}"
    timeout = float(settings.oob_callback_health_check_timeout_seconds)

    try:
        resp = requests.get(health_url, timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        logger.info("check_listener_reachable: probe fallita (%s): %s", health_url, exc)
        return False

    reachable = 200 <= resp.status_code < 300
    if not reachable:
        logger.info(
            "check_listener_reachable: probe su %s ha risposto %s (non 2xx), fail-closed",
            health_url, resp.status_code,
        )
    return reachable




@dataclass
class WaitResult:
    token: str
    outcome: str
    callback: Optional[dict[str, Any]] = None
    waited_seconds: float = 0.0


def wait_for_callback(
    token: str, deadline_seconds: float, store: Any = None
) -> WaitResult:
    
    if store is None:
        from .store import store as _default_store

        store = _default_store

    poll_interval = max(0.25, float(settings.oob_callback_poll_interval_seconds))
    deadline_seconds = max(0.0, float(deadline_seconds))
    started = time.time()

    while True:
        existing = store.get_oob_callback(token)
        if existing is not None:
            return WaitResult(
                token=token,
                outcome="received",
                callback=existing.model_dump(),
                waited_seconds=time.time() - started,
            )

        if kill_switch.is_stop_requested():
            return WaitResult(token=token, outcome="stopped", waited_seconds=time.time() - started)

        elapsed = time.time() - started
        remaining = deadline_seconds - elapsed
        if remaining <= 0:
            return WaitResult(token=token, outcome="timeout", waited_seconds=elapsed)

        time.sleep(min(poll_interval, remaining))




def record_callback(
    token: str,
    raw: Optional[dict[str, Any]] = None,
    chain_id: Optional[str] = None,
    edge_id: Optional[str] = None,
    store: Any = None,
):
    
    if store is None:
        from .store import store as _default_store

        store = _default_store

    return store.record_oob_callback(token, raw=raw, chain_id=chain_id, edge_id=edge_id)
