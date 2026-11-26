from __future__ import annotations

import uuid
from pathlib import Path

from .. import kill_switch
from ..browser_execution import run_browser_session_sandboxed
from ..config import settings
from ..events import emit_event

_ALLOWED_ACTIONS = {"navigate", "click", "fill", "wait_for_selector", "submit"}
_REQUIRED_KEYS: dict[str, tuple[str, ...]] = {
    "navigate": ("url",),
    "click": ("selector",),
    "fill": ("selector", "value"),
    "wait_for_selector": ("selector",),
    "submit": ("selector",),
}
_MAX_FIELD_LEN = 2000


def _validate_actions(actions: list) -> str | None:
    if not isinstance(actions, list):
        return "'actions' deve essere una lista"
    if len(actions) > settings.browser_tool_max_actions:
        return (
            f"troppe azioni dichiarate ({len(actions)} > "
            f"{settings.browser_tool_max_actions})"
        )
    for i, a in enumerate(actions):
        if not isinstance(a, dict):
            return f"azione #{i} non è un oggetto"
        kind = a.get("action")
        if kind not in _ALLOWED_ACTIONS:
            return f"azione #{i}: tipo non ammesso {kind!r} (ammessi: {sorted(_ALLOWED_ACTIONS)})"
        for key in _REQUIRED_KEYS[kind]:
            val = a.get(key)
            if not isinstance(val, str) or not val or len(val) > _MAX_FIELD_LEN:
                return f"azione #{i} ({kind}): campo '{key}' mancante, vuoto o troppo lungo"
        ts = a.get("timeout_seconds", 10)
        if not isinstance(ts, (int, float)) or not (0 < ts <= settings.browser_tool_action_timeout_seconds):
            return (
                f"azione #{i}: timeout_seconds fuori range "
                f"(0, {settings.browser_tool_action_timeout_seconds}]"
            )
    return None


def run_browser_interaction(url: str, actions: list | None = None) -> dict:
    actions = actions if actions is not None else []
    validation_error = _validate_actions(actions)
    if validation_error:
        return {"ok": False, "error": validation_error}

    from .. import authorization

    if settings.scope_enforcement_enabled:
        host = authorization.extract_bare_host(url)
        if not host or not authorization.is_host_in_scope(host):
            emit_event(
                {
                    "type": "tool_blocked",
                    "reason": "out_of_scope",
                    "tool": "run_browser_interaction",
                    "targets": [host or url],
                }
            )
            return {
                "ok": False,
                "status": "blocked_out_of_scope",
                "error": f"Target fuori scope: {host or url}. Nessun browser avviato.",
            }

    run_id = f"browserop_{uuid.uuid4().hex[:12]}"
    stop_event = kill_switch.register_stop_handle(run_id)
    stop_token = kill_switch.set_current_chain_stop_event(stop_event)

    from ..store import store  # noqa: PLC0415 - import lazy, vedi nota scope

    identity = store.resolve_identity_for_target(url)
    extra_headers: dict = {}
    if identity:
        extra_headers.update({str(k): str(v) for k, v in (identity.get("headers") or {}).items()})
        cookie_value = "; ".join(
            f"{k}={v}" for k, v in (identity.get("cookies") or {}).items()
        )
        if cookie_value:
            extra_headers["Cookie"] = cookie_value
        emit_event(
            {
                "type": "identity_injected",
                "tool": "run_browser_interaction",
                "run_id": run_id,
                "identity": store.redact_identity(identity),
            }
        )

    import inspect  # noqa: PLC0415 - verifica signature, vedi nota sopra

    _worker_params = inspect.signature(run_browser_session_sandboxed).parameters
    launch_kwargs: dict = {}
    if "user_agent" in _worker_params:
        launch_kwargs["user_agent"] = settings.default_user_agent
    if "extra_headers" in _worker_params:
        launch_kwargs["extra_headers"] = extra_headers

    screenshot_dir = Path(settings.browser_tool_screenshot_dir) / run_id

    try:
        emit_event(
            {"type": "navigate", "phase": "queued", "url": url, "run_id": run_id}
        )

        result = run_browser_session_sandboxed(
            url=url,
            actions=actions,
            screenshot_dir=screenshot_dir,
            run_id=run_id,
            should_stop=kill_switch.is_stop_requested,
            on_raw_event=lambda ev: emit_event({**ev, "run_id": run_id}),
            **launch_kwargs,
        )

        if result.status == "launch_error":
            return {
                "ok": False,
                "error": f"impossibile avviare il worker browser: {result.failure_reason}",
                "run_id": run_id,
            }

        if result.status in ("stopped", "timeout"):
            emit_event(
                {
                    "type": "tool_blocked",
                    "reason": result.status,
                    "tool": "run_browser_interaction",
                    "run_id": run_id,
                }
            )
            return {
                "ok": False,
                "status": result.status,
                "run_id": run_id,
                "events": result.events,
            }

        if result.status == "worker_crashed":
            return {
                "ok": False,
                "failure_reason": "worker_crashed",
                "run_id": run_id,
                "stderr": result.stderr_tail,
                "events": result.events,
            }

        return {
            "ok": result.ok,
            "failure_reason": result.failure_reason,
            "run_id": run_id,
            "events": result.events,
        }
    finally:
        kill_switch.reset_current_chain_stop_event(stop_token)
        kill_switch.unregister_stop_handle(run_id)


