from __future__ import annotations

import importlib
import json
import sys
import threading
import time
import traceback
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
_PKG_ROOT = _THIS_DIR.parent
_PKG_NAME = _PKG_ROOT.name
sys.path.insert(0, str(_PKG_ROOT.parent))

authorization = importlib.import_module(f"{_PKG_NAME}.authorization")
settings = importlib.import_module(f"{_PKG_NAME}.config").settings


_ALLOWED_ACTIONS = {"navigate", "click", "fill", "wait_for_selector", "submit"}


def _emit(event: dict) -> None:
    event.setdefault("ts", time.time())
    sys.stdout.write(json.dumps(event, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _check_scope(url: str) -> str | None:
    if not settings.scope_enforcement_enabled:
        return None
    host = authorization.extract_bare_host(url)
    if not host or not authorization.is_host_in_scope(host):
        return host or url
    return None


def _handle_dialog(dialog, emit_fn) -> None:
    emit_fn(
        {
            "type": "dom_event",
            "source": "dialog",
            "dialog_type": dialog.type,
            "message": dialog.message[:1000],
            "action": "dismissed",
        }
    )
    try:
        dialog.dismiss()
    except Exception:  # noqa: BLE001
        pass


def _install_observers(page, emit_fn) -> None:
    page.on(
        "console",
        lambda msg: emit_fn(
            {
                "type": "dom_event",
                "source": "console",
                "level": msg.type,
                "text": msg.text[:2000],
            }
        ),
    )
    page.on(
        "pageerror",
        lambda exc: emit_fn(
            {"type": "dom_event", "source": "pageerror", "text": str(exc)[:2000]}
        ),
    )
    page.on("dialog", lambda dialog: _handle_dialog(dialog, emit_fn))
    page.on(
        "request",
        lambda req: emit_fn(
            {
                "type": "dom_event",
                "source": "network_request",
                "method": req.method,
                "url": req.url[:1000],
            }
        ),
    )

    page.add_init_script(
        """
        window.__hf_mutations = [];
        new MutationObserver((mutList) => {
            for (const m of mutList) {
                window.__hf_mutations.push({
                    added: Array.from(m.addedNodes).map(n => n.nodeName).slice(0, 5),
                    removed: Array.from(m.removedNodes).map(n => n.nodeName).slice(0, 5),
                });
            }
        }).observe(document.documentElement || document, {
            childList: true, subtree: true, attributes: false,
        });
        """
    )


def _drain_mutations(page, emit_fn) -> None:
    try:
        muts = page.evaluate(
            "() => { const m = window.__hf_mutations || []; "
            "window.__hf_mutations = []; return m; }"
        )
    except Exception:  # noqa: BLE001
        return
    for m in (muts or [])[:20]:
        emit_fn({"type": "dom_event", "source": "dom_mutation", **m})


def _screenshot(page, out_dir: Path, tag: str, emit_fn) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{int(time.time() * 1000)}_{tag}.png"
    try:
        page.screenshot(path=str(path), timeout=5000)
    except Exception as e:  # noqa: BLE001
        emit_fn({"type": "screenshot_taken", "ok": False, "tag": tag, "error": str(e)})
        return
    emit_fn({"type": "screenshot_taken", "ok": True, "tag": tag, "path": str(path)})


def _periodic_screenshots(page, out_dir: Path, interval: float, stop_flag: dict, emit_fn) -> None:
    while not stop_flag["stop"]:
        time.sleep(interval)
        if stop_flag["stop"]:
            break
        try:
            _screenshot(page, out_dir, "periodic", emit_fn)
            _drain_mutations(page, emit_fn)
        except Exception:  # noqa: BLE001
            pass


def _run_action(page, action: dict, emit_fn) -> None:
    kind = action["action"]
    timeout_ms = int(float(action.get("timeout_seconds", 10)) * 1000)
    emit_fn(
        {
            "type": "interact",
            "action": kind,
            "args": {k: v for k, v in action.items() if k != "action"},
            "phase": "start",
        }
    )
    if kind == "navigate":
        page.goto(action["url"], timeout=timeout_ms, wait_until="load")
    elif kind == "click":
        page.locator(action["selector"]).click(timeout=timeout_ms)
    elif kind == "fill":
        page.locator(action["selector"]).fill(str(action.get("value", "")), timeout=timeout_ms)
    elif kind == "wait_for_selector":
        page.wait_for_selector(action["selector"], timeout=timeout_ms)
    elif kind == "submit":
        # Unico caso che tocca JS, ma SOLO per invocare il metodo nativo
        page.locator(action["selector"]).evaluate(
            "(form) => (form.requestSubmit ? form.requestSubmit() : form.submit())"
        )
    else:
        raise ValueError(f"azione non supportata: {kind!r}")
    emit_fn({"type": "interact", "action": kind, "phase": "done"})


def main() -> int:
    cfg = json.loads(Path(sys.argv[1]).read_text())
    url = cfg["url"]
    actions = cfg.get("actions", [])
    screenshot_dir = Path(cfg["screenshot_dir"])
    screenshot_interval = float(cfg.get("screenshot_interval_seconds", 5.0))

    out_of_scope = _check_scope(url)
    if out_of_scope:
        _emit(
            {
                "type": "done",
                "ok": False,
                "failure_reason": "browser_navigation_out_of_scope",
                "host": out_of_scope,
            }
        )
        return 1

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        _emit(
            {
                "type": "done",
                "ok": False,
                "failure_reason": "browser_sandbox_unavailable",
                "error": "pacchetto 'playwright' non installato nell'ambiente del backend",
            }
        )
        return 1

    stop_flag = {"stop": False}
    try:
        with sync_playwright() as p:
            try:
                browser = p.chromium.launch(
                    headless=True,
                    args=["--no-sandbox", "--disable-dev-shm-usage"],
                )
            except Exception as e:  # noqa: BLE001
                _emit(
                    {
                        "type": "done",
                        "ok": False,
                        "failure_reason": "browser_sandbox_unavailable",
                        "error": str(e),
                    }
                )
                return 1

            context = browser.new_context()
            page = context.new_page()
            _install_observers(page, _emit)

            screenshotter = threading.Thread(
                target=_periodic_screenshots,
                args=(page, screenshot_dir, screenshot_interval, stop_flag, _emit),
                daemon=True,
            )
            screenshotter.start()

            _emit({"type": "navigate", "phase": "start", "url": url})
            page.goto(url, timeout=30000, wait_until="load")
            out_of_scope = _check_scope(page.url)
            if out_of_scope:
                stop_flag["stop"] = True
                _emit(
                    {
                        "type": "done",
                        "ok": False,
                        "failure_reason": "browser_navigation_out_of_scope",
                        "host": out_of_scope,
                    }
                )
                return 1
            _emit({"type": "navigate", "phase": "done", "url": page.url})
            _screenshot(page, screenshot_dir, "post_navigate", _emit)

            for action in actions:
                _run_action(page, action, _emit)
                out_of_scope = _check_scope(page.url)
                if out_of_scope:
                    stop_flag["stop"] = True
                    _emit(
                        {
                            "type": "done",
                            "ok": False,
                            "failure_reason": "browser_navigation_out_of_scope",
                            "host": out_of_scope,
                        }
                    )
                    return 1
                _drain_mutations(page, _emit)
                _screenshot(page, screenshot_dir, "post_action", _emit)

            stop_flag["stop"] = True
            context.close()
            browser.close()
    except Exception as e:  # noqa: BLE001
        stop_flag["stop"] = True
        _emit(
            {
                "type": "done",
                "ok": False,
                "failure_reason": "browser_execution_error",
                "error": str(e),
                "trace": traceback.format_exc()[-2000:],
            }
        )
        return 1

    _emit({"type": "done", "ok": True})
    return 0


if __name__ == "__main__":
    sys.exit(main())
