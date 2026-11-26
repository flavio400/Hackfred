from __future__ import annotations

import json
import logging
import os
import signal
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from pydantic import BaseModel, Field

from .config import settings

logger = logging.getLogger("hackfred.browser_execution")

_WORKER_PATH = Path(__file__).resolve().parent / "tools" / "browser_worker.py"


class BrowserSessionResult(BaseModel):
    ok: bool
    status: str
    failure_reason: Optional[str] = None
    run_id: str
    events: list[dict] = Field(default_factory=list)
    screenshot_dir: str = ""
    stderr_tail: str = ""


def _sandboxed_cmd(cmd: list[str]) -> list[str]:
    if shutil.which("systemd-run") is None:
        return cmd
    return [
        "systemd-run", "--quiet", "--scope", "--user", "--collect",
        "-p", f"MemoryMax={settings.tool_sandbox_memory_max}",
        "-p", "MemorySwapMax=0",
        "-p", f"RuntimeMaxSec={settings.tool_backed_hop_timeout_seconds}",
        "--",
        *cmd,
    ]


def _terminate_process_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except Exception:  # noqa: BLE001
            pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass


def run_browser_session_sandboxed(
    url: str,
    actions: list[dict],
    screenshot_dir: Path,
    run_id: str,
    should_stop: Optional[Callable[[], bool]] = None,
    on_raw_event: Optional[Callable[[dict], None]] = None,
) -> BrowserSessionResult:
    
    tmp_config_path: Optional[str] = None
    events_log: list[dict] = []
    proc: Optional[subprocess.Popen] = None

    try:
        try:
            with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False, encoding="utf-8"
            ) as f:
                json.dump(
                    {
                        "url": url,
                        "actions": actions,
                        "screenshot_dir": str(screenshot_dir),
                        "screenshot_interval_seconds": settings.browser_tool_screenshot_interval_seconds,
                    },
                    f,
                )
                tmp_config_path = f.name
        except OSError as exc:
            return BrowserSessionResult(
                ok=False, status="launch_error", failure_reason=str(exc),
                run_id=run_id, screenshot_dir=str(screenshot_dir),
            )

        cmd = _sandboxed_cmd([sys.executable, str(_WORKER_PATH), tmp_config_path])

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        except Exception as exc:  # noqa: BLE001
            return BrowserSessionResult(
                ok=False, status="launch_error", failure_reason=str(exc),
                run_id=run_id, screenshot_dir=str(screenshot_dir),
            )

        done_seen = threading.Event()
        final_result: dict = {"ok": False, "failure_reason": "worker_crashed"}

        def _reader() -> None:
            nonlocal final_result
            assert proc is not None and proc.stdout is not None
            for raw_line in proc.stdout:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                events_log.append(ev)
                if on_raw_event is not None:
                    try:
                        on_raw_event(ev)
                    except Exception:  # noqa: BLE001
                        logger.warning(
                            "run_browser_session_sandboxed: on_raw_event ha "
                            "sollevato un'eccezione, ignorata (la sessione "
                            "prosegue)",
                            exc_info=True,
                        )
                if ev.get("type") == "done":
                    final_result = ev
                    done_seen.set()

        reader_thread = threading.Thread(target=_reader, daemon=True)
        reader_thread.start()

        poll_interval = max(settings.tool_backed_hop_kill_poll_seconds, 0.1)
        deadline = time.time() + settings.tool_backed_hop_timeout_seconds
        stop_status: Optional[str] = None
        while proc.poll() is None:
            if should_stop is not None and should_stop():
                stop_status = "stopped"
                break
            if time.time() > deadline:
                stop_status = "timeout"
                break
            time.sleep(poll_interval)

        if stop_status:
            _terminate_process_group(proc)

        reader_thread.join(timeout=5)

        stderr_tail = ""
        try:
            if proc.stderr is not None:
                stderr_tail = proc.stderr.read()[-2000:]
        except Exception:  # noqa: BLE001
            pass

        if stop_status:
            return BrowserSessionResult(
                ok=False, status=stop_status, run_id=run_id, events=events_log,
                screenshot_dir=str(screenshot_dir), stderr_tail=stderr_tail,
            )

        if not done_seen.is_set():
            return BrowserSessionResult(
                ok=False, status="worker_crashed", run_id=run_id, events=events_log,
                screenshot_dir=str(screenshot_dir), stderr_tail=stderr_tail,
                failure_reason=final_result.get("failure_reason"),
            )

        ok = bool(final_result.get("ok", False))
        failure_reason = final_result.get("failure_reason")
        status = "completed" if ok else (failure_reason or "browser_execution_error")
        return BrowserSessionResult(
            ok=ok, status=status, failure_reason=failure_reason, run_id=run_id,
            events=events_log, screenshot_dir=str(screenshot_dir), stderr_tail=stderr_tail,
        )
    finally:
        if tmp_config_path:
            try:
                os.unlink(tmp_config_path)
            except OSError:
                pass
