from __future__ import annotations

import ipaddress
import logging
import os
import signal
import socket
import subprocess
import time
from typing import Callable, Optional
from urllib.parse import urlparse

from pydantic import BaseModel

from .config import settings

logger = logging.getLogger("hackfred.tool_execution")



_sandbox_available: Optional[bool] = None


def _sandbox_usable() -> bool:
    global _sandbox_available
    if _sandbox_available is None:
        import shutil

        _sandbox_available = shutil.which("systemd-run") is not None
        if not _sandbox_available:
            logger.warning(
                "tool_execution: systemd-run non disponibile su questa "
                "macchina - nessun hop tool-backed verrà eseguito (fail-"
                "closed: a differenza di recon.py, qui il confinamento di "
                "rete non è un cap opzionale)"
            )
    return _sandbox_available


def reset_sandbox_cache_for_tests() -> None:
    global _sandbox_available
    _sandbox_available = None


def resolve_host_ip(url: str) -> Optional[str]:
    hostname = urlparse(url).hostname
    if not hostname:
        return None
    try:
        ipaddress.ip_address(hostname)
        return hostname
    except ValueError:
        pass
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        logger.warning("tool_execution: impossibile risolvere l'host %s", hostname)
        return None


def _tool_timeout_seconds(argv: list[str]) -> float:
    base = (
        getattr(settings, "tool_backed_hop_timeout_seconds", 900.0)
        if hasattr(settings, "tool_backed_hop_timeout_seconds")
        else 900.0
    )
    if not argv:
        return base
    name = argv[0].rsplit("/", 1)[-1]
    if name in ("sqlmap", "sqlmap.py"):
        return float(getattr(settings, "sqlmap_timeout_seconds", 900.0))
    if name in ("nuclei",):
        return float(getattr(settings, "nuclei_timeout_seconds", 300.0))
    return base


def _sandbox_wrap(cmd: list[str], allowed_ip: str, hard_timeout: float) -> list[str]:
    return [
        "systemd-run", "--quiet", "--scope", "--user", "--collect",
        "-p", f"MemoryMax={settings.tool_sandbox_memory_max}",
        "-p", "MemorySwapMax=0",
        "-p", "NoNewPrivileges=yes",
        "-p", "ProtectSystem=strict",
        "-p", "ProtectHome=yes",
        "-p", "PrivateTmp=yes",
        "-p", "IPAddressDeny=any",
        "-p", f"IPAddressAllow={allowed_ip}",
        "-p", f"RuntimeMaxSec={int(hard_timeout)}",
        "--",
        *cmd,
    ]


class ToolExecutionResult(BaseModel):
    ok: bool
    returncode: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    stopped_by_kill_switch: bool = False
    error: Optional[str] = None
    cmd: str = ""
    duration_seconds: float = 0.0


_STDOUT_TAIL_CHARS = 200_000
_STDERR_TAIL_CHARS = 8_000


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


def run_tool_sandboxed(
    argv: list[str],
    allowed_host_url: str,
    should_stop: Optional[Callable[[], bool]] = None,
) -> ToolExecutionResult:
    
    cmd_str = " ".join(argv) if argv else ""

    if not argv:
        return ToolExecutionResult(ok=False, error="empty_argv", cmd=cmd_str)

    if not _sandbox_usable():
        return ToolExecutionResult(
            ok=False, error="tool_sandbox_unavailable", cmd=cmd_str,
        )

    allowed_ip = resolve_host_ip(allowed_host_url)
    if allowed_ip is None:
        return ToolExecutionResult(
            ok=False, error="host_resolution_failed", cmd=cmd_str,
        )

    hard_timeout = _tool_timeout_seconds(argv)
    wrapped = _sandbox_wrap(argv, allowed_ip, hard_timeout)

    started_at = time.time()
    try:
        proc = subprocess.Popen(
            wrapped,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
    except Exception as exc:  # noqa: BLE001
        return ToolExecutionResult(ok=False, error=str(exc), cmd=cmd_str)

    poll_interval = max(settings.tool_backed_hop_kill_poll_seconds, 0.1)

    while True:
        try:
            stdout, stderr = proc.communicate(timeout=poll_interval)
            duration = time.time() - started_at
            return ToolExecutionResult(
                ok=proc.returncode == 0,
                returncode=proc.returncode,
                stdout=(stdout or "")[-_STDOUT_TAIL_CHARS:],
                stderr=(stderr or "")[-_STDERR_TAIL_CHARS:],
                cmd=cmd_str,
                duration_seconds=duration,
            )
        except subprocess.TimeoutExpired:
            elapsed = time.time() - started_at

            if should_stop is not None and should_stop():
                _terminate_process_group(proc)
                try:
                    stdout, stderr = proc.communicate(timeout=5)
                except Exception:  # noqa: BLE001
                    stdout, stderr = "", ""
                duration = time.time() - started_at
                return ToolExecutionResult(
                    ok=False, stopped_by_kill_switch=True, cmd=cmd_str,
                    stdout=(stdout or "")[-_STDOUT_TAIL_CHARS:],
                    stderr=(stderr or "")[-_STDERR_TAIL_CHARS:],
                    duration_seconds=duration,
                )

            if elapsed >= hard_timeout:
                _terminate_process_group(proc)
                try:
                    stdout, stderr = proc.communicate(timeout=5)
                except Exception:  # noqa: BLE001
                    stdout, stderr = "", ""
                duration = time.time() - started_at
                return ToolExecutionResult(
                    ok=False, timed_out=True, cmd=cmd_str,
                    stdout=(stdout or "")[-_STDOUT_TAIL_CHARS:],
                    stderr=(stderr or "")[-_STDERR_TAIL_CHARS:],
                    duration_seconds=duration,
                )
            continue
