from __future__ import annotations

import hashlib
import logging
import os
import re
import threading
import time

from .config import settings
from .events import emit_event
from .models import RawCapture
from .store import store

logger = logging.getLogger(__name__)



_SHELL_PROMPT_RE = re.compile(
    r"^[ \t]*[\w.\-]+@[\w.\-]+:[^\n$#]{0,200}[$#][ \t]?",
    re.MULTILINE,
)

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\].*?(?:\x07|\x1b\\)")

_ISO_TIMESTAMP_LINE_PREFIX_RE = re.compile(
    r"^[ \t]*\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?[ \t]*"
)

_ISO_TIMESTAMP_LINE_FRACTION_THRESHOLD = 0.5

_MIN_IDENTIFIER_LEN = 3


def _operator_identifiers() -> list[tuple[str, str, str]]:
    home = settings.fast_capture_operator_home or os.path.expanduser("~")
    items: list[tuple[str, str, str]] = [("operator_home", home, "<OPERATOR_HOME>")]
    for env_name, placeholder in (
        ("USER", "<OPERATOR_USER>"),
        ("USERNAME", "<OPERATOR_USER>"),
        ("LOGNAME", "<OPERATOR_USER>"),
        ("HOSTNAME", "<OPERATOR_HOST>"),
    ):
        value = os.environ.get(env_name)
        if value:
            items.append((env_name.lower(), value, placeholder))
    return items


def _mask_literal(text: str, value: str, placeholder: str) -> tuple[str, int]:
    if not value or (len(value) < _MIN_IDENTIFIER_LEN and "/" not in value):
        return text, 0
    pattern = re.compile(r"(?<![\w\-])" + re.escape(value) + r"(?![\w\-])")
    return pattern.subn(placeholder, text)


def _filter_noise(raw_text: str) -> tuple[str, list[str]]:
    applied: list[str] = []
    text = raw_text

    text, n = _SHELL_PROMPT_RE.subn("", text)
    if n:
        applied.append(f"shell_prompt(x{n})")

    text, n = _ANSI_ESCAPE_RE.subn("", text)
    if n:
        applied.append(f"ansi_escape(x{n})")

    for label, value, placeholder in _operator_identifiers():
        text, n = _mask_literal(text, value, placeholder)
        if n:
            applied.append(f"{label}(x{n})")

    lines = text.split("\n")
    nonempty = [ln for ln in lines if ln.strip()]
    if nonempty:
        matching = sum(1 for ln in nonempty if _ISO_TIMESTAMP_LINE_PREFIX_RE.match(ln))
        if (matching / len(nonempty)) >= _ISO_TIMESTAMP_LINE_FRACTION_THRESHOLD:
            new_lines = [
                _ISO_TIMESTAMP_LINE_PREFIX_RE.sub("", ln, count=1) for ln in lines
            ]
            if new_lines != lines:
                applied.append(f"iso_timestamp_prefix(x{matching})")
            text = "\n".join(new_lines)

    return text, applied



_processed_mtimes: dict[str, float] = {}
_processed_lock = threading.Lock()


def _candidate_files(directory: str) -> list[str]:
    try:
        names = os.listdir(directory)
    except FileNotFoundError:
        os.makedirs(directory, exist_ok=True)
        return []
    out = []
    for name in sorted(names):
        if name.startswith("."):
            continue
        path = os.path.join(directory, name)
        if os.path.isfile(path):
            out.append(path)
    return out


def _process_one_file(path: str) -> None:
    try:
        stat = os.stat(path)
    except FileNotFoundError:
        return

    mtime = stat.st_mtime
    with _processed_lock:
        if _processed_mtimes.get(path) == mtime:
            return

    age_seconds = time.time() - mtime
    if age_seconds < settings.fast_capture_quiet_seconds:
        return

    if stat.st_size > settings.fast_capture_max_file_bytes:
        logger.warning(
            "fast_capture: %s ignorato, %d byte > limite %d (fast_capture_max_file_bytes)",
            path, stat.st_size, settings.fast_capture_max_file_bytes,
        )
        with _processed_lock:
            _processed_mtimes[path] = mtime
        return

    try:
        with open(path, "rb") as fh:
            raw_bytes = fh.read()
    except (FileNotFoundError, OSError):
        return

    content_hash = hashlib.sha256(raw_bytes).hexdigest()

    existing = store.get_capture_by_hash(content_hash)
    if existing is not None:
        logger.debug(
            "fast_capture: %s ha lo stesso contenuto già catturato come %s, non rielaborato",
            path, existing.id,
        )
        with _processed_lock:
            _processed_mtimes[path] = mtime
        return

    raw_text = raw_bytes.decode("utf-8", errors="replace")
    filtered_text, filters_applied = _filter_noise(raw_text)

    capture = RawCapture(
        source_path=path,
        file_mtime=mtime,
        content_hash=content_hash,
        size_bytes=len(raw_bytes),
        raw_text=raw_text,
        filtered_text=filtered_text,
        filters_applied=filters_applied,
    )
    saved = store.add_raw_capture(capture)

    with _processed_lock:
        _processed_mtimes[path] = mtime

    logger.info(
        "fast_capture: nuova capture %s da %s (%d byte, filtri: %s)",
        saved.id, path, saved.size_bytes, ", ".join(filters_applied) or "nessuno",
    )
    emit_event(
        {
            "type": "capture_detected",
            "capture_id": saved.id,
            "source_path": saved.source_path,
            "size_bytes": saved.size_bytes,
            "filters_applied": saved.filters_applied,
        }
    )


def run_capture_tick(directory: str | None = None) -> int:
    target_dir = directory if directory is not None else settings.fast_capture_dir
    os.makedirs(target_dir, exist_ok=True)
    files = _candidate_files(target_dir)
    for path in files:
        try:
            _process_one_file(path)
        except Exception:  # noqa: BLE001
            logger.exception("fast_capture: errore processando %s", path)
    return len(files)



_scheduler_lock = threading.Lock()
_timer: threading.Timer | None = None


def start_fast_capture_watcher() -> None:
    global _timer
    if _timer is not None:
        return

    interval = settings.fast_capture_poll_interval_seconds

    def _tick() -> None:
        try:
            run_capture_tick()
        except Exception:
            logger.exception("fast_capture: tick schedulato fallito")
        finally:
            with _scheduler_lock:
                global _timer
                if _timer is not None:
                    _timer = threading.Timer(interval, _tick)
                    _timer.daemon = True
                    _timer.start()

    _timer = threading.Timer(interval, _tick)
    _timer.daemon = True
    _timer.start()
    logger.info(
        "fast_capture: watcher avviato su %s, intervallo=%.1fs",
        settings.fast_capture_dir, interval,
    )


def stop_fast_capture_watcher() -> None:
    global _timer
    with _scheduler_lock:
        if _timer is not None:
            _timer.cancel()
            _timer = None
    logger.info("fast_capture: watcher fermato")



def list_pending_captures() -> list[RawCapture]:
    return store.list_pending_captures()
