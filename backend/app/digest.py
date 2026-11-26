from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime

from .config import settings
from .events import emit_event
from .models import HuntStatus
from .store import store

logger = logging.getLogger(__name__)

_DEFAULT_OUTPUT_DIR = "data/digests"
_DEFAULT_FREQUENCY_HOURS = 24.0


@dataclass
class DigestConfig:
    frequency_hours: float = _DEFAULT_FREQUENCY_HOURS
    output_dir: str = _DEFAULT_OUTPUT_DIR

    @classmethod
    def from_settings(cls) -> "DigestConfig":
        return cls(
            frequency_hours=getattr(settings, "digest_frequency_hours", _DEFAULT_FREQUENCY_HOURS),
            output_dir=getattr(settings, "digest_output_dir", _DEFAULT_OUTPUT_DIR),
        )




def _new_capability_nodes(window_start: float, window_end: float) -> tuple[list, dict[str, int]]:
    nodes = [
        n
        for n in store.list_capability_nodes()
        if window_start <= n.observed_at < window_end
    ]
    by_type: dict[str, int] = {}
    for n in nodes:
        key = n.capability_type.value
        by_type[key] = by_type.get(key, 0) + 1
    return nodes, by_type


def _new_chains(window_start: float, window_end: float) -> tuple[list, dict[str, int]]:
    chains = []
    fell_back_to_updated_at = False
    for c in store.list_chains():
        ts = getattr(c, "created_at", None)
        if ts is None:
            fell_back_to_updated_at = True
            ts = c.updated_at
        if window_start <= ts < window_end:
            chains.append(c)
    if fell_back_to_updated_at:
        logger.warning(
            "digest: models.Chain non espone created_at, uso updated_at come "
            "proxy per 'nuova catena' - una Chain già esistente il cui score è "
            "stato solo ricalcolato nella finestra può comparire come nuova."
        )
    by_status: dict[str, int] = {}
    for c in chains:
        key = c.status.value
        by_status[key] = by_status.get(key, 0) + 1
    return chains, by_status


def _errors_and_blocks(window_start: float, window_end: float) -> list[dict]:
    incidents: list[dict] = []
    for hunt in store.list_hunts():
        if hunt.status not in (HuntStatus.ERROR, HuntStatus.STOPPED):
            continue
        if not (window_start <= hunt.updated_at < window_end):
            continue
        detail = ""
        for msg in reversed(store.list_hunt_messages(hunt.id)):
            if msg.role == "assistant" and msg.content:
                detail = msg.content[:300]
                break
        incidents.append(
            {
                "hunt_id": hunt.id,
                "target": hunt.target,
                "status": hunt.status.value,
                "updated_at": hunt.updated_at,
                "detail": detail,
            }
        )
    incidents.sort(key=lambda i: i["updated_at"], reverse=True)
    return incidents


def build_digest(window_start: float, window_end: float) -> dict:
    if window_end <= window_start:
        raise ValueError(
            f"finestra non valida: window_end ({window_end}) deve essere "
            f"> window_start ({window_start})"
        )

    nodes, nodes_by_type = _new_capability_nodes(window_start, window_end)
    chains, chains_by_status = _new_chains(window_start, window_end)
    incidents = _errors_and_blocks(window_start, window_end)

    top_chains = sorted(chains, key=lambda c: c.score, reverse=True)[:10]

    return {
        "generated_at": time.time(),
        "window_start": window_start,
        "window_end": window_end,
        "capability_nodes": {
            "total": len(nodes),
            "by_type": nodes_by_type,
        },
        "chains": {
            "total": len(chains),
            "by_status": chains_by_status,
            "top": [
                {
                    "id": c.id,
                    "hunt_id": c.hunt_id,
                    "score": c.score,
                    "status": c.status.value,
                }
                for c in top_chains
            ],
        },
        "incidents": incidents,
    }




def _format_digest_markdown(digest: dict) -> str:
    start = datetime.fromtimestamp(digest["window_start"]).isoformat(timespec="seconds")
    end = datetime.fromtimestamp(digest["window_end"]).isoformat(timespec="seconds")
    lines = [f"# Digest attività {start} → {end}", ""]

    cn = digest["capability_nodes"]
    lines.append(f"## CapabilityNode nuovi ({cn['total']})")
    if cn["by_type"]:
        for cap_type, count in sorted(cn["by_type"].items(), key=lambda kv: -kv[1]):
            lines.append(f"- {cap_type}: {count}")
    else:
        lines.append("- nessuno")
    lines.append("")

    ch = digest["chains"]
    lines.append(f"## Chain proposte dal planner ({ch['total']})")
    if ch["by_status"]:
        for status, count in sorted(ch["by_status"].items(), key=lambda kv: -kv[1]):
            lines.append(f"- {status}: {count}")
    else:
        lines.append("- nessuna")
    if ch["top"]:
        lines.append("")
        lines.append("Top catene per score:")
        for c in ch["top"]:
            lines.append(
                f"- [{c['score']:.2f}] hunt={c['hunt_id']} status={c['status']} id={c['id']}"
            )
    lines.append("")

    incidents = digest["incidents"]
    lines.append(f"## Errori / blocchi ({len(incidents)})")
    if incidents:
        for inc in incidents:
            ts = datetime.fromtimestamp(inc["updated_at"]).isoformat(timespec="seconds")
            detail = inc["detail"] or "(nessun messaggio finale registrato)"
            lines.append(
                f"- [{ts}] hunt={inc['hunt_id']} target={inc['target']} "
                f"status={inc['status']}: {detail}"
            )
    else:
        lines.append("- nessuno")

    return "\n".join(lines) + "\n"


def _write_digest_to_disk(digest: dict, output_dir: str) -> tuple[str, str]:
    os.makedirs(output_dir, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%S", time.localtime(digest["generated_at"]))
    json_path = os.path.join(output_dir, f"digest_{stamp}.json")
    md_path = os.path.join(output_dir, f"digest_{stamp}.md")

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(digest, f, indent=2, default=str, ensure_ascii=False)
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(_format_digest_markdown(digest))

    return json_path, md_path



_DIGEST_ID_RE = re.compile(r"^\d{8}T\d{6}$")


def _list_digest_json_files(output_dir: str) -> list[str]:
    if not os.path.isdir(output_dir):
        return []
    names = sorted(
        (n for n in os.listdir(output_dir) if n.startswith("digest_") and n.endswith(".json")),
        reverse=True,
    )
    return [os.path.join(output_dir, n) for n in names]


def _md_path_for(json_path: str) -> str:
    return json_path[: -len(".json")] + ".md"


def _digest_id_from_json_path(json_path: str) -> str:
    base = os.path.basename(json_path)
    return base[len("digest_") : -len(".json")]


def get_latest_digest(config: DigestConfig | None = None) -> dict | None:
    cfg = config or DigestConfig.from_settings()
    files = _list_digest_json_files(cfg.output_dir)
    if not files:
        return None
    json_path = files[0]
    with open(json_path, "r", encoding="utf-8") as f:
        digest = json.load(f)
    return {
        "digest_id": _digest_id_from_json_path(json_path),
        "digest": digest,
        "json_path": json_path,
        "md_path": _md_path_for(json_path),
    }


def list_digest_history(config: DigestConfig | None = None, limit: int = 30) -> list[dict]:
    cfg = config or DigestConfig.from_settings()
    files = _list_digest_json_files(cfg.output_dir)[: max(limit, 0)]
    out: list[dict] = []
    for json_path in files:
        try:
            with open(json_path, "r", encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, json.JSONDecodeError):
            logger.warning("digest: impossibile leggere %s per lo storico, salto", json_path)
            continue
        out.append(
            {
                "digest_id": _digest_id_from_json_path(json_path),
                "generated_at": d.get("generated_at"),
                "window_start": d.get("window_start"),
                "window_end": d.get("window_end"),
                "capability_nodes_total": d.get("capability_nodes", {}).get("total"),
                "chains_total": d.get("chains", {}).get("total"),
                "incidents_total": len(d.get("incidents", [])),
                "json_path": json_path,
                "md_path": _md_path_for(json_path),
            }
        )
    return out


def get_digest_by_id(digest_id: str, config: DigestConfig | None = None) -> dict | None:
    if not _DIGEST_ID_RE.match(digest_id):
        return None
    cfg = config or DigestConfig.from_settings()
    json_path = os.path.join(cfg.output_dir, f"digest_{digest_id}.json")
    if not os.path.isfile(json_path):
        return None
    with open(json_path, "r", encoding="utf-8") as f:
        digest = json.load(f)
    return {
        "digest_id": digest_id,
        "digest": digest,
        "json_path": json_path,
        "md_path": _md_path_for(json_path),
    }




def run_digest_job(
    window_start: float | None = None,
    window_end: float | None = None,
    config: DigestConfig | None = None,
) -> dict:
    
    cfg = config or DigestConfig.from_settings()
    now = time.time()
    end = window_end if window_end is not None else now
    start = window_start if window_start is not None else end - cfg.frequency_hours * 3600

    digest = build_digest(start, end)
    json_path, md_path = _write_digest_to_disk(digest, cfg.output_dir)

    global _last_run_at
    with _scheduler_lock:
        _last_run_at = now

    logger.info(
        "digest: finestra [%.0f, %.0f) -> %d CapabilityNode nuovi, %d Chain "
        "nuove, %d incidenti (errori/stop). Scritto su %s / %s",
        start, end,
        digest["capability_nodes"]["total"],
        digest["chains"]["total"],
        len(digest["incidents"]),
        json_path, md_path,
    )

    emit_event(
        {
            "type": "digest_ready",
            "window_start": start,
            "window_end": end,
            "capability_nodes_total": digest["capability_nodes"]["total"],
            "chains_total": digest["chains"]["total"],
            "incidents_total": len(digest["incidents"]),
            "json_path": json_path,
            "md_path": md_path,
        }
    )

    return {
        "status": "ok",
        "digest_id": _digest_id_from_json_path(json_path),
        "digest": digest,
        "json_path": json_path,
        "md_path": md_path,
    }


_scheduler_lock = threading.Lock()
_last_run_at: float | None = None
_timer: threading.Timer | None = None


def start_digest_scheduler(config: DigestConfig | None = None) -> None:
    global _timer
    if _timer is not None:
        return

    cfg = config or DigestConfig.from_settings()
    interval_seconds = cfg.frequency_hours * 3600

    def _tick() -> None:
        try:
            run_digest_job(config=cfg)
        except Exception:
            logger.exception("digest: esecuzione schedulata fallita")
        finally:
            with _scheduler_lock:
                global _timer
                if _timer is not None:
                    _timer = threading.Timer(interval_seconds, _tick)
                    _timer.daemon = True
                    _timer.start()

    _timer = threading.Timer(interval_seconds, _tick)
    _timer.daemon = True
    _timer.start()
    logger.info("digest: scheduler avviato, intervallo=%.1fh", cfg.frequency_hours)


def stop_digest_scheduler() -> None:
    global _timer
    with _scheduler_lock:
        if _timer is not None:
            _timer.cancel()
            _timer = None
    logger.info("digest: scheduler fermato")
