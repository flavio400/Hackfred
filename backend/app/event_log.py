from __future__ import annotations

import json
import logging
import time
import uuid
from threading import Lock
from typing import Any, Optional

from . import db as _db

logger = logging.getLogger("hackfred.event_log")

_lock = Lock()


def _correlation_ids(payload: dict[str, Any]) -> dict[str, Optional[str]]:
    return {
        "hunt_id": payload.get("hunt_id"),
        "chain_id": payload.get("chain_id"),
        "operation_id": payload.get("operation_id") or (
            payload.get("operation", {}).get("id")
            if isinstance(payload.get("operation"), dict)
            else None
        ),
        "candidate_id": payload.get("candidate_id"),
        "role": payload.get("role"),
    }


def _event_type(payload: dict[str, Any]) -> str:
    return payload.get("type") or payload.get("kind") or "unknown"


def _entry_from_row(row: Any) -> dict:
    payload = _db.from_json(row["payload_json"]) or {}
    return {
        "id": row["id"],
        "ts": row["ts"],
        "event_type": row["event_type"],
        "hunt_id": row["hunt_id"],
        "chain_id": row["chain_id"],
        "operation_id": row["operation_id"],
        "candidate_id": row["candidate_id"],
        "role": row["role"],
        "payload": payload,
    }


def record_event(payload: dict[str, Any]) -> dict:
    entry = {
        "id": f"evt_{uuid.uuid4().hex[:12]}",
        "ts": time.time(),
        "event_type": _event_type(payload),
        **_correlation_ids(payload),
        "payload": payload,
    }
    with _lock:
        try:
            with _db.db_connection() as conn:
                conn.execute(
                    "INSERT INTO event_log "
                    "(id, ts, event_type, hunt_id, chain_id, operation_id, "
                    " candidate_id, role, payload_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        entry["id"],
                        entry["ts"],
                        entry["event_type"],
                        entry["hunt_id"],
                        entry["chain_id"],
                        entry["operation_id"],
                        entry["candidate_id"],
                        entry["role"],
                        _db.to_json(payload),
                    ),
                )
        except Exception:  # noqa: BLE001
            logger.exception(
                "event_log: scrittura su SQLite fallita, evento non persistito"
            )
    return entry


def list_events(
    hunt_id: Optional[str] = None,
    chain_id: Optional[str] = None,
    type_prefix: Optional[str] = None,
    role: Optional[str] = None,
    since_ts: Optional[float] = None,
    until_ts: Optional[float] = None,
    limit: int = 500,
    source: str = "auto",
    offset: int = 0,
) -> list[dict]:
    where: list[str] = []
    params: list[Any] = []
    if hunt_id is not None:
        where.append("hunt_id = ?")
        params.append(hunt_id)
    if chain_id is not None:
        where.append("chain_id = ?")
        params.append(chain_id)
    if role is not None:
        where.append("role = ?")
        params.append(role)
    if type_prefix is not None:
        where.append("substr(event_type, 1, length(?)) = ?")
        params.extend([type_prefix, type_prefix])
    if since_ts is not None:
        where.append("ts >= ?")
        params.append(since_ts)
    if until_ts is not None:
        where.append("ts <= ?")
        params.append(until_ts)

    sql = "SELECT * FROM event_log"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY ts DESC, rowid DESC LIMIT ? OFFSET ?"
    params.extend([max(1, int(limit)), max(0, int(offset))])
    try:
        conn = _db.get_connection()
        try:
            rows = conn.execute(sql, tuple(params)).fetchall()
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        logger.exception("event_log: lettura da SQLite fallita")
        return []
    return [_entry_from_row(row) for row in rows]


def clear_memory_buffer() -> None:
    return None
