

from __future__ import annotations

import json
import logging
import sqlite3
import time
from contextlib import contextmanager
from typing import Any, Iterator

try:
    from .config import settings
except ImportError:
    import os

    class _SettingsShim:
        db_path = os.getenv(
            "DB_PATH",
            os.path.join(os.path.dirname(__file__), "storage", "assistant.db"),
        )

    settings = _SettingsShim()

logger = logging.getLogger("hackfred.db")

SCHEMA_VERSION = 8

_BUSY_TIMEOUT_MS = 5000

_db_path_override: str | None = None
_memory_keepers: dict[str, sqlite3.Connection] = {}
_memory_lock = __import__("threading").Lock()


def resolve_db_path(path: str | None = None) -> str:
    import os

    if path:
        return path
    if _db_path_override:
        return _db_path_override
    env_path = os.getenv("HACKFRED_DB_PATH") or os.getenv("DB_PATH")
    return env_path or settings.db_path


def configure_db_path(path: str | None) -> None:
    global _db_path_override
    _db_path_override = path or None


def _is_memory_path(path: str) -> bool:
    return path == ":memory:" or path.startswith("file:") and "mode=memory" in path


def get_connection(db_path: str | None = None) -> sqlite3.Connection:
    import os
    path = resolve_db_path(db_path)
    if path == ":memory:":
        path = f"file:hackfred-mem-{id(db_path) if db_path else 'default'}?mode=memory&cache=shared"
    uri = path.startswith("file:")
    if not uri:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    conn = sqlite3.connect(
        path, timeout=_BUSY_TIMEOUT_MS / 1000.0, check_same_thread=False, uri=uri
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
    conn.execute("PRAGMA foreign_keys=ON")
    if uri and "mode=memory" in path:
        with _memory_lock:
            if path not in _memory_keepers:
                _memory_keepers[path] = sqlite3.connect(
                    path, uri=True, check_same_thread=False
                )
                _memory_keepers[path].execute("PRAGMA journal_mode=WAL")
    return conn


@contextmanager
def db_connection(
    db_path: str | None = None, *, foreign_keys: bool = True
) -> Iterator[sqlite3.Connection]:
    conn = get_connection(db_path)
    try:
        if not foreign_keys:
            conn.execute("PRAGMA foreign_keys=OFF")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()



_MIGRATION_001 = [
    """CREATE TABLE IF NOT EXISTS schema_migrations (
        version     INTEGER PRIMARY KEY,
        name        TEXT NOT NULL,
        applied_at  REAL NOT NULL
    )""",

    """CREATE TABLE IF NOT EXISTS kv (
        key         TEXT PRIMARY KEY,
        value       TEXT NOT NULL,
        updated_at  REAL NOT NULL
    )""",

    """CREATE TABLE IF NOT EXISTS hunts (
        id                      TEXT PRIMARY KEY,
        origin                  TEXT NOT NULL,
        origin_ref              TEXT NOT NULL,
        target                  TEXT NOT NULL,
        status                  TEXT NOT NULL,
        iteration               INTEGER NOT NULL DEFAULT 0,
        pending_operation_ids_json TEXT NOT NULL DEFAULT '[]',
        pending_batch_json      TEXT,
        pending_test_batch_json TEXT,
        pending_access_matrix_json TEXT,
        last_checkpoint_id      TEXT,
        status_before_resume    TEXT,
        tool_usage_json         TEXT NOT NULL DEFAULT '{}',
        attached_file_ids_json  TEXT NOT NULL DEFAULT '[]',
        seeded_file_ids_json    TEXT NOT NULL DEFAULT '[]',
        created_at              REAL NOT NULL,
        updated_at              REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_hunts_status ON hunts(status)",

    """CREATE TABLE IF NOT EXISTS hunt_checkpoints (
        id          TEXT PRIMARY KEY,
        hunt_id     TEXT NOT NULL REFERENCES hunts(id) ON DELETE CASCADE,
        iteration   INTEGER NOT NULL,
        summary     TEXT NOT NULL,
        created_at  REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_hunt_checkpoints_hunt ON hunt_checkpoints(hunt_id)",

    """CREATE TABLE IF NOT EXISTS hunt_messages (
        hunt_id       TEXT NOT NULL REFERENCES hunts(id) ON DELETE CASCADE,
        seq           INTEGER NOT NULL,
        role          TEXT NOT NULL,
        content       TEXT NOT NULL,
        name          TEXT,
        tool_call_id  TEXT,
        tool_calls_json TEXT,
        ts            REAL NOT NULL,
        PRIMARY KEY (hunt_id, seq)
    )""",

    """CREATE TABLE IF NOT EXISTS messages (
        seq           INTEGER PRIMARY KEY,
        role          TEXT NOT NULL,
        content       TEXT NOT NULL,
        name          TEXT,
        tool_call_id  TEXT,
        tool_calls_json TEXT,
        ts            REAL NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS analyze_messages (
        seq           INTEGER PRIMARY KEY,
        role          TEXT NOT NULL,
        content       TEXT NOT NULL,
        name          TEXT,
        tool_call_id  TEXT,
        tool_calls_json TEXT,
        ts            REAL NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS hunt_console_messages (
        seq           INTEGER PRIMARY KEY,
        role          TEXT NOT NULL,
        content       TEXT NOT NULL,
        name          TEXT,
        tool_call_id  TEXT,
        tool_calls_json TEXT,
        ts            REAL NOT NULL
    )""",

    """CREATE TABLE IF NOT EXISTS operations (
        id            TEXT PRIMARY KEY,
        tool_name     TEXT NOT NULL,
        category      TEXT NOT NULL,
        args_json     TEXT NOT NULL,
        description   TEXT NOT NULL,
        status        TEXT NOT NULL,
        created_at    REAL NOT NULL,
        updated_at    REAL NOT NULL,
        result_json   TEXT,
        tool_call_id  TEXT,
        hunt_id       TEXT REFERENCES hunts(id) ON DELETE SET NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_operations_status ON operations(status)",
    "CREATE INDEX IF NOT EXISTS idx_operations_hunt ON operations(hunt_id)",

    """CREATE TABLE IF NOT EXISTS capability_nodes (
        id                 TEXT PRIMARY KEY,
        hunt_id            TEXT NOT NULL REFERENCES hunts(id) ON DELETE CASCADE,
        capability_type    TEXT NOT NULL,
        target             TEXT NOT NULL,
        target_canonical   TEXT NOT NULL,
        params_json        TEXT NOT NULL DEFAULT '{}',
        evidence           TEXT NOT NULL DEFAULT '',
        confidence         INTEGER NOT NULL DEFAULT 3 CHECK (confidence BETWEEN 1 AND 5),
        observed_at        REAL NOT NULL,
        source             TEXT NOT NULL DEFAULT 'manual',
        status             TEXT NOT NULL DEFAULT 'open'
    )""",
    "CREATE INDEX IF NOT EXISTS idx_cap_nodes_hunt ON capability_nodes(hunt_id)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_cap_nodes_dedup ON capability_nodes(hunt_id, target_canonical, capability_type)",
    """CREATE TABLE IF NOT EXISTS capability_edges (
        id               TEXT PRIMARY KEY,
        hunt_id          TEXT NOT NULL REFERENCES hunts(id) ON DELETE CASCADE,
        source_node_id   TEXT NOT NULL REFERENCES capability_nodes(id) ON DELETE CASCADE,
        target_node_id   TEXT NOT NULL REFERENCES capability_nodes(id) ON DELETE CASCADE,
        technique_id     TEXT NOT NULL,
        created_at       REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_cap_edges_hunt ON capability_edges(hunt_id)",
    "CREATE INDEX IF NOT EXISTS idx_cap_edges_source ON capability_edges(source_node_id)",
    "CREATE INDEX IF NOT EXISTS idx_cap_edges_target ON capability_edges(target_node_id)",

    """CREATE TABLE IF NOT EXISTS chains (
        id                TEXT PRIMARY KEY,
        hunt_id           TEXT NOT NULL REFERENCES hunts(id) ON DELETE CASCADE,
        nodes_json        TEXT NOT NULL,
        edges_json        TEXT NOT NULL,
        technique_ids_json TEXT NOT NULL DEFAULT '[]',
        score             REAL NOT NULL,
        score_detail_json TEXT NOT NULL DEFAULT '{}',
        status            TEXT NOT NULL DEFAULT 'proposed',
        budget_json       TEXT,
        failure_reason    TEXT,
        created_at        REAL NOT NULL,
        updated_at        REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_chains_hunt ON chains(hunt_id)",
    "CREATE INDEX IF NOT EXISTS idx_chains_status ON chains(status)",

    """CREATE TABLE IF NOT EXISTS chain_execution_queue (
        position    INTEGER PRIMARY KEY,
        chain_id    TEXT NOT NULL UNIQUE REFERENCES chains(id) ON DELETE CASCADE,
        queued_at   REAL NOT NULL
    )""",

    """CREATE TABLE IF NOT EXISTS chain_batches (
        id                    TEXT PRIMARY KEY,
        chain_ids_json        TEXT NOT NULL,
        status                TEXT NOT NULL DEFAULT 'proposed',
        aggregate_budget_json TEXT,
        created_at            REAL NOT NULL,
        updated_at            REAL NOT NULL
    )""",

    """CREATE TABLE IF NOT EXISTS technique_drafts (
        id          TEXT PRIMARY KEY,
        status      TEXT,
        payload_json TEXT NOT NULL,
        created_at  REAL NOT NULL,
        updated_at  REAL NOT NULL
    )""",

    """CREATE TABLE IF NOT EXISTS test_batch_candidates (
        id               TEXT PRIMARY KEY,
        hunt_id          TEXT NOT NULL REFERENCES hunts(id) ON DELETE CASCADE,
        target           TEXT NOT NULL,
        tool_name        TEXT NOT NULL,
        args_json        TEXT NOT NULL,
        rationale        TEXT NOT NULL,
        status           TEXT NOT NULL DEFAULT 'proposed',
        operation_id     TEXT REFERENCES operations(id) ON DELETE SET NULL,
        result_preview_json TEXT,
        created_at       REAL NOT NULL,
        updated_at       REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_test_batch_candidates_hunt ON test_batch_candidates(hunt_id)",
    "CREATE INDEX IF NOT EXISTS idx_test_batch_candidates_status ON test_batch_candidates(status)",

    """CREATE TABLE IF NOT EXISTS replay_log (
        id          TEXT PRIMARY KEY,
        chain_id    TEXT NOT NULL REFERENCES chains(id) ON DELETE CASCADE,
        payload_json TEXT NOT NULL,
        created_at  REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_replay_log_chain ON replay_log(chain_id)",

    """CREATE TABLE IF NOT EXISTS technique_stats (
        technique_id   TEXT PRIMARY KEY,
        success_count  INTEGER NOT NULL DEFAULT 0,
        failure_count  INTEGER NOT NULL DEFAULT 0,
        payload_json   TEXT,
        updated_at     REAL NOT NULL
    )""",

    """CREATE TABLE IF NOT EXISTS oob_callbacks (
        token        TEXT PRIMARY KEY,
        chain_id     TEXT,
        edge_id      TEXT,
        payload_json TEXT NOT NULL,
        created_at   REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_oob_callbacks_chain ON oob_callbacks(chain_id)",

    """CREATE TABLE IF NOT EXISTS evidence_bundles (
        id          TEXT PRIMARY KEY,
        chain_id    TEXT NOT NULL UNIQUE REFERENCES chains(id) ON DELETE CASCADE,
        payload_json TEXT NOT NULL,
        created_at  REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_evidence_bundles_chain ON evidence_bundles(chain_id)",

    """CREATE TABLE IF NOT EXISTS sitemap (
        dedup_key   TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL,
        created_at  REAL NOT NULL
    )""",

    """CREATE TABLE IF NOT EXISTS scope_targets (
        id          TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL,
        created_at  REAL NOT NULL
    )""",

    """CREATE TABLE IF NOT EXISTS files (
        id               TEXT PRIMARY KEY,
        kind             TEXT,
        filename         TEXT,
        analysis_summary TEXT,
        analysis_signals_json TEXT,
        payload_json     TEXT NOT NULL,
        created_at       REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_files_kind ON files(kind)",

    """CREATE TABLE IF NOT EXISTS raw_captures (
        id            TEXT PRIMARY KEY,
        capture_hash  TEXT NOT NULL UNIQUE,
        retry_count   INTEGER NOT NULL DEFAULT 0,
        payload_json  TEXT NOT NULL,
        created_at    REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_raw_captures_hash ON raw_captures(capture_hash)",

    # --- Identità note (store.known_identities, dict di dict liberi) ---
    """CREATE TABLE IF NOT EXISTS known_identities (
        id          TEXT PRIMARY KEY,
        name        TEXT,
        headers_json TEXT,
        cookies_json TEXT,
        notes       TEXT,
        payload_json TEXT NOT NULL,
        created_at  REAL NOT NULL
    )""",
]


_MIGRATION_002 = [
    "CREATE INDEX IF NOT EXISTS idx_cap_nodes_hunt_status "
    "ON capability_nodes(hunt_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_cap_nodes_target_canonical "
    "ON capability_nodes(target_canonical)",
    "CREATE INDEX IF NOT EXISTS idx_chains_hunt_status "
    "ON chains(hunt_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_replay_log_chain "
    "ON replay_log(chain_id)",

    "ALTER TABLE raw_captures ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'",
    "ALTER TABLE replay_log ADD COLUMN hop_index INTEGER NOT NULL DEFAULT 0",
    "CREATE INDEX IF NOT EXISTS idx_replay_log_chain_hop "
    "ON replay_log(chain_id, hop_index)",

    """CREATE TABLE IF NOT EXISTS event_log (
        id            TEXT PRIMARY KEY,
        ts            REAL NOT NULL,
        event_type    TEXT NOT NULL,
        hunt_id       TEXT,
        chain_id      TEXT,
        operation_id  TEXT,
        candidate_id  TEXT,
        role          TEXT,
        payload_json  TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_event_log_ts ON event_log(ts)",
]


_MIGRATION_003 = [
    "PRAGMA foreign_keys=OFF",
    """CREATE TABLE capability_nodes_v3 (
        id                 TEXT PRIMARY KEY,
        hunt_id            TEXT NOT NULL REFERENCES hunts(id) ON DELETE CASCADE,
        capability_type    TEXT NOT NULL,
        target             TEXT NOT NULL,
        target_canonical   TEXT NOT NULL,
        params_json        TEXT NOT NULL DEFAULT '{}',
        evidence           TEXT NOT NULL DEFAULT '',
        confidence         INTEGER NOT NULL DEFAULT 3 CHECK (confidence BETWEEN 1 AND 5),
        observed_at        REAL NOT NULL,
        source             TEXT NOT NULL DEFAULT 'manual',
        status             TEXT NOT NULL DEFAULT 'open'
                           CHECK (status IN ('open', 'testing', 'confirmed', 'dead_end'))
    )""",
    """INSERT INTO capability_nodes_v3
       (id, hunt_id, capability_type, target, target_canonical, params_json,
        evidence, confidence, observed_at, source, status)
       SELECT id, hunt_id, capability_type, target, target_canonical, params_json,
              evidence, confidence, observed_at, source, status
       FROM capability_nodes""",
    "DROP TABLE capability_nodes",
    "ALTER TABLE capability_nodes_v3 RENAME TO capability_nodes",
    "CREATE INDEX IF NOT EXISTS idx_cap_nodes_hunt ON capability_nodes(hunt_id)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_cap_nodes_dedup "
    "ON capability_nodes(hunt_id, target_canonical, capability_type)",
    "CREATE INDEX IF NOT EXISTS idx_cap_nodes_hunt_status "
    "ON capability_nodes(hunt_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_cap_nodes_target_canonical "
    "ON capability_nodes(target_canonical)",
    "PRAGMA foreign_keys=ON",
]


_MIGRATION_004 = [
    """CREATE TABLE IF NOT EXISTS technique_attempts (
        id           TEXT PRIMARY KEY,
        hunt_id      TEXT NOT NULL,
        chain_id     TEXT NOT NULL,
        node_id      TEXT,
        node_key     TEXT,
        technique_id TEXT NOT NULL,
        hop_index    INTEGER NOT NULL DEFAULT 0,
        outcome      TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at   REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_technique_attempts_node "
    "ON technique_attempts(hunt_id, node_id, technique_id)",
    "CREATE INDEX IF NOT EXISTS idx_technique_attempts_state "
    "ON technique_attempts(hunt_id, node_key, technique_id)",
    "CREATE INDEX IF NOT EXISTS idx_technique_attempts_created "
    "ON technique_attempts(created_at)",

    """CREATE TABLE IF NOT EXISTS technique_stack_stats (
        stats_key     TEXT PRIMARY KEY,
        technique_id  TEXT NOT NULL,
        stack         TEXT NOT NULL,
        success_count INTEGER NOT NULL DEFAULT 0,
        failure_count INTEGER NOT NULL DEFAULT 0,
        payload_json  TEXT NOT NULL,
        updated_at    REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_technique_stack_stats_stack "
    "ON technique_stack_stats(stack)",
    "CREATE INDEX IF NOT EXISTS idx_technique_stack_stats_technique "
    "ON technique_stack_stats(technique_id)",

    """CREATE TABLE IF NOT EXISTS operator_feedback (
        id           TEXT PRIMARY KEY,
        hunt_id      TEXT,
        kind         TEXT NOT NULL,
        ref_id       TEXT NOT NULL,
        decision     TEXT NOT NULL,
        reason       TEXT,
        payload_json TEXT NOT NULL,
        created_at   REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_operator_feedback_hunt "
    "ON operator_feedback(hunt_id)",
    "CREATE INDEX IF NOT EXISTS idx_operator_feedback_kind "
    "ON operator_feedback(kind, decision)",
    "CREATE INDEX IF NOT EXISTS idx_operator_feedback_ref "
    "ON operator_feedback(kind, ref_id)",
]


_MIGRATION_005 = [
    "ALTER TABLE test_batch_candidates ADD COLUMN subject_node_id TEXT",
]

_MIGRATION_006 = [
    """CREATE TABLE IF NOT EXISTS mass_analysis_runs (
        id              TEXT PRIMARY KEY,
        directory       TEXT NOT NULL,
        status          TEXT NOT NULL,
        current_index   INTEGER NOT NULL DEFAULT 0,
        total_files     INTEGER NOT NULL DEFAULT 0,
        processed_files_json TEXT NOT NULL DEFAULT '[]',
        nodes_created   INTEGER NOT NULL DEFAULT 0,
        created_at      REAL NOT NULL,
        updated_at      REAL NOT NULL,
        error_message   TEXT,
        recursive       INTEGER NOT NULL DEFAULT 0,
        file_types_json TEXT NOT NULL DEFAULT '[]',
        hunt_id         TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS idx_mass_analysis_runs_status ON mass_analysis_runs(status)",
]

_MIGRATION_007 = [
    "ALTER TABLE mass_analysis_runs ADD COLUMN files_json TEXT NOT NULL DEFAULT '[]'",
]

_MIGRATION_008 = [
    "ALTER TABLE mass_analysis_runs ADD COLUMN file_results_json TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE mass_analysis_runs ADD COLUMN final_report TEXT",
    "ALTER TABLE mass_analysis_runs ADD COLUMN final_report_generated_at REAL",
    "ALTER TABLE mass_analysis_runs ADD COLUMN final_report_partial INTEGER NOT NULL DEFAULT 0",
]

MIGRATIONS: list[tuple[int, str, list[str]]] = [
    (1, "initial_schema_full_store_entities", _MIGRATION_001),
    (2, "read_path_indexes_and_projection_columns", _MIGRATION_002),
    (3, "capability_nodes_status_check", _MIGRATION_003),
    (4, "attempts_stack_priors_operator_feedback", _MIGRATION_004),
    (5, "test_batch_candidate_subject_node", _MIGRATION_005),
    (6, "mass_analysis_runs", _MIGRATION_006),
    (7, "mass_analysis_runs_files", _MIGRATION_007),
    (8, "mass_analysis_runs_results_report", _MIGRATION_008),
]


def _current_version(conn: sqlite3.Connection) -> int:
    try:
        row = conn.execute(
            "SELECT MAX(version) AS v FROM schema_migrations"
        ).fetchone()
    except sqlite3.OperationalError:
        return 0
    return int(row["v"]) if row and row["v"] is not None else 0


def init_db(db_path: str | None = None) -> int:
    conn = get_connection(db_path)
    try:
        current = _current_version(conn)
        for version, name, statements in MIGRATIONS:
            if version <= current:
                continue
            with conn:
                for stmt in statements:
                    conn.execute(stmt)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) "
                    "VALUES (?, ?, ?)",
                    (version, name, time.time()),
                )
            logger.info("db: migrazione %d (%s) applicata", version, name)
        final = _current_version(conn)
        if final > SCHEMA_VERSION:
            raise RuntimeError(
                f"db: schema su disco (v{final}) più recente di questo codice "
                f"(v{SCHEMA_VERSION}): aggiornare il backend prima di procedere"
            )
        return final
    finally:
        conn.close()



def to_json(value: Any) -> str | None:
    if value is None:
        return None
    return json.dumps(value, default=str, ensure_ascii=False)


def from_json(raw: str | None) -> Any:
    if raw is None:
        return None
    return json.loads(raw)
