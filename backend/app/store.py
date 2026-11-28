

from __future__ import annotations

import contextvars
import logging
import threading
import uuid
from typing import TYPE_CHECKING, Callable, Optional
from urllib.parse import urlparse

from .canonical import (
    canonical_target,
    capability_state_key,
    extract_host_from_target,
)
from .config import settings
from . import db as _db
from . import db_mapping as _mapping
from .models import (
    CapabilityEdge,
    CapabilityNode,
    CapabilityStatus,
    CapabilityType,
    Chain,
    ChainBatch,
    ChainBatchStatus,
    ChainBudget,
    ChainStatus,
    ChatMessage,
    CoverageScore,
    EvidenceBundle,
    HuntCheckpoint,
    HuntRun,
    HuntStatus,
    MassAnalysisRun,
    MassAnalysisStatus,
    HopVerificationOutcome,
    Operation,
    OperationStatus,
    OperatorFeedback,
    OutOfBandCallback,
    RawCapture,
    ReplayLogEntry,
    ScopeTarget,
    SiteAsset,
    TechniqueAttempt,
    TechniqueDraft,
    TechniqueDraftSource,
    TechniqueDraftStatus,
    TechniqueStackStats,
    TechniqueStats,
    TestBatchCandidate,
    UploadedFile,
)

if TYPE_CHECKING:
    from .applicability_engine import ApplicabilityResult

logger = logging.getLogger(__name__)



def _host_for_chain(chain: Chain) -> Optional[str]:
    if not chain.nodes:
        return None
    return extract_host_from_target(chain.root_node.target)


_CROSS_HUNT_MEMORY_TABLES: tuple[str, ...] = (
    "technique_stats",
    "technique_attempts",
    "technique_stack_stats",
)

_PROJECT_MEMORY_TABLES: tuple[str, ...] = (
    "kv",
    "hunts",
    "hunt_checkpoints",
    "hunt_messages",
    "messages",
    "analyze_messages",
    "hunt_console_messages",
    "operations",
    "capability_nodes",
    "capability_edges",
    "chains",
    "chain_execution_queue",
    "chain_batches",
    "technique_drafts",
    "test_batch_candidates",
    "replay_log",
    "oob_callbacks",
    "evidence_bundles",
    "sitemap",
    "scope_targets",
    "files",
    "raw_captures",
    "known_identities",
    "event_log",
    "operator_feedback",
    "mass_analysis_runs",
)


class Store:
    def __init__(self, db_path: Optional[str] = None) -> None:
        self._lock = threading.RLock()
        self._db_path = _db.resolve_db_path(db_path)
        self._node_applicability_cache: dict[str, list["ApplicabilityResult"]] = {}
        self._coverage_proposal_cache: dict[str, dict] = {}
        self._analysis_memos: dict[str, dict[str, dict]] = {}
        self._payload_memos: dict[str, dict] = {}
        self._capability_node_sink_lock = threading.Lock()
        self._capability_node_sink: Optional["Callable[[str], None]"] = None
        self._active_chain_executions: dict[str, float] = {}
        self._active_chain_executions_lock = threading.Lock()
        self._active_chain_hosts: dict[str, str] = {}
        self._chain_proposed_sink_lock = threading.Lock()
        self._chain_proposed_sink: Optional["Callable[[Chain], None]"] = None
        self.parsed_requests: dict[str, list[dict]] = {}
        self.parsed_js_chunks: dict[str, list] = {}



        self._hunt_locks_lock = threading.Lock()
        self._hunt_locks: dict[str, threading.Lock] = {}

        self._rate_lock = threading.Lock()
        self._rate_buckets: dict[str, list[float]] = {}


        # --- Identità/sessioni note (Matrix Tester, propose_access_matrix) ---
        # {"id","name","headers","cookies","notes","created_at"}. Porta

        self.identity_injection_disabled_hunts: set[str] = set()

        self.pending_access_matrices: dict[str, dict] = {}

        self._subscribers: list = []
        self._turn_intent_var: contextvars.ContextVar[str] = contextvars.ContextVar(
            "current_turn_intent", default="analysis_only"
        )
        self.ever_active_intent: bool = False

        from . import db_migrate as _db_migrate

        try:
            _db_migrate.migrate_if_needed(self._db_path)
        except Exception:
            logger.exception("store: migrazione snapshot JSON -> SQLite fallita")
            raise
        _db.init_db(self._db_path)
        self._canonicalize_capability_nodes_once()

    @property
    def current_turn_intent(self) -> str:
        return self._turn_intent_var.get()

    @current_turn_intent.setter
    def current_turn_intent(self, value: str) -> None:
        self._turn_intent_var.set(value)

    def reset_turn_intent(self) -> None:
        self._turn_intent_var.set("analysis_only")

    def _write_conn(self):
        return _db.db_connection(self._db_path, foreign_keys=False)

    def _sql_rows(self, sql: str, params: tuple = ()) -> list:
        with _db.db_connection(self._db_path, foreign_keys=False) as conn:
            return conn.execute(sql, params).fetchall()

    def _sql_one(self, sql: str, params: tuple = ()):
        with _db.db_connection(self._db_path, foreign_keys=False) as conn:
            return conn.execute(sql, params).fetchone()

    @staticmethod
    def _clean_row(row: dict) -> dict:
        return {k: v for k, v in row.items() if not k.startswith("_")}

    def _insert_row(self, conn, table: str, row: dict) -> None:
        clean = self._clean_row(row)
        columns = ", ".join(clean.keys())
        placeholders = ", ".join("?" for _ in clean)
        conn.execute(
            f"INSERT INTO {table} ({columns}) VALUES ({placeholders})",
            tuple(clean.values()),
        )

    def _upsert_row(self, conn, table: str, row: dict, pk: str) -> None:
        clean = self._clean_row(row)
        columns = list(clean.keys())
        placeholders = ", ".join("?" for _ in columns)
        updates = ", ".join(f"{c}=excluded.{c}" for c in columns if c != pk)
        sql = (
            f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({placeholders}) "
            f"ON CONFLICT({pk}) DO UPDATE SET {updates}"
        )
        conn.execute(sql, tuple(clean.values()))

    def _delete_row(self, table: str, where: str, params: tuple) -> int:
        with self._write_conn() as conn:
            cur = conn.execute(f"DELETE FROM {table} WHERE {where}", params)
            return cur.rowcount

    def _next_seq(self, conn, table: str, where: str = "", params: tuple = ()) -> int:
        clause = f" WHERE {where}" if where else ""
        row = conn.execute(
            f"SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM {table}{clause}",
            params,
        ).fetchone()
        return int(row["next"])

    @staticmethod
    def _identity_row(ident: dict) -> dict:
        return {
            "id": ident.get("id", ""),
            "name": ident.get("name"),
            "headers_json": _db.to_json(ident.get("headers") or {}),
            "cookies_json": _db.to_json(ident.get("cookies") or {}),
            "notes": ident.get("notes"),
            "payload_json": _db.to_json(ident),
            "created_at": float(ident.get("created_at") or 0.0),
        }

    def _insert_chat_message(self, table: str, msg: ChatMessage) -> None:
        row = _mapping.chat_message_to_row(msg, table)
        with self._write_conn() as conn:
            row["seq"] = self._next_seq(conn, table)
            self._insert_row(conn, table, row)

    def _insert_hunt_message(self, hunt_id: str, msg: ChatMessage) -> None:
        row = _mapping.hunt_message_to_row(msg, hunt_id, 0)
        with self._write_conn() as conn:
            row["seq"] = self._next_seq(
                conn, "hunt_messages", "hunt_id = ?", (hunt_id,)
            )
            self._insert_row(conn, "hunt_messages", row)

    def replace_hunt_messages(self, hunt_id: str, messages: list[ChatMessage]) -> None:
        with self._write_conn() as conn:
            conn.execute("DELETE FROM hunt_messages WHERE hunt_id = ?", (hunt_id,))
            for seq, msg in enumerate(messages):
                row = _mapping.hunt_message_to_row(msg, hunt_id, seq)
                self._insert_row(conn, "hunt_messages", row)

    def _canonicalize_capability_nodes_once(self) -> None:
        try:
            rows = self._sql_rows("SELECT * FROM capability_nodes ORDER BY rowid ASC")
            groups: dict[tuple[str, str, str], list] = {}
            for row in rows:
                key = (row["hunt_id"], row["target_canonical"], row["capability_type"])
                groups.setdefault(key, []).append(row)
            changed = 0
            merged_away = 0
            with self._write_conn() as conn:
                for (_hunt_id, canon, _cap_type), group in groups.items():
                    if len(group) == 1:
                        continue
                    loaded = [_mapping.capability_node_from_row(r) for r in group]
                    winner = self._pick_capability_winner(loaded)
                    evidences: list[str] = []
                    for node in sorted(loaded, key=lambda n: n.observed_at):
                        ev = (node.evidence or "").strip()
                        if ev and ev not in evidences:
                            evidences.append(ev)
                    merged_evidence = (
                        "\n---\n".join(evidences) if evidences else winner.evidence
                    )
                    conn.execute(
                        "UPDATE capability_nodes SET evidence = ? WHERE id = ?",
                        (merged_evidence, winner.id),
                    )
                    for node in loaded:
                        if node.id == winner.id:
                            continue
                        conn.execute(
                            "DELETE FROM capability_nodes WHERE id = ?", (node.id,)
                        )
                        self._node_applicability_cache.pop(node.id, None)
                        self._coverage_proposal_cache.pop(node.id, None)
                        merged_away += 1
                    changed += 1
            if changed or merged_away:
                logger.warning(
                    "migrazione canonizzazione target (one-shot): %d target normalizzati, "
                    "%d nodi duplicati fusi (vince confidence più alta, evidence "
                    "concatenate)",
                    changed, merged_away,
                )
                self._analysis_memos.clear()
                self._payload_memos.clear()
        except Exception:  # noqa: BLE001
            logger.exception(
                "migrazione canonizzazione target fallita (non bloccante): "
                "verrà ritentata al prossimo avvio"
            )

    @staticmethod
    def _pick_capability_winner(nodes: list[CapabilityNode]) -> CapabilityNode:
        if not nodes:
            raise ValueError("_pick_capability_winner: lista vuota")
        best_conf = max(n.confidence for n in nodes)
        same_conf = [n for n in nodes if n.confidence == best_conf]
        return min(same_conf, key=lambda n: n.observed_at)

    def _invalidate_node_caches(self, node_id: str) -> None:
        self._node_applicability_cache.pop(node_id, None)
        self._coverage_proposal_cache.pop(node_id, None)
        self._analysis_memos.clear()
        self._payload_memos.clear()

    def _merge_capability_node(self, candidate: CapabilityNode) -> CapabilityNode:
        rows = self._sql_rows(
            "SELECT * FROM capability_nodes WHERE hunt_id = ? "
            "AND target_canonical = ? AND capability_type = ? ORDER BY rowid ASC",
            (
                candidate.hunt_id,
                canonical_target(candidate.target),
                candidate.capability_type.value,
            ),
        )
        nodes = [_mapping.capability_node_from_row(r) for r in rows]
        if not any(n.id == candidate.id for n in nodes):
            nodes.append(candidate)
        winner = self._pick_capability_winner(nodes)
        evidences: list[str] = []
        for node in sorted(nodes, key=lambda n: n.observed_at):
            ev = (node.evidence or "").strip()
            if ev and ev not in evidences:
                evidences.append(ev)
        winner.evidence = "\n---\n".join(evidences) if evidences else winner.evidence
        with self._write_conn() as conn:
            for node in nodes:
                if node.id != winner.id:
                    conn.execute(
                        "DELETE FROM capability_nodes WHERE id = ?", (node.id,)
                    )
                    self._node_applicability_cache.pop(node.id, None)
                    self._coverage_proposal_cache.pop(node.id, None)
            self._upsert_row(
                conn, "capability_nodes", _mapping.capability_node_to_row(winner), "id"
            )
        self._analysis_memos.clear()
        self._payload_memos.clear()
        return winner

    @staticmethod
    def _messages_as_openai(messages: list[ChatMessage]) -> list[dict]:
        out = []
        for m in messages:
            entry: dict = {"role": m.role, "content": m.content}
            if m.name:
                entry["name"] = m.name
            if m.tool_call_id:
                entry["tool_call_id"] = m.tool_call_id
            if m.tool_calls:
                entry["tool_calls"] = m.tool_calls
            out.append(entry)
        return out

    def add_message(self, msg: ChatMessage) -> None:
        with self._lock:
            self._insert_chat_message("messages", msg)

    def history_as_openai(self) -> list[dict]:
        rows = self._sql_rows("SELECT * FROM messages ORDER BY seq ASC")
        return self._messages_as_openai(
            [_mapping.chat_message_from_row(row) for row in rows]
        )

    def list_messages(self) -> list[ChatMessage]:
        rows = self._sql_rows("SELECT * FROM messages ORDER BY seq ASC")
        return [_mapping.chat_message_from_row(row) for row in rows]

    def add_analyze_message(self, msg: ChatMessage) -> None:
        with self._lock:
            self._insert_chat_message("analyze_messages", msg)

    def analyze_history_as_openai(self) -> list[dict]:
        rows = self._sql_rows("SELECT * FROM analyze_messages ORDER BY seq ASC")
        return self._messages_as_openai(
            [_mapping.chat_message_from_row(row) for row in rows]
        )

    def list_analyze_messages(self) -> list[ChatMessage]:
        rows = self._sql_rows("SELECT * FROM analyze_messages ORDER BY seq ASC")
        return [_mapping.chat_message_from_row(row) for row in rows]

    def add_hunt_console_message(self, msg: ChatMessage) -> None:
        with self._lock:
            self._insert_chat_message("hunt_console_messages", msg)

    def hunt_console_history_as_openai(self) -> list[dict]:
        rows = self._sql_rows("SELECT * FROM hunt_console_messages ORDER BY seq ASC")
        return self._messages_as_openai(
            [_mapping.chat_message_from_row(row) for row in rows]
        )

    def list_hunt_console_messages(self) -> list[ChatMessage]:
        rows = self._sql_rows("SELECT * FROM hunt_console_messages ORDER BY seq ASC")
        return [_mapping.chat_message_from_row(row) for row in rows]

    def reset_chat_histories(self) -> None:
        with self._lock, self._write_conn() as conn:
            for table in (
                "messages",
                "analyze_messages",
                "hunt_console_messages",
                "hunt_messages",
            ):
                conn.execute(f"DELETE FROM {table}")

    def reset_project_memory(self) -> dict:
        result = self._delete_memory_tables(
            keep=_CROSS_HUNT_MEMORY_TABLES, vacuum=True
        )
        result["cross_hunt_preserved"] = list(_CROSS_HUNT_MEMORY_TABLES)
        return result

    def reset_all_memory(self) -> dict:
        result = self._delete_memory_tables(keep=(), vacuum=True)
        result["cross_hunt_preserved"] = []
        return result

    def _delete_memory_tables(self, keep: tuple[str, ...], *, vacuum: bool) -> dict:
        keep_set = set(keep) | {"schema_migrations"}
        deleted: dict[str, int] = {}
        with self._lock, self._write_conn() as conn:
            existing = {
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            for table in _PROJECT_MEMORY_TABLES + _CROSS_HUNT_MEMORY_TABLES:
                if table in keep_set or table not in existing:
                    continue
                cursor = conn.execute(f'DELETE FROM "{table}"')
                deleted[table] = max(cursor.rowcount, 0)
        self._invalidate_memory_caches()
        if vacuum:
            self._compact_database()
        return {"deleted": deleted, "rows": sum(deleted.values())}

    def _invalidate_memory_caches(self) -> None:
        self._node_applicability_cache.clear()
        self._coverage_proposal_cache.clear()
        self._analysis_memos.clear()
        self._payload_memos.clear()
        self.identity_injection_disabled_hunts.clear()
        self.pending_access_matrices.clear()
        with self._rate_lock:
            self._rate_buckets.clear()
        self.parsed_requests.clear()
        self.parsed_js_chunks.clear()
        self.reset_turn_intent()
        self.ever_active_intent = False
        try:
            from . import planner as _planner

            _planner.invalidate_cache()
        except Exception:  # noqa: BLE001
            logger.exception(
                "reset memoria: invalidazione cache del planner fallita "
                "(le cache verranno comunque ricostruite al prossimo accesso)"
            )

    def _compact_database(self) -> None:
        try:
            with _db.db_connection(self._db_path, foreign_keys=False) as conn:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                conn.execute("VACUUM")
        except Exception:  # noqa: BLE001
            logger.exception(
                "reset memoria: VACUUM/checkpoint WAL fallito (dati già cancellati)"
            )

    def add_operation(self, op: Operation) -> Operation:
        with self._lock, self._write_conn() as conn:
            self._upsert_row(conn, "operations", _mapping.operation_to_row(op), "id")
        return op

    def get_operation(self, op_id: str) -> Optional[Operation]:
        row = self._sql_one("SELECT * FROM operations WHERE id = ?", (op_id,))
        return _mapping.operation_from_row(row) if row is not None else None

    def update_operation(self, op: Operation) -> None:
        import time

        op.updated_at = time.time()
        with self._lock, self._write_conn() as conn:
            row = conn.execute(
                "SELECT hunt_id FROM operations WHERE id = ?", (op.id,)
            ).fetchone()
            if row is not None and row["hunt_id"] and not op.hunt_id:
                op.hunt_id = row["hunt_id"]
            self._upsert_row(conn, "operations", _mapping.operation_to_row(op), "id")

    def find_operation_by_tool_call_id(
        self, tool_call_id: str, exclude_ids: Optional[set[str]] = None
    ) -> Optional[Operation]:
        rows = self._sql_rows(
            "SELECT * FROM operations WHERE tool_call_id = ? "
            "ORDER BY created_at DESC, rowid ASC",
            (tool_call_id,),
        )
        for row in rows:
            if exclude_ids and row["id"] in exclude_ids:
                continue
            return _mapping.operation_from_row(row)
        return None

    def list_operations(self) -> list[Operation]:
        rows = self._sql_rows(
            "SELECT * FROM operations ORDER BY created_at DESC, rowid ASC"
        )
        return [_mapping.operation_from_row(row) for row in rows]

    def pending_operations(self) -> list[Operation]:
        rows = self._sql_rows(
            "SELECT * FROM operations WHERE status = ? ORDER BY rowid ASC",
            (OperationStatus.PENDING.value,),
        )
        return [_mapping.operation_from_row(row) for row in rows]

    def add_file(self, f: UploadedFile) -> UploadedFile:
        with self._lock, self._write_conn() as conn:
            self._upsert_row(conn, "files", _mapping.uploaded_file_to_row(f), "id")
        return f

    def list_files(self) -> list[UploadedFile]:
        rows = self._sql_rows("SELECT * FROM files ORDER BY created_at DESC, rowid ASC")
        return [_mapping.uploaded_file_from_row(row) for row in rows]

    def get_file(self, file_id: str) -> Optional[UploadedFile]:
        row = self._sql_one("SELECT * FROM files WHERE id = ?", (file_id,))
        return _mapping.uploaded_file_from_row(row) if row is not None else None

    def set_file_analysis_summary(self, file_id: str, summary: str) -> None:
        with self._lock:
            uf = self.get_file(file_id)
            if uf is not None:
                uf.analysis_summary = summary
                uf.parsed = True
                with self._write_conn() as conn:
                    self._upsert_row(conn, "files", _mapping.uploaded_file_to_row(uf), "id")

    def mark_file_parsed(self, file_id: str) -> None:
        with self._lock:
            uf = self.get_file(file_id)
            if uf is None or uf.parsed:
                return
            uf.parsed = True
            with self._write_conn() as conn:
                self._upsert_row(conn, "files", _mapping.uploaded_file_to_row(uf), "id")

    def get_capture_by_hash(self, content_hash: str) -> Optional[RawCapture]:
        row = self._sql_one(
            "SELECT * FROM raw_captures WHERE capture_hash = ?", (content_hash,)
        )
        return _mapping.raw_capture_from_row(row) if row is not None else None

    def add_raw_capture(self, capture: RawCapture) -> RawCapture:
        with self._lock:
            existing = self.get_capture_by_hash(capture.content_hash)
            if existing is not None:
                return existing
            try:
                with self._write_conn() as conn:
                    self._insert_row(
                        conn, "raw_captures", _mapping.raw_capture_to_row(capture)
                    )
            except _db.sqlite3.IntegrityError:
                existing = self.get_capture_by_hash(capture.content_hash)
                if existing is not None:
                    return existing
                raise
        return capture

    def get_raw_capture(self, capture_id: str) -> Optional[RawCapture]:
        row = self._sql_one("SELECT * FROM raw_captures WHERE id = ?", (capture_id,))
        return _mapping.raw_capture_from_row(row) if row is not None else None

    def list_pending_captures(self) -> list[RawCapture]:
        rows = self._sql_rows(
            "SELECT * FROM raw_captures WHERE status = 'pending' "
            "ORDER BY created_at ASC, rowid ASC"
        )
        return [_mapping.raw_capture_from_row(row) for row in rows]

    def list_analyzed_captures(self, limit: Optional[int] = None) -> list[RawCapture]:
        sql = (
            "SELECT * FROM raw_captures WHERE status = 'analyzed' "
            "ORDER BY created_at DESC, rowid ASC"
        )
        params: tuple = ()
        if limit is not None:
            sql += " LIMIT ?"
            params = (limit,)
        rows = self._sql_rows(sql, params)
        return [_mapping.raw_capture_from_row(row) for row in rows]

    def _update_raw_capture(self, capture: RawCapture) -> RawCapture:
        with self._write_conn() as conn:
            self._upsert_row(
                conn, "raw_captures", _mapping.raw_capture_to_row(capture), "id"
            )
        return capture

    def mark_capture_analyzed(self, capture_id: str) -> Optional[RawCapture]:
        with self._lock:
            capture = self.get_raw_capture(capture_id)
            if capture is not None:
                capture.status = "analyzed"
                self._update_raw_capture(capture)
            return capture

    def set_capture_analysis_result(
        self,
        capture_id: str,
        summary: str,
        capability_candidates: list[dict],
        technique_suggestions: list[dict],
    ) -> Optional[RawCapture]:
        with self._lock:
            capture = self.get_raw_capture(capture_id)
            if capture is not None:
                capture.analysis_summary = summary
                capture.capability_node_candidates = capability_candidates
                capture.technique_suggestions = technique_suggestions
                capture.status = "analyzed"
                self._update_raw_capture(capture)
            return capture

    def increment_capture_retry(self, capture_id: str, error: str) -> Optional[RawCapture]:
        with self._lock:
            capture = self.get_raw_capture(capture_id)
            if capture is not None:
                capture.retry_count += 1
                capture.last_error = error
                self._update_raw_capture(capture)
            return capture

    def set_file_analysis_result(self, file_id: str, summary: str, signals: list[dict]) -> bool:
        with self._lock:
            uf = self.get_file(file_id)
            if uf is None:
                logger.warning(
                    "set_file_analysis_result: file %s inesistente, risultato NON persistito",
                    file_id,
                )
                return False
            uf.analysis_summary = summary
            uf.analysis_signals = signals
            uf.parsed = True
            with self._write_conn() as conn:
                self._upsert_row(
                    conn, "files", _mapping.uploaded_file_to_row(uf), "id"
                )
        return True

    def add_hunt(self, hunt: HuntRun) -> HuntRun:
        with self._lock, self._write_conn() as conn:
            self._upsert_row(conn, "hunts", _mapping.hunt_run_to_row(hunt), "id")
        return hunt

    def delete_hunt(self, hunt_id: str) -> bool:
        with self._lock, self._write_conn() as conn:
            cur = conn.execute("DELETE FROM hunts WHERE id = ?", (hunt_id,))
            return cur.rowcount > 0

    def get_hunt(self, hunt_id: str) -> Optional[HuntRun]:
        row = self._sql_one("SELECT * FROM hunts WHERE id = ?", (hunt_id,))
        return _mapping.hunt_run_from_row(row) if row is not None else None

    def update_hunt(self, hunt: HuntRun, *, force_status: bool = False) -> None:
        import time as _time

        hunt.updated_at = _time.time()
        with self._lock, self._write_conn() as conn:
            if not force_status:
                row = conn.execute(
                    "SELECT status FROM hunts WHERE id = ?", (hunt.id,)
                ).fetchone()
                if (
                    row is not None
                    and row["status"] == HuntStatus.STOPPED.value
                    and hunt.status != HuntStatus.STOPPED
                ):
                    return
            self._upsert_row(conn, "hunts", _mapping.hunt_run_to_row(hunt), "id")

    def list_hunts(self, exclude_origin: Optional[str] = None) -> list[HuntRun]:
        if exclude_origin is not None:
            rows = self._sql_rows(
                "SELECT * FROM hunts WHERE origin <> ? ORDER BY updated_at DESC, rowid ASC",
                (exclude_origin,),
            )
        else:
            rows = self._sql_rows("SELECT * FROM hunts ORDER BY updated_at DESC, rowid ASC")
        return [_mapping.hunt_run_from_row(row) for row in rows]

    def record_hunt_tool_usage(self, hunt_id: str, tool_name: str) -> None:
        with self._lock:
            hunt = self.get_hunt(hunt_id)
            if hunt is None:
                return
            hunt.tool_usage[tool_name] = hunt.tool_usage.get(tool_name, 0) + 1
            with self._write_conn() as conn:
                self._upsert_row(conn, "hunts", _mapping.hunt_run_to_row(hunt), "id")

    def create_mass_analysis_run(self, run: MassAnalysisRun) -> MassAnalysisRun:
        with self._lock, self._write_conn() as conn:
            self._upsert_row(conn, "mass_analysis_runs", _mapping.mass_analysis_run_to_row(run), "id")
        return run

    def get_mass_analysis_run(self, run_id: str) -> Optional[MassAnalysisRun]:
        row = self._sql_one("SELECT * FROM mass_analysis_runs WHERE id = ?", (run_id,))
        return _mapping.mass_analysis_run_from_row(row) if row is not None else None

    def get_mass_analysis_run_by_hunt(self, hunt_id: str) -> Optional[MassAnalysisRun]:
        row = self._sql_one("SELECT * FROM mass_analysis_runs WHERE hunt_id = ? ORDER BY updated_at DESC", (hunt_id,))
        return _mapping.mass_analysis_run_from_row(row) if row is not None else None

    def delete_mass_analysis_run(self, run_id: str) -> bool:
        with self._lock, self._write_conn() as conn:
            cur = conn.execute("DELETE FROM mass_analysis_runs WHERE id = ?", (run_id,))
            return cur.rowcount > 0

    def update_mass_analysis_run(self, run: MassAnalysisRun) -> MassAnalysisRun:
        import time as _time
        run.updated_at = _time.time()
        with self._lock, self._write_conn() as conn:
            self._upsert_row(conn, "mass_analysis_runs", _mapping.mass_analysis_run_to_row(run), "id")
        return run

    def list_mass_analysis_runs(self, status=None, limit: int = 50) -> list[MassAnalysisRun]:
        if status is not None:
            st = getattr(status, "value", status)
            rows = self._sql_rows(
                "SELECT * FROM mass_analysis_runs WHERE status = ? ORDER BY updated_at DESC, rowid ASC LIMIT ?",
                (st, int(limit)),
            )
        else:
            rows = self._sql_rows(
                "SELECT * FROM mass_analysis_runs ORDER BY updated_at DESC, rowid ASC LIMIT ?",
                (int(limit),),
            )
        return [_mapping.mass_analysis_run_from_row(row) for row in rows]

    def get_hunt_lock(self, hunt_id: str) -> threading.Lock:
        with self._hunt_locks_lock:
            lock = self._hunt_locks.get(hunt_id)
            if lock is None:
                lock = threading.Lock()
                self._hunt_locks[hunt_id] = lock
            return lock

    def add_hunt_checkpoint(self, checkpoint: HuntCheckpoint) -> HuntCheckpoint:
        with self._lock, self._write_conn() as conn:
            self._upsert_row(
                conn,
                "hunt_checkpoints",
                _mapping.hunt_checkpoint_to_row(checkpoint),
                "id",
            )
        return checkpoint

    def get_hunt_checkpoint(self, checkpoint_id: str) -> Optional[HuntCheckpoint]:
        row = self._sql_one(
            "SELECT * FROM hunt_checkpoints WHERE id = ?", (checkpoint_id,)
        )
        return _mapping.hunt_checkpoint_from_row(row) if row is not None else None

    def list_hunt_checkpoints(self, hunt_id: str) -> list[HuntCheckpoint]:
        rows = self._sql_rows(
            "SELECT * FROM hunt_checkpoints WHERE hunt_id = ? "
            "ORDER BY iteration ASC, rowid ASC",
            (hunt_id,),
        )
        return [_mapping.hunt_checkpoint_from_row(row) for row in rows]

    def hunt_history_as_openai(self, hunt_id: str) -> list[dict]:
        rows = self._sql_rows(
            "SELECT * FROM hunt_messages WHERE hunt_id = ? ORDER BY seq ASC",
            (hunt_id,),
        )
        return self._messages_as_openai(
            [_mapping.chat_message_from_row(row) for row in rows]
        )

    def add_hunt_message(self, hunt_id: str, msg: ChatMessage) -> None:
        with self._lock:
            self._insert_hunt_message(hunt_id, msg)

    def list_hunt_messages(self, hunt_id: str) -> list[ChatMessage]:
        rows = self._sql_rows(
            "SELECT * FROM hunt_messages WHERE hunt_id = ? ORDER BY seq ASC",
            (hunt_id,),
        )
        return [_mapping.chat_message_from_row(row) for row in rows]

    def attach_file_to_hunt(self, hunt_id: str, file_id: str) -> Optional[HuntRun]:
        import time as _time

        with self._lock:
            hunt = self.get_hunt(hunt_id)
            if hunt is None:
                return None
            if file_id not in hunt.attached_file_ids:
                hunt.attached_file_ids.append(file_id)
                hunt.updated_at = _time.time()
                with self._write_conn() as conn:
                    self._upsert_row(
                        conn, "hunts", _mapping.hunt_run_to_row(hunt), "id"
                    )
        return hunt

    def add_capability_node(self, node: CapabilityNode) -> CapabilityNode:
        if node.status in (CapabilityStatus.CONFIRMED, CapabilityStatus.DEAD_END):
            raise ValueError(
                "add_capability_node: un CapabilityNode non può essere inserito "
                f"con status={node.status.value!r}. La conferma/lo scarto è decisa "
                "SOLO dal percorso verdetto (verificatore deterministico o "
                "verdetto LLM validato, vedi verdict.py) via "
                "store.apply_verdict_node_status. Inserisci il nodo con status "
                "'open' (o 'testing') e lascia il giudizio al replay."
            )
        with self._lock:
            self._invalidate_node_caches(node.id)
            existing = self.get_capability_node(node.id)
            with self._write_conn() as conn:
                try:
                    if existing is not None:
                        self._upsert_row(
                            conn,
                            "capability_nodes",
                            _mapping.capability_node_to_row(node),
                            "id",
                        )
                    else:
                        self._insert_row(
                            conn,
                            "capability_nodes",
                            _mapping.capability_node_to_row(node),
                        )
                except _db.sqlite3.IntegrityError:
                    pass
            row = self._sql_one(
                "SELECT * FROM capability_nodes WHERE hunt_id = ? "
                "AND target_canonical = ? AND capability_type = ?",
                (
                    node.hunt_id,
                    canonical_target(node.target),
                    node.capability_type.value,
                ),
            )
            if row is not None and row["id"] != node.id:
                node = self._merge_capability_node(node)
        self._emit_capability_node_changed(node.id)
        self._notify_planner_seed(node.id, added=True)
        return node

    def get_capability_node(self, node_id: str) -> Optional[CapabilityNode]:
        row = self._sql_one(
            "SELECT * FROM capability_nodes WHERE id = ?", (node_id,)
        )
        return _mapping.capability_node_from_row(row) if row is not None else None

    def list_capability_nodes(
        self,
        hunt_id: Optional[str] = None,
        capability_type: Optional[CapabilityType] = None,
        status: Optional[CapabilityStatus] = None,
    ) -> list[CapabilityNode]:
        where: list[str] = []
        params: list = []
        if hunt_id is not None:
            where.append("hunt_id = ?")
            params.append(hunt_id)
        if capability_type is not None:
            where.append("capability_type = ?")
            params.append(getattr(capability_type, "value", capability_type))
        if status is not None:
            where.append("status = ?")
            params.append(getattr(status, "value", status))
        sql = "SELECT * FROM capability_nodes"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY observed_at DESC, rowid ASC"
        rows = self._sql_rows(sql, tuple(params))
        return [_mapping.capability_node_from_row(row) for row in rows]

    def update_capability_node(
        self,
        node_id: str,
        capability_type: Optional[CapabilityType] = None,
        target: Optional[str] = None,
        params: Optional[dict[str, str]] = None,
        evidence: Optional[str] = None,
        confidence: Optional[int] = None,
        source: Optional[str] = None,
        status: Optional[CapabilityStatus] = None,
        observed_at: Optional[float] = None,
    ) -> Optional[CapabilityNode]:
        
        if status is not None and status in (CapabilityStatus.CONFIRMED, CapabilityStatus.DEAD_END):
            raise ValueError(
                "update_capability_node: status "
                f"{status.value!r} non impostabile da questo percorso. La "
                "conferma/lo scarto di un nodo è decisa SOLO dal percorso "
                "verdetto (verificatore deterministico o verdetto LLM "
                "validato, vedi verdict.py). L'operatore ha "
                "store.override_capability_node_status_operator per un "
                "override manuale esplicito."
            )
        with self._lock:
            node = self.get_capability_node(node_id)
            if node is None:
                return None

            if capability_type is not None:
                node.capability_type = capability_type
            if target is not None:
                node.target = target
            if params is not None:
                node.params = dict(params)
            if evidence is not None:
                node.evidence = evidence
            if confidence is not None:
                node.confidence = max(1, min(5, confidence))
            if source is not None:
                node.source = source
            if status is not None:
                node.status = status
            if observed_at is not None:
                node.observed_at = observed_at

            self._invalidate_node_caches(node_id)
            try:
                with self._write_conn() as conn:
                    self._upsert_row(
                        conn,
                        "capability_nodes",
                        _mapping.capability_node_to_row(node),
                        "id",
                    )
            except _db.sqlite3.IntegrityError:
                node = self._merge_capability_node(node)

        self._emit_capability_node_changed(node.id)
        self._notify_planner_seed(node.id, added=False)
        return node

    def add_manual_capability_node(
        self,
        hunt_id: str,
        capability_type: str,
        target: str,
        params: Optional[dict[str, str]] = None,
        evidence: str = "",
        confidence: int = 3,
    ) -> CapabilityNode:
        
        try:
            resolved_type = CapabilityType(capability_type)
        except ValueError:
            valid = ", ".join(t.value for t in CapabilityType)
            raise ValueError(
                f"capability_type non valido: {capability_type!r}. "
                f"Valori ammessi: {valid}"
            ) from None

        node = CapabilityNode(
            hunt_id=hunt_id,
            capability_type=resolved_type,
            target=canonical_target(target),
            params=dict(params or {}),
            evidence=evidence,
            confidence=max(1, min(5, confidence)),
            source="manual",
        )
        return self.add_capability_node(node)

    def apply_verdict_node_status(
        self,
        node: CapabilityNode,
        status: CapabilityStatus,
        evidence: str = "",
    ) -> CapabilityNode:
        
        if status not in (CapabilityStatus.CONFIRMED, CapabilityStatus.DEAD_END):
            raise ValueError(
                "apply_verdict_node_status: ammessi solo "
                f"CapabilityStatus.CONFIRMED/DEAD_END, ricevuto {status!r}"
            )
        with self._lock:
            existing = self.get_capability_node(node.id)
            if existing is None:
                node = node.model_copy(deep=True)
                node.status = status
                if evidence:
                    node.evidence = evidence
                inserted = True
                result = node
            else:
                existing.status = status
                if evidence:
                    existing.evidence = evidence
                inserted = False
                result = existing
            self._invalidate_node_caches(result.id)
            try:
                with self._write_conn() as conn:
                    self._upsert_row(
                        conn,
                        "capability_nodes",
                        _mapping.capability_node_to_row(result),
                        "id",
                    )
            except _db.sqlite3.IntegrityError:
                result = self._merge_capability_node(result)
                result.status = status
                if evidence:
                    result.evidence = evidence
                with self._write_conn() as conn:
                    self._upsert_row(
                        conn,
                        "capability_nodes",
                        _mapping.capability_node_to_row(result),
                        "id",
                    )
        self._emit_capability_node_changed(result.id)
        self._notify_planner_seed(result.id, added=inserted)
        logger.info(
            "verdetto applicato al nodo %s: status=%s (%s)",
            result.id, status.value, "materializzato" if inserted else "aggiornato",
        )
        return result

    def override_capability_node_status_operator(
        self,
        node_id: str,
        status: CapabilityStatus,
        reason: str = "",
    ) -> Optional[CapabilityNode]:
        
        if status not in (CapabilityStatus.CONFIRMED, CapabilityStatus.DEAD_END):
            raise ValueError(
                "override_capability_node_status_operator: ammessi solo "
                f"CapabilityStatus.CONFIRMED/DEAD_END, ricevuto {status!r}"
            )
        with self._lock:
            node = self.get_capability_node(node_id)
            if node is None:
                return None
            node.status = status
            if reason and not node.evidence.endswith(reason):
                node.evidence = (node.evidence + "\n---\n" if node.evidence else "") + (
                    f"[override operatore] {reason}"
                )
            self._invalidate_node_caches(node_id)
            try:
                with self._write_conn() as conn:
                    self._upsert_row(
                        conn,
                        "capability_nodes",
                        _mapping.capability_node_to_row(node),
                        "id",
                    )
            except _db.sqlite3.IntegrityError:
                node = self._merge_capability_node(node)
                node.status = status
                with self._write_conn() as conn:
                    self._upsert_row(
                        conn,
                        "capability_nodes",
                        _mapping.capability_node_to_row(node),
                        "id",
                    )
        self._emit_capability_node_changed(node.id)
        self._notify_planner_seed(node.id, added=False)
        logger.warning(
            "OVERRIDE OPERATORE dello status del nodo %s -> %s (fuori dal "
            "percorso verdetto): %s",
            node_id, status.value, reason or "(nessun motivo fornito)",
        )
        return node

    def set_node_applicability(
        self, node_id: str, results: "list[ApplicabilityResult]"
    ) -> None:
        
        with self._lock:
            self._node_applicability_cache[node_id] = results

    def get_node_applicability(
        self, node_id: str
    ) -> "Optional[list[ApplicabilityResult]]":
        
        return self._node_applicability_cache.get(node_id)


    def get_analysis_memo(self, kind: str, key: str) -> Optional[dict]:
        return self._analysis_memos.get(kind, {}).get(key)

    def set_analysis_memo(self, kind: str, key: str, value: dict) -> None:
        with self._lock:
            self._analysis_memos.setdefault(kind, {})[key] = value

    def get_payload_memo(self, key: str) -> Optional[dict]:
        return self._payload_memos.get(key)

    def set_payload_memo(self, key: str, value: dict) -> None:
        with self._lock:
            self._payload_memos[key] = value

    def invalidate_analysis_memos(self) -> None:
        with self._lock:
            self._analysis_memos.clear()

    def invalidate_payload_memos(self) -> None:
        with self._lock:
            self._payload_memos.clear()

    def set_capability_node_sink(self, sink: "Optional[Callable[[str], None]]") -> None:
        with self._capability_node_sink_lock:
            self._capability_node_sink = sink

    def _emit_capability_node_changed(self, node_id: str) -> None:
        with self._capability_node_sink_lock:
            sink = self._capability_node_sink
        if sink is None:
            return
        try:
            sink(node_id)
        except Exception:  # noqa: BLE001
            logger.exception(
                "capability_node sink ha sollevato per node_id=%s: ignorato, "
                "il nodo resta comunque scritto/persistito",
                node_id,
            )

    def _notify_planner_seed(self, node_id: str, *, added: bool) -> None:
        try:
            from . import planner
        except Exception:  # noqa: BLE001 - ambiente test/standalone senza planner
            logger.debug(
                "store._notify_planner_seed: modulo planner non importabile, "
                "nessuna notifica (nodo %s resta scritto/persistito)",
                node_id,
            )
            return
        node = self.get_capability_node(node_id)
        if node is None:
            return
        try:
            planner.notify_graph_updated(
                node.hunt_id,
                added_node_ids=[node.id] if added else None,
                modified_node_ids=[node.id] if not added else None,
                store=self,
                force_recompute=True,
            )
        except Exception:  # noqa: BLE001
            logger.exception(
                "notifica seed al planner fallita per node_id=%s: ignorata, "
                "il nodo resta scritto/persistito (il recompute partirà al "
                "prossimo trigger N/T di gruppo F)",
                node_id,
            )

    def set_coverage_proposal(
        self, node_id: str, hunt_id: str, scores: "list[CoverageScore]"
    ) -> dict:
        
        import time as _time

        entry = {
            "node_id": node_id,
            "hunt_id": hunt_id,
            "scores": list(scores),
            "computed_at": _time.time(),
        }
        with self._lock:
            self._coverage_proposal_cache[node_id] = entry
        return entry

    def get_coverage_proposal(self, node_id: str) -> Optional[dict]:
        return self._coverage_proposal_cache.get(node_id)

    def list_coverage_proposals(self, hunt_id: Optional[str] = None) -> list[dict]:
        entries = self._coverage_proposal_cache.values()
        if hunt_id is not None:
            entries = (e for e in entries if e["hunt_id"] == hunt_id)
        return sorted(entries, key=lambda e: e["computed_at"], reverse=True)

    def add_chain(self, chain: Chain) -> Chain:
        with self._lock, self._write_conn() as conn:
            self._upsert_row(conn, "chains", _mapping.chain_to_row(chain), "id")
        return chain

    def get_chain(self, chain_id: str) -> Optional[Chain]:
        row = self._sql_one("SELECT * FROM chains WHERE id = ?", (chain_id,))
        return _mapping.chain_from_row(row) if row is not None else None

    def list_chains(
        self, hunt_id: Optional[str] = None, status: Optional[ChainStatus] = None
    ) -> list[Chain]:
        where: list[str] = []
        params: list = []
        if hunt_id is not None:
            where.append("hunt_id = ?")
            params.append(hunt_id)
        if status is not None:
            where.append("status = ?")
            params.append(getattr(status, "value", status))
        sql = "SELECT * FROM chains"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY score DESC, rowid ASC"
        rows = self._sql_rows(sql, tuple(params))
        return [_mapping.chain_from_row(row) for row in rows]

    def update_chain_status(
        self,
        chain_id: str,
        status: ChainStatus,
        budget: Optional[ChainBudget] = None,
        failure_reason: Optional[str] = None,
    ) -> Optional[Chain]:
        
        import time as _time

        with self._lock:
            chain = self.get_chain(chain_id)
            if chain is None:
                return None
            chain.status = status
            if budget is not None:
                chain.budget = budget
            if failure_reason is not None:
                chain.failure_reason = failure_reason or None
            chain.updated_at = _time.time()
            with self._write_conn() as conn:
                self._upsert_row(conn, "chains", _mapping.chain_to_row(chain), "id")

        if status == ChainStatus.CONFIRMED:
            self._ensure_evidence_bundle(chain_id)

        return chain

    def _ensure_evidence_bundle(self, chain_id: str) -> None:
        from . import evidence_bundle as _evidence_bundle

        try:
            bundle = _evidence_bundle.build_evidence_bundle(chain_id, store=self)
        except _evidence_bundle.EvidenceBundleError as exc:
            logger.warning(
                "evidence bundle non generato per chain %s: %s", chain_id, exc
            )
            return
        self.add_evidence_bundle(bundle)

    def add_evidence_bundle(self, bundle: EvidenceBundle) -> EvidenceBundle:
        with self._lock:
            existing = self.get_evidence_bundle_for_chain(bundle.chain_id)
            if existing is not None:
                return existing
            try:
                with self._write_conn() as conn:
                    self._insert_row(
                        conn,
                        "evidence_bundles",
                        _mapping.evidence_bundle_to_row(bundle),
                    )
            except _db.sqlite3.IntegrityError:
                existing = self.get_evidence_bundle_for_chain(bundle.chain_id)
                if existing is not None:
                    return existing
                raise
            return bundle

    def get_evidence_bundle(self, bundle_id: str) -> Optional[EvidenceBundle]:
        row = self._sql_one(
            "SELECT * FROM evidence_bundles WHERE id = ?", (bundle_id,)
        )
        return _mapping.evidence_bundle_from_row(row) if row is not None else None

    def get_evidence_bundle_for_chain(self, chain_id: str) -> Optional[EvidenceBundle]:
        row = self._sql_one(
            "SELECT * FROM evidence_bundles WHERE chain_id = ? LIMIT 1", (chain_id,)
        )
        return _mapping.evidence_bundle_from_row(row) if row is not None else None

    def find_chain_by_signature(
        self, hunt_id: str, root_node_id: str, technique_ids: list[str]
    ) -> Optional[Chain]:
        technique_ids = list(technique_ids)
        rows = self._sql_rows(
            "SELECT * FROM chains WHERE hunt_id = ? ORDER BY rowid ASC", (hunt_id,)
        )
        for row in rows:
            chain = _mapping.chain_from_row(row)
            if not chain.nodes or chain.nodes[0].id != root_node_id:
                continue
            if chain.technique_ids == technique_ids:
                return chain
        return None

    def add_chain_batch(self, batch: ChainBatch) -> ChainBatch:
        with self._lock, self._write_conn() as conn:
            self._upsert_row(conn, "chain_batches", _mapping.chain_batch_to_row(batch), "id")
        return batch

    def update_chain_batch_status(
        self, batch_id: str, status: ChainBatchStatus
    ) -> Optional[ChainBatch]:
        import time as _time

        with self._lock:
            batch = self.get_chain_batch(batch_id)
            if batch is None:
                return None
            batch.status = status
            batch.updated_at = _time.time()
            with self._write_conn() as conn:
                self._upsert_row(
                    conn, "chain_batches", _mapping.chain_batch_to_row(batch), "id"
                )
        return batch

    def get_chain_batch(self, batch_id: str) -> Optional[ChainBatch]:
        row = self._sql_one("SELECT * FROM chain_batches WHERE id = ?", (batch_id,))
        return _mapping.chain_batch_from_row(row) if row is not None else None

    def list_chain_batches(self) -> list[ChainBatch]:
        rows = self._sql_rows(
            "SELECT * FROM chain_batches ORDER BY created_at DESC, rowid ASC"
        )
        return [_mapping.chain_batch_from_row(row) for row in rows]

    def add_test_batch_candidate(self, candidate: TestBatchCandidate) -> TestBatchCandidate:
        with self._lock, self._write_conn() as conn:
            self._upsert_row(
                conn,
                "test_batch_candidates",
                _mapping.test_batch_candidate_to_row(candidate),
                "id",
            )
        return candidate

    def update_test_batch_candidate(self, candidate: TestBatchCandidate) -> TestBatchCandidate:
        with self._lock, self._write_conn() as conn:
            self._upsert_row(
                conn,
                "test_batch_candidates",
                _mapping.test_batch_candidate_to_row(candidate),
                "id",
            )
        return candidate

    def get_test_batch_candidate(self, candidate_id: str) -> Optional[TestBatchCandidate]:
        row = self._sql_one(
            "SELECT * FROM test_batch_candidates WHERE id = ?", (candidate_id,)
        )
        return _mapping.test_batch_candidate_from_row(row) if row is not None else None

    def list_test_batch_candidates(self, hunt_id: str) -> list[TestBatchCandidate]:
        rows = self._sql_rows(
            "SELECT * FROM test_batch_candidates WHERE hunt_id = ? "
            "ORDER BY created_at ASC, rowid ASC",
            (hunt_id,),
        )
        return [_mapping.test_batch_candidate_from_row(row) for row in rows]

    def set_chain_proposed_sink(self, sink: "Optional[Callable[[Chain], None]]") -> None:
        with self._chain_proposed_sink_lock:
            self._chain_proposed_sink = sink

    def _emit_chain_proposed(self, chain: Chain) -> None:
        with self._chain_proposed_sink_lock:
            sink = self._chain_proposed_sink
        if sink is None:
            return
        try:
            sink(chain)
        except Exception:  # noqa: BLE001
            logger.exception(
                "chain_proposed sink ha sollevato per chain_id=%s: ignorato, "
                "la Chain resta comunque persistita",
                chain.id,
            )

    def upsert_chain_from_candidate(
        self,
        hunt_id: str,
        nodes: list[CapabilityNode],
        edges: list[CapabilityEdge],
        technique_ids: list[str],
        score: float,
        score_detail: dict,
    ) -> Chain:
        
        if not nodes:
            raise ValueError("upsert_chain_from_candidate: nodes non può essere vuoto")

        root_node_id = nodes[0].id
        newly_created: Optional[Chain] = None
        with self._lock:
            existing = self.find_chain_by_signature(hunt_id, root_node_id, technique_ids)
            if existing is not None:
                import time as _time

                existing.nodes = list(nodes)
                existing.edges = list(edges)
                existing.score = score
                existing.score_detail = dict(score_detail)
                existing.updated_at = _time.time()
                with self._write_conn() as conn:
                    self._upsert_row(
                        conn, "chains", _mapping.chain_to_row(existing), "id"
                    )
                result = existing
            else:
                chain = Chain(
                    hunt_id=hunt_id,
                    nodes=list(nodes),
                    edges=list(edges),
                    technique_ids=list(technique_ids),
                    score=score,
                    score_detail=dict(score_detail),
                )
                with self._write_conn() as conn:
                    self._insert_row(conn, "chains", _mapping.chain_to_row(chain))
                result = chain
                newly_created = chain

        if newly_created is not None:
            self._emit_chain_proposed(newly_created)
        return result

    def reroute_chain_from_hop(
        self,
        chain_id: str,
        nodes: list[CapabilityNode],
        edges: list[CapabilityEdge],
        technique_ids: list[str],
        score: float,
        score_detail: dict,
    ) -> Optional[Chain]:
        
        import time as _time

        with self._lock:
            chain = self.get_chain(chain_id)
            if chain is None:
                return None
            chain.nodes = list(nodes)
            chain.edges = list(edges)
            chain.technique_ids = list(technique_ids)
            chain.score = score
            chain.score_detail = dict(score_detail)
            chain.updated_at = _time.time()
            with self._write_conn() as conn:
                self._upsert_row(conn, "chains", _mapping.chain_to_row(chain), "id")
            return chain

    def add_technique_draft(self, draft: TechniqueDraft) -> TechniqueDraft:
        with self._lock, self._write_conn() as conn:
            self._upsert_row(
                conn, "technique_drafts", _mapping.technique_draft_to_row(draft), "id"
            )
        return draft

    def get_technique_draft(self, draft_id: str) -> Optional[TechniqueDraft]:
        row = self._sql_one(
            "SELECT * FROM technique_drafts WHERE id = ?", (draft_id,)
        )
        return _mapping.technique_draft_from_row(row) if row is not None else None

    def increment_technique_draft_generation_attempts(
        self, draft_id: str, reset: bool = False
    ) -> int:
        
        with self._lock:
            draft = self.get_technique_draft(draft_id)
            if draft is None:
                return 0
            attempts = 0 if reset else draft.generation_attempts + 1
            draft.generation_attempts = attempts
            with self._write_conn() as conn:
                self._upsert_row(
                    conn,
                    "technique_drafts",
                    _mapping.technique_draft_to_row(draft),
                    "id",
                )
            return attempts

    def list_technique_drafts(
        self, status: Optional[TechniqueDraftStatus] = None
    ) -> list[TechniqueDraft]:
        sql = "SELECT * FROM technique_drafts"
        params: tuple = ()
        if status is not None:
            sql += " WHERE status = ?"
            params = (getattr(status, "value", status),)
        sql += " ORDER BY created_at DESC, rowid ASC"
        rows = self._sql_rows(sql, params)
        return [_mapping.technique_draft_from_row(row) for row in rows]

    def find_technique_draft_by_signature(
        self, source: TechniqueDraftSource
    ) -> Optional[TechniqueDraft]:
        rows = self._sql_rows("SELECT * FROM technique_drafts ORDER BY rowid ASC")
        for row in rows:
            draft = _mapping.technique_draft_from_row(row)
            if draft.source.kind != source.kind:
                continue
            if source.kind == "orphan_node":
                if draft.source.capability_node_id == source.capability_node_id:
                    return draft
            else:
                if (
                    draft.source.technique_id == source.technique_id
                    and draft.source.failure_reason == source.failure_reason
                ):
                    return draft
        return None

    def upsert_technique_draft_from_source(
        self, source: TechniqueDraftSource
    ) -> TechniqueDraft:
        
        with self._lock:
            existing = self.find_technique_draft_by_signature(source)
            if existing is not None:
                import time as _time

                existing.source = source
                existing.updated_at = _time.time()
                with self._write_conn() as conn:
                    self._upsert_row(
                        conn,
                        "technique_drafts",
                        _mapping.technique_draft_to_row(existing),
                        "id",
                    )
                return existing

            draft = TechniqueDraft(source=source)
            with self._write_conn() as conn:
                self._insert_row(
                    conn, "technique_drafts", _mapping.technique_draft_to_row(draft)
                )
            return draft

    def update_technique_draft_status(
        self, draft_id: str, status: TechniqueDraftStatus
    ) -> Optional[TechniqueDraft]:
        
        import time as _time

        with self._lock:
            draft = self.get_technique_draft(draft_id)
            if draft is None:
                return None
            draft.status = status
            draft.updated_at = _time.time()
            with self._write_conn() as conn:
                self._upsert_row(
                    conn,
                    "technique_drafts",
                    _mapping.technique_draft_to_row(draft),
                    "id",
                )
            return draft

    def set_technique_draft_review(
        self,
        draft_id: str,
        status: TechniqueDraftStatus,
        reject_reason: Optional[str] = None,
    ) -> Optional[TechniqueDraft]:
        
        import time as _time

        with self._lock:
            draft = self.get_technique_draft(draft_id)
            if draft is None:
                return None
            draft.status = status
            if reject_reason is not None:
                draft.reject_reason = reject_reason
            draft.updated_at = _time.time()
            with self._write_conn() as conn:
                self._upsert_row(
                    conn,
                    "technique_drafts",
                    _mapping.technique_draft_to_row(draft),
                    "id",
                )
            return draft

    def set_technique_draft_yaml(
        self, draft_id: str, yaml_draft: str
    ) -> Optional[TechniqueDraft]:
        
        import time as _time

        with self._lock:
            draft = self.get_technique_draft(draft_id)
            if draft is None:
                return None
            draft.yaml_draft = yaml_draft
            draft.updated_at = _time.time()
            with self._write_conn() as conn:
                self._upsert_row(
                    conn,
                    "technique_drafts",
                    _mapping.technique_draft_to_row(draft),
                    "id",
                )
            return draft

    def enqueue_chain_for_execution(self, chain_id: str) -> None:
        with self._lock, self._write_conn() as conn:
            exists = conn.execute(
                "SELECT 1 FROM chain_execution_queue WHERE chain_id = ?", (chain_id,)
            ).fetchone()
            if exists is None:
                import time as _time

                conn.execute(
                    "INSERT INTO chain_execution_queue(position, chain_id, queued_at) "
                    "SELECT COALESCE(MAX(position), 0) + 1, ?, ? FROM chain_execution_queue",
                    (chain_id, _time.time()),
                )

    def dequeue_next_chain_for_execution(self) -> Optional[str]:
        with self._lock, self._write_conn() as conn:
            row = conn.execute(
                "SELECT chain_id FROM chain_execution_queue ORDER BY position ASC LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "DELETE FROM chain_execution_queue WHERE chain_id = ?", (row["chain_id"],)
            )
            return row["chain_id"]

    def requeue_chain_for_execution(self, chain_id: str) -> None:
        with self._lock, self._write_conn() as conn:
            exists = conn.execute(
                "SELECT 1 FROM chain_execution_queue WHERE chain_id = ?", (chain_id,)
            ).fetchone()
            if exists is None:
                import time as _time

                conn.execute(
                    "INSERT INTO chain_execution_queue(position, chain_id, queued_at) "
                    "SELECT COALESCE(MIN(position), 1) - 1, ?, ? FROM chain_execution_queue",
                    (chain_id, _time.time()),
                )

    def list_chain_execution_queue(self) -> list[str]:
        rows = self._sql_rows(
            "SELECT chain_id FROM chain_execution_queue ORDER BY position ASC"
        )
        return [row["chain_id"] for row in rows]

    def remove_from_chain_execution_queue(self, chain_id: str) -> bool:
        with self._lock, self._write_conn() as conn:
            cur = conn.execute(
                "DELETE FROM chain_execution_queue WHERE chain_id = ?", (chain_id,)
            )
            return cur.rowcount > 0

    def try_admit_chain_execution(self, chain_id: str) -> bool:
        with self._active_chain_executions_lock:
            if len(self._active_chain_executions) >= settings.max_concurrent_chain_executions:
                return False
            import time as _time

            self._active_chain_executions[chain_id] = _time.time()
            return True

    def claim_next_chain_for_execution(self) -> Optional[tuple[str, Optional[str]]]:
        with self._lock:
            chosen_chain_id: Optional[str] = None
            chosen_host: Optional[str] = None
            with self._active_chain_executions_lock:
                if len(self._active_chain_executions) >= settings.max_concurrent_chain_executions:
                    return None
                for candidate_id in self.list_chain_execution_queue():
                    chain = self.get_chain(candidate_id)
                    host = _host_for_chain(chain) if chain is not None else None
                    if host is not None and host in self._active_chain_hosts:
                        continue
                    import time as _time

                    self._active_chain_executions[candidate_id] = _time.time()
                    if host is not None:
                        self._active_chain_hosts[host] = candidate_id
                    chosen_chain_id, chosen_host = candidate_id, host
                    break
                else:
                    return None

            with self._write_conn() as conn:
                conn.execute(
                    "DELETE FROM chain_execution_queue WHERE chain_id = ?",
                    (chosen_chain_id,),
                )
            return chosen_chain_id, chosen_host

    def release_chain_execution(self, chain_id: str) -> None:
        with self._active_chain_executions_lock:
            self._active_chain_executions.pop(chain_id, None)
            stale_hosts = [
                host for host, cid in self._active_chain_hosts.items() if cid == chain_id
            ]
            for host in stale_hosts:
                del self._active_chain_hosts[host]

    def list_active_chain_executions(self) -> list[dict]:
        with self._active_chain_executions_lock:
            items = sorted(self._active_chain_executions.items(), key=lambda kv: kv[1])
        import time as _time

        now = _time.time()
        return [
            {"chain_id": chain_id, "started_at": started_at, "elapsed_seconds": now - started_at}
            for chain_id, started_at in items
        ]

    # esiste VOLUTAMENTE un solo metodo di scrittura (append_replay_log_entry,
    # metodo che lo permetterebbe per errore.
    def append_replay_log_entry(self, entry: ReplayLogEntry) -> ReplayLogEntry:
        with self._lock, self._write_conn() as conn:
            self._insert_row(
                conn, "replay_log", _mapping.replay_log_entry_to_row(entry)
            )
        self._record_attempt_from_replay_entry(entry)
        return entry

    def _record_attempt_from_replay_entry(self, entry: ReplayLogEntry) -> None:
        if entry.verification_outcome == HopVerificationOutcome.REROUTED:
            return
        try:
            chain = self.get_chain(entry.chain_id)
            if chain is None or not chain.edges:
                return
            if entry.hop_index < 0 or entry.hop_index >= len(chain.edges):
                return
            edge = chain.edges[entry.hop_index]
            target_node = (
                chain.nodes[entry.hop_index + 1]
                if len(chain.nodes) > entry.hop_index + 1
                else None
            )
            attempt = TechniqueAttempt(
                hunt_id=chain.hunt_id,
                chain_id=chain.id,
                node_id=target_node.id if target_node is not None else "",
                node_key=(
                    capability_state_key(
                        target_node.capability_type,
                        target_node.target,
                        target_node.params,
                    )
                    if target_node is not None
                    else ""
                ),
                technique_id=edge.technique_id,
                hop_index=entry.hop_index,
                target=target_node.target if target_node is not None else "",
                outcome=entry.verification_outcome,
                evidence_ref=entry.id,
                created_at=entry.timestamp,
            )
            self.record_technique_attempt(attempt)
            if entry.verification_outcome in (
                HopVerificationOutcome.SUCCESS,
                HopVerificationOutcome.FAILURE,
            ):
                stack = ""
                try:
                    from .stack_priors import signature_for_target

                    stack = signature_for_target(attempt.target, self)
                except Exception:  # noqa: BLE001 - prior opzionale
                    stack = ""
                if stack:
                    self.record_technique_stack_outcome(
                        attempt.technique_id, stack, entry.verification_outcome
                    )
        except Exception:  # noqa: BLE001 - mai fatale per il replay
            logger.exception(
                "store: derivazione dell'attempt dalla ReplayLogEntry %s fallita "
                "(audit trail comunque scritto)",
                entry.id,
            )

    def get_replay_log_entry(self, entry_id: str) -> Optional[ReplayLogEntry]:
        row = self._sql_one("SELECT * FROM replay_log WHERE id = ?", (entry_id,))
        return _mapping.replay_log_entry_from_row(row) if row is not None else None

    def list_replay_log_for_chain(self, chain_id: str) -> list[ReplayLogEntry]:
        rows = self._sql_rows(
            "SELECT * FROM replay_log WHERE chain_id = ? "
            "ORDER BY hop_index ASC, created_at ASC, rowid ASC",
            (chain_id,),
        )
        return [_mapping.replay_log_entry_from_row(row) for row in rows]

    def record_technique_outcome(
        self, technique_id: str, outcome: HopVerificationOutcome
    ) -> Optional[TechniqueStats]:
        
        if not technique_id:
            return None
        if outcome not in (HopVerificationOutcome.SUCCESS, HopVerificationOutcome.FAILURE):
            return self.get_technique_stats(technique_id)
        with self._lock:
            stats = self.get_technique_stats(technique_id)
            if stats is None:
                stats = TechniqueStats(technique_id=technique_id)
            if outcome == HopVerificationOutcome.SUCCESS:
                stats.successes += 1
            else:
                stats.failures += 1
            with self._write_conn() as conn:
                self._upsert_row(
                    conn,
                    "technique_stats",
                    _mapping.technique_stats_to_row(stats),
                    "technique_id",
                )
        return stats

    def get_technique_stats(self, technique_id: str) -> Optional[TechniqueStats]:
        row = self._sql_one(
            "SELECT * FROM technique_stats WHERE technique_id = ?", (technique_id,)
        )
        return _mapping.technique_stats_from_row(row) if row is not None else None

    def technique_stats_map(self) -> dict[str, TechniqueStats]:
        rows = self._sql_rows("SELECT * FROM technique_stats ORDER BY rowid ASC")
        return {
            row["technique_id"]: _mapping.technique_stats_from_row(row)
            for row in rows
        }

    def technique_attempt_summary(self) -> dict[str, dict]:

        try:
            rows = self._sql_rows(
                "SELECT technique_id, outcome, created_at FROM technique_attempts "
                "ORDER BY created_at DESC"
            )
        except Exception:  # noqa: BLE001 - DB pre-migrazione, salute opzionale
            return {}

        summary: dict[str, dict] = {}
        consecutive_open: dict[str, bool] = {}
        for row in rows:
            tid = row["technique_id"]
            if not tid:
                continue
            outcome = row["outcome"]
            ts = float(row["created_at"] or 0.0)
            rec = summary.setdefault(
                tid,
                {
                    "attempts": 0,
                    "successes": 0,
                    "failures": 0,
                    "last_success_at": None,
                    "last_failure_at": None,
                    "consecutive_failures": 0,
                },
            )
            if outcome == HopVerificationOutcome.SUCCESS.value:
                rec["attempts"] += 1
                rec["successes"] += 1
                if rec["last_success_at"] is None:
                    rec["last_success_at"] = ts
                consecutive_open[tid] = False
            elif outcome in (
                HopVerificationOutcome.FAILURE.value,
                HopVerificationOutcome.ERROR.value,
            ):
                rec["attempts"] += 1
                rec["failures"] += 1
                if rec["last_failure_at"] is None:
                    rec["last_failure_at"] = ts
                if consecutive_open.get(tid, True):
                    rec["consecutive_failures"] += 1
        return summary

    def record_technique_attempt(self, attempt: TechniqueAttempt) -> TechniqueAttempt:
        with self._lock, self._write_conn() as conn:
            self._insert_row(
                conn,
                "technique_attempts",
                _mapping.technique_attempt_to_row(attempt),
            )
        return attempt

    def list_technique_attempts(
        self,
        *,
        hunt_id: Optional[str] = None,
        node_id: Optional[str] = None,
        technique_id: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> list[TechniqueAttempt]:
        clauses: list[str] = []
        params: list = []
        if hunt_id:
            clauses.append("hunt_id = ?")
            params.append(hunt_id)
        if node_id:
            clauses.append("node_id = ?")
            params.append(node_id)
        if technique_id:
            clauses.append("technique_id = ?")
            params.append(technique_id)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT * FROM technique_attempts{where} "
            "ORDER BY created_at DESC, rowid DESC"
        )
        if limit is not None:
            sql += " LIMIT ?"
            params.append(max(0, int(limit)))
        rows = self._sql_rows(sql, tuple(params))
        return [_mapping.technique_attempt_from_row(row) for row in rows]

    def attempted_technique_ids_for_node(self, node_id: str) -> set[str]:
        if not node_id:
            return set()
        rows = self._sql_rows(
            "SELECT DISTINCT technique_id FROM technique_attempts "
            "WHERE node_id = ? AND outcome IN ('success', 'failure')",
            (node_id,),
        )
        return {str(row["technique_id"]) for row in rows}

    def failed_technique_ids_for_node(
        self, node_id: str, *, since: Optional[float] = None
    ) -> set[str]:
        if not node_id:
            return set()
        sql = (
            "SELECT DISTINCT technique_id FROM technique_attempts "
            "WHERE node_id = ? AND outcome = 'failure'"
        )
        params: list = [node_id]
        if since is not None:
            sql += " AND created_at >= ?"
            params.append(float(since))
        rows = self._sql_rows(sql, tuple(params))
        return {str(row["technique_id"]) for row in rows}

    def failed_technique_ids_for_state_key(
        self, node_key: str, *, since: Optional[float] = None
    ) -> set[str]:
        if not node_key:
            return set()
        sql = (
            "SELECT DISTINCT technique_id FROM technique_attempts "
            "WHERE node_key = ? AND outcome = 'failure'"
        )
        params: list = [node_key]
        if since is not None:
            sql += " AND created_at >= ?"
            params.append(float(since))
        rows = self._sql_rows(sql, tuple(params))
        return {str(row["technique_id"]) for row in rows}

    def record_technique_stack_outcome(
        self, technique_id: str, stack: str, outcome: HopVerificationOutcome
    ) -> Optional[TechniqueStackStats]:
        if not technique_id or not stack:
            return None
        if outcome not in (HopVerificationOutcome.SUCCESS, HopVerificationOutcome.FAILURE):
            return self.get_technique_stack_stats(technique_id, stack)
        with self._lock:
            stats = self.get_technique_stack_stats(technique_id, stack)
            if stats is None:
                stats = TechniqueStackStats(
                    technique_id=technique_id, stack=stack
                )
            if outcome == HopVerificationOutcome.SUCCESS:
                stats.successes += 1
            else:
                stats.failures += 1
            with self._write_conn() as conn:
                self._upsert_row(
                    conn,
                    "technique_stack_stats",
                    _mapping.technique_stack_stats_to_row(stats),
                    "stats_key",
                )
        return stats

    def get_technique_stack_stats(
        self, technique_id: str, stack: str
    ) -> Optional[TechniqueStackStats]:
        if not technique_id or not stack:
            return None
        row = self._sql_one(
            "SELECT * FROM technique_stack_stats WHERE stats_key = ?",
            (f"{technique_id}|{stack}",),
        )
        return _mapping.technique_stack_stats_from_row(row) if row is not None else None

    def technique_stack_stats_map(self, stack: str) -> dict[str, TechniqueStats]:
        if not stack:
            return {}
        rows = self._sql_rows(
            "SELECT * FROM technique_stack_stats WHERE stack = ? ORDER BY rowid ASC",
            (stack,),
        )
        out: dict[str, TechniqueStats] = {}
        for row in rows:
            entry = _mapping.technique_stack_stats_from_row(row)
            out[entry.technique_id] = TechniqueStats(
                technique_id=entry.technique_id,
                successes=entry.successes,
                failures=entry.failures,
            )
        return out

    def add_operator_feedback(
        self, feedback: OperatorFeedback, *, dedup_window_seconds: float = 5.0
    ) -> OperatorFeedback:
        import time as _time

        if dedup_window_seconds > 0:
            since = _time.time() - float(dedup_window_seconds)
            row = self._sql_one(
                "SELECT * FROM operator_feedback WHERE kind = ? AND ref_id = ? "
                "AND decision = ? AND COALESCE(reason, '') = ? AND created_at >= ? "
                "ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (
                    feedback.kind,
                    feedback.ref_id,
                    feedback.decision,
                    feedback.reason or "",
                    since,
                ),
            )
            if row is not None:
                return _mapping.operator_feedback_from_row(row)
        with self._lock, self._write_conn() as conn:
            self._insert_row(
                conn,
                "operator_feedback",
                _mapping.operator_feedback_to_row(feedback),
            )
        return feedback

    def list_operator_feedback(
        self,
        *,
        hunt_id: Optional[str] = None,
        kind: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> list[OperatorFeedback]:
        clauses: list[str] = []
        params: list = []
        if hunt_id:
            clauses.append("hunt_id = ?")
            params.append(hunt_id)
        if kind:
            clauses.append("kind = ?")
            params.append(kind)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM operator_feedback{where} ORDER BY created_at DESC, rowid DESC"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(max(0, int(limit)))
        rows = self._sql_rows(sql, tuple(params))
        return [_mapping.operator_feedback_from_row(row) for row in rows]

    def operator_denied_node_ids(self, hunt_id: str, threshold: int = 3) -> set[str]:
        if not hunt_id or threshold <= 0:
            return set()
        rows = self._sql_rows(
            "SELECT payload_json FROM operator_feedback WHERE hunt_id = ? "
            "AND kind = 'test_batch' AND decision IN ('denied', 'removed') "
            "ORDER BY created_at DESC, rowid DESC",
            (hunt_id,),
        )
        counts: dict[str, int] = {}
        for row in rows:
            payload = _db.from_json(row["payload_json"]) or {}
            node_id = str(payload.get("subject_node_id") or "")
            if not node_id:
                continue
            counts[node_id] = counts.get(node_id, 0) + 1
        return {node_id for node_id, n in counts.items() if n >= threshold}

    def operator_feedback_counts(self, hunt_id: str) -> dict[str, dict[str, int]]:
        if not hunt_id:
            return {}
        rows = self._sql_rows(
            "SELECT payload_json, decision FROM operator_feedback "
            "WHERE hunt_id = ? ORDER BY created_at DESC, rowid DESC",
            (hunt_id,),
        )
        counts: dict[str, dict[str, int]] = {}
        for row in rows:
            payload = _db.from_json(row["payload_json"]) or {}
            node_id = str(payload.get("subject_node_id") or "")
            if not node_id:
                continue
            decision = str(row["decision"] or "")
            if not decision:
                continue
            bucket = counts.setdefault(node_id, {})
            bucket[decision] = bucket.get(decision, 0) + 1
        return counts

    def record_operator_feedback(
        self,
        *,
        hunt_id: str,
        kind: str,
        ref_id: str,
        decision: str,
        reason: str = "",
        target: str = "",
        subject_node_id: str = "",
        payload: Optional[dict] = None,
    ) -> OperatorFeedback:
        feedback = OperatorFeedback(
            hunt_id=hunt_id or "",
            kind=kind,
            ref_id=ref_id,
            decision=decision,
            reason=reason or "",
            target=target or "",
            subject_node_id=subject_node_id or "",
            payload=dict(payload or {}),
        )
        return self.add_operator_feedback(feedback)

    def record_oob_callback(
        self,
        token: str,
        raw: Optional[dict] = None,
        chain_id: Optional[str] = None,
        edge_id: Optional[str] = None,
    ) -> OutOfBandCallback:
        
        with self._lock:
            existing = self.get_oob_callback(token)
            if existing is not None:
                return existing
            callback = OutOfBandCallback(
                token=token,
                chain_id=chain_id,
                edge_id=edge_id,
                raw=dict(raw or {}),
            )
            try:
                with self._write_conn() as conn:
                    self._insert_row(
                        conn, "oob_callbacks", _mapping.oob_callback_to_row(callback)
                    )
            except _db.sqlite3.IntegrityError:
                existing = self.get_oob_callback(token)
                if existing is not None:
                    return existing
                raise
            return callback

    def get_oob_callback(self, token: str) -> Optional[OutOfBandCallback]:
        row = self._sql_one(
            "SELECT * FROM oob_callbacks WHERE token = ?", (token,)
        )
        return _mapping.oob_callback_from_row(row) if row is not None else None

    def list_oob_callbacks_for_chain(self, chain_id: str) -> list[OutOfBandCallback]:
        rows = self._sql_rows(
            "SELECT * FROM oob_callbacks WHERE chain_id = ? "
            "ORDER BY created_at ASC, rowid ASC",
            (chain_id,),
        )
        return [_mapping.oob_callback_from_row(row) for row in rows]

    def add_scope_target(self, target: ScopeTarget) -> ScopeTarget:
        with self._lock, self._write_conn() as conn:
            self._upsert_row(
                conn, "scope_targets", _mapping.scope_target_to_row(target), "id"
            )
        return target

    def remove_scope_target(self, target_id: str) -> bool:
        return self._delete_row("scope_targets", "id = ?", (target_id,)) > 0

    def list_scope_targets(self) -> list[ScopeTarget]:
        rows = self._sql_rows(
            "SELECT * FROM scope_targets ORDER BY created_at ASC, rowid ASC"
        )
        return [_mapping.scope_target_from_row(row) for row in rows]

    def get_session_cookie(self) -> str:
        row = self._sql_one("SELECT value FROM kv WHERE key = 'session_cookie'")
        if row is None or row["value"] is None:
            return ""
        return _db.from_json(row["value"]) or ""

    def set_session_cookie(self, cookie: str) -> None:
        import time as _time

        with self._lock, self._write_conn() as conn:
            conn.execute(
                "INSERT INTO kv (key, value, updated_at) VALUES ('session_cookie', ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, "
                "updated_at=excluded.updated_at",
                (_db.to_json(cookie or ""), _time.time()),
            )

    def get_kv(self, key: str) -> Optional[Any]:
        row = self._sql_one("SELECT value FROM kv WHERE key = ?", (key,))
        if row is None or row["value"] is None:
            return None
        try:
            return _db.from_json(row["value"])
        except Exception:  # noqa: BLE001
            return None

    def set_kv(self, key: str, value: Any) -> None:
        import time as _time

        with self._lock, self._write_conn() as conn:
            conn.execute(
                "INSERT INTO kv (key, value, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, "
                "updated_at=excluded.updated_at",
                (key, _db.to_json(value), _time.time()),
            )

    # ---------------- identità/sessioni note (ruoli per la matrice) ----------------
    def add_known_identity(self, name: str, headers: Optional[dict] = None,
                            cookies: Optional[dict] = None, notes: str = "",
                            domain: str = "", default: bool = False) -> dict:
        import time as _time
        import uuid

        with self._lock:
            ident = {
                "id": uuid.uuid4().hex[:12],
                "name": name.strip(),
                "headers": dict(headers or {}),
                "cookies": dict(cookies or {}),
                "notes": notes or "",
                "created_at": _time.time(),
                "domain": (domain or "").strip().lower(),
                "default": bool(default),
            }
            with self._write_conn() as conn:
                if ident["default"]:
                    for other in self.list_known_identities():
                        if other.get("default"):
                            other["default"] = False
                            self._upsert_row(
                                conn,
                                "known_identities",
                                self._identity_row(other),
                                "id",
                            )
                self._insert_row(conn, "known_identities", self._identity_row(ident))
        return ident

    def remove_known_identity(self, identity_id: str) -> bool:
        return self._delete_row("known_identities", "id = ?", (identity_id,)) > 0

    def list_known_identities(self) -> list[dict]:
        rows = self._sql_rows(
            "SELECT * FROM known_identities ORDER BY lower(COALESCE(name, '')) ASC, "
            "rowid ASC"
        )
        return [_db.from_json(row["payload_json"]) for row in rows]

    def get_known_identity_by_name(self, name: str) -> Optional[dict]:
        name = (name or "").strip().lower()
        row = self._sql_one(
            "SELECT * FROM known_identities WHERE lower(trim(COALESCE(name, ''))) = ? "
            "ORDER BY rowid ASC LIMIT 1",
            (name,),
        )
        return _db.from_json(row["payload_json"]) if row is not None else None

    def set_identity_injection_for_hunt(self, hunt_id: str, enabled: bool) -> None:
        with self._lock:
            if enabled:
                self.identity_injection_disabled_hunts.discard(hunt_id)
            else:
                self.identity_injection_disabled_hunts.add(hunt_id)

    def identity_injection_allowed_for_hunt(self, hunt_id: Optional[str]) -> bool:
        if not settings.identity_injection_enabled:
            return False
        if hunt_id and hunt_id in self.identity_injection_disabled_hunts:
            return False
        return True

    @staticmethod
    def redact_identity(ident: dict) -> dict:
        cookies = ident.get("cookies") or {}
        return {
            "id": ident.get("id", ""),
            "name": ident.get("name", ""),
            "domain": ident.get("domain", ""),
            "default": bool(ident.get("default")),
            "cookie_names": sorted(
                f"{k} (len {len(str(v))})" for k, v in cookies.items()
            ),
            "header_names": sorted((ident.get("headers") or {}).keys()),
        }

    def resolve_identity_for_target(self, url: str, hunt_id: Optional[str] = None) -> Optional[dict]:
        if not self.identity_injection_allowed_for_hunt(hunt_id):
            return None
        try:
            parsed = urlparse(url or "")
        except ValueError:
            return None
        host = (parsed.hostname or "").lower()
        if not host:
            return None
        if not any(c.isalpha() for c in host):
            return None
        url_path = parsed.path or "/"

        matches: list[dict] = []
        for ident in self.list_known_identities():
            dom = (ident.get("domain") or "").strip().lower()
            if not dom:
                continue
            dom_path = ""
            if "/" in dom:
                dom, dom_path = dom.split("/", 1)
                dom_path = "/" + dom_path.strip("/")
            if not dom:
                continue
            if host != dom and not host.endswith("." + dom):
                continue
            if dom_path and not url_path.startswith(dom_path):
                continue
            matches.append(ident)
        if not matches:
            return None
        defaults = [m for m in matches if m.get("default")]
        chosen = (
            max(defaults, key=lambda m: m.get("created_at", 0))
            if defaults
            else max(matches, key=lambda m: m.get("created_at", 0))
        )
        import logging as _logging
        _logging.getLogger(__name__).info(
            "iniezione identità per %s: identità '%s' (%d candidati, default=%s); "
            "cookie iniettati: %s",
            host, chosen.get("name", ""), len(matches), bool(chosen.get("default")),
            ", ".join(self.redact_identity(chosen)["cookie_names"]) or "(nessuno)",
        )
        return chosen

    def create_access_matrix_proposal(
        self, hunt_id: str, tool_call_id: str, url_template: Optional[str],
        method: str, body_template: Optional[str], extra_headers: Optional[dict],
        cells: list[dict],
    ) -> dict:
        import time as _time
        import uuid

        with self._lock:
            matrix_id = uuid.uuid4().hex[:12]
            proposal = {
                "id": matrix_id,
                "hunt_id": hunt_id,
                "tool_call_id": tool_call_id,
                "url_template": url_template,
                "method": method,
                "body_template": body_template,
                "extra_headers": dict(extra_headers or {}),
                "cells": cells,
                "created_at": _time.time(),
                "status": "proposed",
            }
            self.pending_access_matrices[matrix_id] = proposal
        return proposal

    def get_access_matrix(self, matrix_id: str) -> Optional[dict]:
        return self.pending_access_matrices.get(matrix_id)

    def get_access_matrix_for_hunt(self, hunt_id: str) -> Optional[dict]:
        for m in self.pending_access_matrices.values():
            if m["hunt_id"] == hunt_id and m["status"] == "proposed":
                return m
        return None

    def set_access_matrix_cell_selected(self, matrix_id: str, cell_id: str, selected: bool) -> Optional[dict]:
        with self._lock:
            matrix = self.pending_access_matrices.get(matrix_id)
            if matrix is None:
                return None
            for cell in matrix["cells"]:
                if cell["id"] == cell_id:
                    cell["selected"] = bool(selected)
                    return matrix
        return None

    def set_access_matrix_status(self, matrix_id: str, status: str) -> Optional[dict]:
        with self._lock:
            matrix = self.pending_access_matrices.get(matrix_id)
            if matrix is None:
                return None
            matrix["status"] = status
        return matrix

    def discard_access_matrix(self, matrix_id: str) -> bool:
        with self._lock:
            return self.pending_access_matrices.pop(matrix_id, None) is not None

    def check_rate_limit(self, key: str, max_calls: int, window_seconds: int) -> tuple[bool, float]:
        import time as _time

        now = _time.time()
        with self._rate_lock:
            bucket = self._rate_buckets.setdefault(key, [])
            cutoff = now - window_seconds
            while bucket and bucket[0] < cutoff:
                bucket.pop(0)
            if len(bucket) >= max_calls:
                retry_after = max(0.0, window_seconds - (now - bucket[0]))
                return False, retry_after
            bucket.append(now)
            return True, 0.0

    def upsert_sitemap_asset(
        self,
        host: str,
        scheme: Optional[str] = None,
        port: Optional[int] = None,
        path: Optional[str] = None,
        url: Optional[str] = None,
        status_code: Optional[int] = None,
        title: Optional[str] = None,
        technologies: Optional[list[str]] = None,
        service: Optional[str] = None,
        methods: Optional[list[str]] = None,
        params: Optional[list[str]] = None,
        note: Optional[str] = None,
        source_tool: str = "",
    ) -> SiteAsset:
        
        import time as _time

        host = host.strip().lower().rstrip(".")
        norm_path = (path or "").rstrip("/") or ("/" if path else "")
        key = f"{host}|{port or ''}|{norm_path}"

        with self._lock:
            asset = self.get_sitemap_asset(key)
            if asset is None:
                asset = SiteAsset(host=host, scheme=scheme, port=port, path=path, url=url)

            asset.last_seen = _time.time()
            if scheme and not asset.scheme:
                asset.scheme = scheme
            if url and not asset.url:
                asset.url = url
            if status_code is not None:
                asset.status_code = status_code
            if title:
                asset.title = title
            for t in technologies or []:
                if t and t not in asset.technologies:
                    asset.technologies.append(t)
            if service and not asset.service:
                asset.service = service
            for m in methods or []:
                m = m.upper() if isinstance(m, str) else m
                if m and m not in asset.methods:
                    asset.methods.append(m)
            for p in params or []:
                if p and p not in asset.params:
                    asset.params.append(p)
            if note and note not in asset.notes:
                asset.notes.append(note)
            if source_tool and source_tool not in asset.source_tools:
                asset.source_tools.append(source_tool)

            row = _mapping.site_asset_to_row(asset)
            row["dedup_key"] = key
            with self._write_conn() as conn:
                self._upsert_row(conn, "sitemap", row, "dedup_key")
        return asset

    def iter_sitemap_assets(self) -> list[SiteAsset]:
        rows = self._sql_rows("SELECT * FROM sitemap ORDER BY rowid ASC")
        return [_mapping.site_asset_from_row(row) for row in rows]

    def get_sitemap_asset(self, dedup_key: str) -> Optional[SiteAsset]:
        row = self._sql_one(
            "SELECT * FROM sitemap WHERE dedup_key = ?", (dedup_key,)
        )
        return _mapping.site_asset_from_row(row) if row is not None else None

    def sitemap_tree(self) -> list[dict]:
        by_host: dict[str, dict] = {}
        for asset in self.iter_sitemap_assets():
            node = by_host.setdefault(asset.host, {
                "host": asset.host,
                "first_seen": asset.first_seen,
                "last_seen": asset.last_seen,
                "source_tools": set(),
                "notes": [],
                "endpoints": [],
            })
            node["first_seen"] = min(node["first_seen"], asset.first_seen)
            node["last_seen"] = max(node["last_seen"], asset.last_seen)
            node["source_tools"].update(asset.source_tools)
            for n in asset.notes:
                if n not in node["notes"]:
                    node["notes"].append(n)
            if asset.port is not None or asset.path is not None or asset.url:
                node["endpoints"].append(asset.model_dump())

        out = []
        for node in by_host.values():
            node["source_tools"] = sorted(node["source_tools"])
            node["endpoints"].sort(key=lambda e: (e.get("port") or 0, e.get("path") or ""))
            out.append(node)
        out.sort(key=lambda n: n["last_seen"], reverse=True)
        return out


store = Store()


def store_for_tests() -> Store:
    path = (
        f"file:hackfred-test-{uuid.uuid4().hex}"
        "?mode=memory&cache=shared"
    )
    return Store(db_path=path)
