
from __future__ import annotations

import glob
import logging
import os
import sys
from typing import Any

from . import db as _db
from . import db_mapping as _mapping
from .models import (
    CapabilityEdge,
    CapabilityNode,
    Chain,
    ChainBatch,
    ChatMessage,
    EvidenceBundle,
    HuntCheckpoint,
    HuntRun,
    Operation,
    OutOfBandCallback,
    RawCapture,
    ReplayLogEntry,
    ScopeTarget,
    SiteAsset,
    TechniqueDraft,
    TechniqueStats,
    TestBatchCandidate,
    UploadedFile,
)

logger = logging.getLogger("hackfred.db_migrate")

_TABLE_SPECS: dict[str, tuple[str, str, Any]] = {
    "hunts": ("hunts", "dict", HuntRun),
    "hunt_checkpoints": ("hunt_checkpoints", "dict", HuntCheckpoint),
    "operations": ("operations", "dict", Operation),
    "capability_nodes": ("capability_nodes", "dict", CapabilityNode),
    "capability_edges": ("capability_edges", "dict", CapabilityEdge),
    "chains": ("chains", "dict", Chain),
    "chain_batches": ("chain_batches", "dict", ChainBatch),
    "test_batch_candidates": ("test_batch_candidates", "dict", TestBatchCandidate),
    "technique_drafts": ("technique_drafts", "dict", TechniqueDraft),
    "replay_log": ("replay_log", "dict", ReplayLogEntry),
    "technique_stats": ("technique_stats", "dict", TechniqueStats),
    "oob_callbacks": ("oob_callbacks", "dict", OutOfBandCallback),
    "evidence_bundles": ("evidence_bundles", "dict", EvidenceBundle),
    "sitemap": ("sitemap", "sitemap", SiteAsset),
    "scope_targets": ("scope_targets", "dict", ScopeTarget),
    "files": ("files", "dict", UploadedFile),
    "raw_captures": ("raw_captures", "dict", RawCapture),
    "known_identities": ("known_identities", "identities", None),
    "messages": ("messages", "list", ChatMessage),
    "analyze_messages": ("analyze_messages", "list", ChatMessage),
    "hunt_console_messages": ("hunt_console_messages", "list", ChatMessage),
    "hunt_messages": ("hunt_messages", "hunt_messages", ChatMessage),
    "chain_execution_queue": ("chain_execution_queue", "queue", None),
}


def snapshot_path_for(db_path: str) -> str:
    return db_path.replace(".db", "_snapshot.json")


def _discover_snapshots(db_path: str) -> list[str]:
    parent = os.path.dirname(os.path.abspath(db_path)) or "."
    exact = snapshot_path_for(db_path)
    found = [exact] if os.path.exists(exact) else []
    for path in sorted(glob.glob(os.path.join(parent, "*_snapshot.json"))):
        if path not in found:
            found.append(path)
    return found


def _data_row_count(conn, table: str) -> int:
    try:
        return int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
    except Exception:  # noqa: BLE001 - tabella assente in DB molto vecchi
        return 0


def _db_is_empty(conn) -> bool:
    return all(_data_row_count(conn, table) == 0 for table in _TABLE_SPECS) and (
        _data_row_count(conn, "kv") == 0
    )


def _insert_rows(conn, table: str, rows: list[dict]) -> None:
    for row in rows:
        clean = {k: v for k, v in row.items() if not k.startswith("_")}
        columns = ", ".join(clean.keys())
        placeholders = ", ".join("?" for _ in clean)
        conn.execute(
            f"INSERT INTO {table} ({columns}) VALUES ({placeholders})",
            tuple(clean.values()),
        )


def _expected_count(data: dict, key: str, kind: str) -> int:
    value = data.get(key)
    if value is None:
        return 0
    if kind == "hunt_messages":
        return sum(len(messages or []) for messages in value.values())
    return len(value)


def import_snapshot(db_path: str, snapshot_path: str) -> dict[str, tuple[int, int]]:
    import json

    with open(snapshot_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    conn = _db.get_connection(db_path)
    try:
        conn.execute("PRAGMA foreign_keys=OFF")
        try:
            conn.execute("BEGIN IMMEDIATE")
            for table, (key, kind, model_cls) in _TABLE_SPECS.items():
                value = data.get(key)
                if not value:
                    continue
                if kind == "dict":
                    for raw in value.values():
                        model = model_cls(**raw)
                        _insert_rows(conn, table, [_mapping.to_row(model)])
                elif kind == "sitemap":
                    for dedup_key, raw in value.items():
                        model = model_cls(**raw)
                        row = _mapping.site_asset_to_row(model)
                        row["dedup_key"] = dedup_key
                        _insert_rows(conn, table, [row])
                elif kind == "identities":
                    for ident in value.values():
                        _insert_rows(
                            conn,
                            table,
                            [
                                {
                                    "id": ident.get("id", ""),
                                    "name": ident.get("name"),
                                    "headers_json": _db.to_json(ident.get("headers") or {}),
                                    "cookies_json": _db.to_json(ident.get("cookies") or {}),
                                    "notes": ident.get("notes"),
                                    "payload_json": _db.to_json(ident),
                                    "created_at": float(ident.get("created_at") or 0.0),
                                }
                            ],
                        )
                elif kind == "list":
                    for seq, raw in enumerate(value):
                        model = model_cls(**raw)
                        row = _mapping.chat_message_to_row(model, table)
                        row["seq"] = seq
                        _insert_rows(conn, table, [row])
                elif kind == "hunt_messages":
                    for hunt_id, messages in value.items():
                        for seq, raw in enumerate(messages or []):
                            model = model_cls(**raw)
                            _insert_rows(
                                conn,
                                table,
                                [_mapping.hunt_message_to_row(model, hunt_id, seq)],
                            )
                elif kind == "queue":
                    import time as _time

                    for position, chain_id in enumerate(value, start=1):
                        _insert_rows(
                            conn,
                            table,
                            [
                                {
                                    "position": position,
                                    "chain_id": chain_id,
                                    "queued_at": _time.time(),
                                }
                            ],
                        )

            cookie = data.get("session_cookie")
            if cookie:
                import time as _time

                conn.execute(
                    "INSERT INTO kv (key, value, updated_at) VALUES ('session_cookie', ?, ?)",
                    (_db.to_json(cookie), _time.time()),
                )

            report: dict[str, tuple[int, int]] = {}
            for table, (key, kind, _model_cls) in _TABLE_SPECS.items():
                expected = _expected_count(data, key, kind)
                actual = _data_row_count(conn, table)
                report[table] = (expected, actual)
            expected_kv = 1 if cookie else 0
            actual_kv = _data_row_count(conn, "kv")
            report["kv"] = (expected_kv, actual_kv)
            mismatches = {
                table: counts
                for table, counts in report.items()
                if counts[0] != counts[1]
            }
            if mismatches:
                raise RuntimeError(
                    "migrazione annullata, conteggi non coincidenti (JSON, DB): "
                    + ", ".join(
                        f"{table}={expected}/{actual}"
                        for table, (expected, actual) in sorted(mismatches.items())
                    )
                )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    finally:
        conn.close()
    return report


def _print_report(report: dict[str, tuple[int, int]]) -> None:
    print("Migrazione snapshot -> SQLite: conteggi per tabella (JSON, DB)")
    for table in sorted(report):
        expected, actual = report[table]
        print(f"  {table:<24} {expected:>6}  {actual:>6}")


def migrate_if_needed(db_path: str | None = None, *, verbose: bool = False) -> bool:
    path = _db.resolve_db_path(db_path)
    if _db._is_memory_path(path):
        return False
    _db.init_db(path)
    snapshots = _discover_snapshots(path)
    if not snapshots:
        return False

    for snapshot in snapshots:
        conn = _db.get_connection(path)
        try:
            empty = _db_is_empty(conn)
        finally:
            conn.close()
        if not empty:
            logger.info(
                "db_migrate: DB %s già popolato, snapshot %s non importato",
                path,
                snapshot,
            )
            return False

        logger.info("db_migrate: importo %s in %s", snapshot, path)
        report = import_snapshot(path, snapshot)
        _print_report(report)
        renamed = f"{snapshot}.migrated"
        if os.path.exists(renamed):
            base = renamed
            index = 1
            while os.path.exists(f"{base}.{index}"):
                index += 1
            renamed = f"{base}.{index}"
        os.replace(snapshot, renamed)
        logger.info("db_migrate: snapshot rinominato in %s", renamed)
        print(f"Snapshot rinominato: {snapshot} -> {renamed}")
        return True
    return False


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    migrated = migrate_if_needed(verbose=True)
    if not migrated:
        print("Nessuna migrazione necessaria (DB già popolato o snapshot assente).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
