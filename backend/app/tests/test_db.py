

from __future__ import annotations

import json
import os
import sys
import tempfile
import time

_TMPDIR = tempfile.mkdtemp(prefix="hackfred_db_test_")
os.environ["DB_PATH"] = os.path.join(_TMPDIR, "test_assistant.db")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import db  # noqa: E402
from app.db import db_connection, get_connection, init_db, to_json  # noqa: E402


def _check(name: str, cond: bool, detail: str = "") -> None:
    if not cond:
        raise AssertionError(f"{name}: {detail}")
    print(f"  ok  {name}")


NOW = time.time()


def test_pragmas() -> None:
    conn = get_connection()
    try:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        _check("journal_mode=wal", str(mode).lower() == "wal", str(mode))
        bt = conn.execute("PRAGMA busy_timeout").fetchone()[0]
        _check("busy_timeout=5000", int(bt) == 5000, str(bt))
        fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        _check("foreign_keys=on", int(fk) == 1, str(fk))
        rowfactory = conn.execute("SELECT 1 AS one").fetchone()
        _check("row_factory=Row", rowfactory["one"] == 1)
    finally:
        conn.close()


def test_schema_migrations() -> None:
    version = init_db()
    _check("init_db ritorna SCHEMA_VERSION", version == db.SCHEMA_VERSION)
    _check("init_db idempotente", init_db() == db.SCHEMA_VERSION)
    with db_connection() as conn:
        rows = conn.execute(
            "SELECT version, name FROM schema_migrations ORDER BY version"
        ).fetchall()
        _check("migrazione 001 registrata",
               len(rows) >= 1 and rows[0]["version"] == 1,
               json.dumps([dict(r) for r in rows]))
        _check("migrazione 002 registrata",
               any(r["version"] == 2 for r in rows),
               json.dumps([dict(r) for r in rows]))
        try:
            conn.execute(
                "INSERT INTO hunt_messages (hunt_id, seq, role, content, ts) "
                "VALUES ('hunt_inesistente', 0, 'user', 'x', ?)", (NOW,))
            enforced = False
        except Exception:
            enforced = True
        _check("FK hunt_messages->hunts enforced", enforced)


def test_kv() -> None:
    with db_connection() as conn:
        conn.execute(
            "INSERT INTO kv (key, value, updated_at) VALUES ('session_cookie', ?, ?)",
            (to_json("sid=abc123"), NOW))
        row = conn.execute(
            "SELECT value FROM kv WHERE key='session_cookie'").fetchone()
        _check("kv round-trip", json.loads(row["value"]) == "sid=abc123")


def test_hunts() -> None:
    with db_connection() as conn:
        conn.execute(
            """INSERT INTO hunts (id, origin, origin_ref, target, status, iteration,
                pending_operation_ids_json, pending_batch_json, pending_test_batch_json,
                pending_access_matrix_json, last_checkpoint_id, status_before_resume,
                tool_usage_json, attached_file_ids_json, seeded_file_ids_json,
                created_at, updated_at)
               VALUES ('hunt_1','url','http://t.local','http://t.local','paused',7,
                '["op_1"]', NULL, NULL, NULL, NULL, NULL,
                '{"nmap":2}', '["file_1"]', '["file_1"]', ?, ?)""", (NOW, NOW))
        row = conn.execute("SELECT * FROM hunts WHERE id='hunt_1'").fetchone()
        _check("hunt scalari", row["iteration"] == 7 and row["status"] == "paused")
        _check("hunt tool_usage JSON",
               json.loads(row["tool_usage_json"]) == {"nmap": 2})
        _check("hunt pending_operation_ids JSON",
               json.loads(row["pending_operation_ids_json"]) == ["op_1"])


def test_hunt_checkpoints() -> None:
    with db_connection() as conn:
        conn.execute(
            "INSERT INTO hunt_checkpoints (id, hunt_id, iteration, summary, created_at) "
            "VALUES ('checkpoint_1','hunt_1',7,'riprendere da recon dirsearch',?)", (NOW,))
        row = conn.execute(
            "SELECT * FROM hunt_checkpoints WHERE id='checkpoint_1'").fetchone()
        _check("checkpoint round-trip",
               row["hunt_id"] == "hunt_1" and row["iteration"] == 7)


def test_message_tables() -> None:
    with db_connection() as conn:
        for table in ("messages", "analyze_messages", "hunt_console_messages"):
            conn.execute(
                f"INSERT INTO {table} (seq, role, content, name, tool_call_id, "
                "tool_calls_json, ts) VALUES (0,'user','ciao',NULL,NULL,NULL,?)",
                (NOW,))
            row = conn.execute(f"SELECT * FROM {table} WHERE seq=0").fetchone()
            _check(f"{table} round-trip", row["role"] == "user" and row["content"] == "ciao")
        conn.execute(
            "INSERT INTO hunt_messages (hunt_id, seq, role, content, tool_calls_json, ts) "
            "VALUES ('hunt_1', 0, 'assistant', 'ok', '[{\"id\":\"tc1\"}]', ?)", (NOW,))
        row = conn.execute(
            "SELECT * FROM hunt_messages WHERE hunt_id='hunt_1' AND seq=0").fetchone()
        _check("hunt_messages round-trip",
               json.loads(row["tool_calls_json"])[0]["id"] == "tc1")


def test_operations() -> None:
    with db_connection() as conn:
        conn.execute(
            """INSERT INTO operations (id, tool_name, category, args_json, description,
               status, created_at, updated_at, result_json, tool_call_id, hunt_id)
               VALUES ('op_1','nmap','recon','{"target":"t.local"}','scan','done',?,?,?,
                       'tc_op1','hunt_1')""", (NOW, NOW, NOW))
        row = conn.execute("SELECT * FROM operations WHERE id='op_1'").fetchone()
        _check("operation round-trip",
               json.loads(row["args_json"]) == {"target": "t.local"}
               and row["status"] == "done" and row["hunt_id"] == "hunt_1")


def test_capability_graph() -> None:
    with db_connection() as conn:
        conn.execute(
            """INSERT INTO capability_nodes (id, hunt_id, capability_type, target,
               target_canonical, params_json, evidence, confidence, observed_at,
               source, status)
               VALUES ('cap_1','hunt_1','ssrf','http://t.local/api',
                       't.local/api','{"param":"url"}','request#0: SSRF',4,?, 'auto',
                       'confirmed')""", (NOW,))
        conn.execute(
            """INSERT INTO capability_nodes (id, hunt_id, capability_type, target,
               target_canonical, params_json, evidence, confidence, observed_at,
               source, status)
               VALUES ('cap_2','hunt_1','file_read','http://t.local/f','t.local/f',
                       '{}','request#1: LFI',3,?, 'manual','open')""", (NOW,))
        conn.execute(
            """INSERT INTO capability_edges (id, hunt_id, source_node_id,
               target_node_id, technique_id, created_at)
               VALUES ('edge_1','hunt_1','cap_1','cap_2','tech_ssrf_to_lfi',?)""", (NOW,))
        try:
            conn.execute(
                """INSERT INTO capability_nodes (id, hunt_id, capability_type, target,
                   target_canonical, params_json, evidence, confidence, observed_at,
                   source, status)
                   VALUES ('cap_3','hunt_1','ssrf','http://T.local/api',
                           't.local/api','{}','dup',3,?, 'auto','open')""", (NOW,))
            dedup = False
        except Exception:
            dedup = True
        _check("dedup (hunt_id,target_canonical,capability_type) enforced", dedup)
        rows = conn.execute(
            "SELECT * FROM capability_edges WHERE hunt_id='hunt_1'").fetchall()
        _check("edge round-trip",
               len(rows) == 1 and rows[0]["technique_id"] == "tech_ssrf_to_lfi")


def test_chains_and_queue() -> None:
    with db_connection() as conn:
        conn.execute(
            """INSERT INTO chains (id, hunt_id, nodes_json, edges_json,
               technique_ids_json, score, score_detail_json, status, budget_json,
               failure_reason, created_at, updated_at)
               VALUES ('chain_1','hunt_1','["cap_1","cap_2"]','["edge_1"]',
                       '["tech_ssrf_to_lfi"]', 8.5, '{"why":"x"}','approved',
                       '{"max_requests":50,"max_duration_seconds":120.0}', NULL, ?, ?)""",
            (NOW, NOW))
        conn.execute(
            "INSERT INTO chain_execution_queue (position, chain_id, queued_at) "
            "VALUES (1,'chain_1',?)", (NOW,))
        row = conn.execute("SELECT * FROM chains WHERE id='chain_1'").fetchone()
        _check("chain round-trip",
               row["score"] == 8.5 and row["status"] == "approved"
               and json.loads(row["budget_json"])["max_requests"] == 50)
        qrow = conn.execute(
            "SELECT chain_id FROM chain_execution_queue ORDER BY position").fetchone()
        _check("queue round-trip", qrow["chain_id"] == "chain_1")
        try:
            conn.execute(
                "INSERT INTO chain_execution_queue (position, chain_id, queued_at) "
                "VALUES (2,'chain_1',?)", (NOW,))
            unique = False
        except Exception:
            unique = True
        _check("queue chain_id UNIQUE enforced", unique)


def test_chain_batches() -> None:
    with db_connection() as conn:
        conn.execute(
            """INSERT INTO chain_batches (id, chain_ids_json, status,
               aggregate_budget_json, created_at, updated_at)
               VALUES ('batch_1','["chain_1"]','proposed',
                       '{"max_requests":100}',?,?)""", (NOW, NOW))
        row = conn.execute(
            "SELECT * FROM chain_batches WHERE id='batch_1'").fetchone()
        _check("chain_batches round-trip",
               json.loads(row["chain_ids_json"]) == ["chain_1"])


def test_technique_drafts() -> None:
    with db_connection() as conn:
        conn.execute(
            """INSERT INTO technique_drafts (id, status, payload_json, created_at,
               updated_at) VALUES ('draft_1','proposed','{"technique_id":"tech_x"}',?,?)""",
            (NOW, NOW))
        row = conn.execute(
            "SELECT * FROM technique_drafts WHERE id='draft_1'").fetchone()
        _check("technique_drafts round-trip",
               json.loads(row["payload_json"])["technique_id"] == "tech_x")


def test_test_batch_candidates() -> None:
    with db_connection() as conn:
        conn.execute(
            """INSERT INTO test_batch_candidates (id, hunt_id, target, tool_name,
               args_json, rationale, status, operation_id, result_preview_json,
               created_at, updated_at)
               VALUES ('cand_1','hunt_1','t.local','nmap','{"target":"t.local"}',
                       'port scan suggerito dai segnali','proposed',NULL,NULL,?,?)""",
            (NOW, NOW))
        row = conn.execute(
            "SELECT * FROM test_batch_candidates WHERE id='cand_1'").fetchone()
        _check("test_batch_candidates round-trip",
               row["status"] == "proposed"
               and json.loads(row["args_json"])["target"] == "t.local")


def test_replay_log_and_stats() -> None:
    with db_connection() as conn:
        conn.execute(
            "INSERT INTO replay_log (id, chain_id, payload_json, created_at) "
            "VALUES ('replay_1','chain_1','{\"hop\":0,\"outcome\":\"SUCCESS\"}',?)",
            (NOW,))
        conn.execute(
            """INSERT INTO technique_stats (technique_id, success_count,
               failure_count, payload_json, updated_at)
               VALUES ('tech_ssrf_to_lfi',3,1,NULL,?)""", (NOW,))
        row = conn.execute(
            "SELECT * FROM replay_log WHERE id='replay_1'").fetchone()
        _check("replay_log round-trip",
               json.loads(row["payload_json"])["outcome"] == "SUCCESS")
        row = conn.execute(
            "SELECT * FROM technique_stats WHERE technique_id='tech_ssrf_to_lfi'").fetchone()
        _check("technique_stats round-trip",
               row["success_count"] == 3 and row["failure_count"] == 1)


def test_oob_callbacks() -> None:
    with db_connection() as conn:
        conn.execute(
            """INSERT INTO oob_callbacks (token, chain_id, edge_id, payload_json,
               created_at) VALUES ('tok_abc','chain_1','edge_1',
               '{"source":"8.8.8.8"}',?)""", (NOW,))
        row = conn.execute(
            "SELECT * FROM oob_callbacks WHERE token='tok_abc'").fetchone()
        _check("oob_callbacks keyed-by-token round-trip",
               row["chain_id"] == "chain_1"
               and json.loads(row["payload_json"])["source"] == "8.8.8.8")


def test_evidence_bundles() -> None:
    with db_connection() as conn:
        conn.execute(
            "INSERT INTO evidence_bundles (id, chain_id, payload_json, created_at) "
            "VALUES ('bundle_1','chain_1','{\"replay_log_ids\":[\"replay_1\"]}',?)",
            (NOW,))
        row = conn.execute(
            "SELECT * FROM evidence_bundles WHERE chain_id='chain_1'").fetchone()
        _check("evidence_bundles round-trip", row["id"] == "bundle_1")
        try:
            conn.execute(
                "INSERT INTO evidence_bundles (id, chain_id, payload_json, created_at) "
                "VALUES ('bundle_2','chain_1','{}',?)", (NOW,))
            unique = False
        except Exception:
            unique = True
        _check("evidence_bundles UNIQUE(chain_id) enforced", unique)


def test_sitemap_scope_files_captures_identities() -> None:
    with db_connection() as conn:
        conn.execute(
            "INSERT INTO sitemap (dedup_key, payload_json, created_at) "
            "VALUES ('t.local/admin','{\"type\":\"endpoint\"}',?)", (NOW,))
        row = conn.execute(
            "SELECT payload_json FROM sitemap WHERE dedup_key='t.local/admin'").fetchone()
        _check("sitemap round-trip", json.loads(row["payload_json"])["type"] == "endpoint")

        conn.execute(
            "INSERT INTO scope_targets (id, payload_json, created_at) "
            "VALUES ('scope_1','{\"value\":\"t.local\",\"kind\":\"domain\"}',?)", (NOW,))
        row = conn.execute(
            "SELECT payload_json FROM scope_targets WHERE id='scope_1'").fetchone()
        _check("scope_targets round-trip",
               json.loads(row["payload_json"])["value"] == "t.local")

        conn.execute(
            """INSERT INTO files (id, kind, filename, analysis_summary,
               analysis_signals_json, payload_json, created_at)
               VALUES ('file_1','http_dump','dump.txt','3 richieste','[]',
               '{"size":1200}',?)""", (NOW,))
        row = conn.execute("SELECT * FROM files WHERE id='file_1'").fetchone()
        _check("files round-trip",
               row["kind"] == "http_dump" and json.loads(row["analysis_signals_json"]) == [])

        conn.execute(
            """INSERT INTO raw_captures (id, capture_hash, retry_count, payload_json,
               created_at) VALUES ('cap_raw_1','abc123',0,'{"text":"..."}',?)""", (NOW,))
        row = conn.execute(
            "SELECT * FROM raw_captures WHERE capture_hash='abc123'").fetchone()
        _check("raw_captures keyed-by-hash round-trip", row["id"] == "cap_raw_1")

        conn.execute(
            """INSERT INTO known_identities (id, name, headers_json, cookies_json,
               notes, payload_json, created_at)
               VALUES ('id_1','admin','{"Authorization":"Bearer x"}','{"sid":"1"}',
               'ruolo amministratore','{}',?)""", (NOW,))
        row = conn.execute(
            "SELECT * FROM known_identities WHERE id='id_1'").fetchone()
        _check("known_identities round-trip",
               json.loads(row["cookies_json"])["sid"] == "1")


def main() -> None:
    print(f"DB di test: {os.environ['DB_PATH']}")
    init_db()
    test_pragmas()
    test_schema_migrations()
    test_kv()
    test_hunts()
    test_hunt_checkpoints()
    test_message_tables()
    test_operations()
    test_capability_graph()
    test_chains_and_queue()
    test_chain_batches()
    test_technique_drafts()
    test_test_batch_candidates()
    test_replay_log_and_stats()
    test_oob_callbacks()
    test_evidence_bundles()
    test_sitemap_scope_files_captures_identities()
    print("\nTUTTI I TEST PASSATONI ✔")


if __name__ == "__main__":
    main()
