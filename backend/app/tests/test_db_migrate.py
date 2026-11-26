
from __future__ import annotations

import json
import os
import tempfile

from app import db
from app import db_migrate
from app.models import (
    CapabilityNode,
    CapabilityType,
    ChatMessage,
    HuntRun,
    Operation,
    SiteAsset,
)


def _sample_snapshot() -> dict:
    hunt = HuntRun(origin="url", origin_ref="https://target.local", target="target.local")
    node = CapabilityNode(
        hunt_id=hunt.id,
        capability_type=CapabilityType.SSRF,
        target="https://target.local/api/fetch",
    )
    operation = Operation(
        tool_name="http_request",
        category="recon",
        args={"url": "https://target.local/"},
        description="probe",
        hunt_id=hunt.id,
    )
    asset = SiteAsset(host="target.local", scheme="https", path="/admin")
    message = ChatMessage(role="user", content="ciao")
    hunt_message = ChatMessage(role="assistant", content="risposta")

    return {
        "hunts": {hunt.id: hunt.model_dump(mode="json")},
        "capability_nodes": {node.id: node.model_dump(mode="json")},
        "operations": {operation.id: operation.model_dump(mode="json")},
        "sitemap": {
            "target.local/admin": asset.model_dump(mode="json"),
        },
        "messages": [message.model_dump(mode="json")],
        "hunt_messages": {
            hunt.id: [hunt_message.model_dump(mode="json")],
        },
        "session_cookie": {"name": "sid", "value": "abc"},
    }


def _write_snapshot(directory: str) -> tuple[str, str]:
    db_path = os.path.join(directory, "test.db")
    snapshot_path = os.path.join(directory, "test_snapshot.json")
    with open(snapshot_path, "w", encoding="utf-8") as fh:
        json.dump(_sample_snapshot(), fh)
    return db_path, snapshot_path


def test_migrate_if_needed_imports_renames_and_is_idempotent() -> None:
    with tempfile.TemporaryDirectory(prefix="hackfred_migrate_test_") as directory:
        db_path, snapshot_path = _write_snapshot(directory)

        assert db_migrate.migrate_if_needed(db_path) is True

        assert not os.path.exists(snapshot_path)
        migrated = snapshot_path + ".migrated"
        assert os.path.exists(migrated)

        conn = db.get_connection(db_path)
        try:
            assert conn.execute("SELECT COUNT(*) FROM hunts").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM capability_nodes").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM operations").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM sitemap").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM hunt_messages").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM kv").fetchone()[0] == 1
        finally:
            conn.close()

        assert db_migrate.migrate_if_needed(db_path) is False


def test_migrate_skips_when_db_already_populated() -> None:
    with tempfile.TemporaryDirectory(prefix="hackfred_migrate_test_") as directory:
        db_path, snapshot_path = _write_snapshot(directory)
        db.init_db(db_path)
        conn = db.get_connection(db_path)
        try:
            conn.execute(
                "INSERT INTO hunts (id, origin, origin_ref, target, status, "
                "created_at, updated_at) "
                "VALUES ('hunt_existing', 'url', 'x', 'x', 'running', 0, 0)"
            )
            conn.commit()
        finally:
            conn.close()

        assert db_migrate.migrate_if_needed(db_path) is False
        assert os.path.exists(snapshot_path)
        assert not os.path.exists(snapshot_path + ".migrated")


def test_import_snapshot_rolls_back_on_count_mismatch() -> None:
    with tempfile.TemporaryDirectory(prefix="hackfred_migrate_test_") as directory:
        db_path, snapshot_path = _write_snapshot(directory)
        db.init_db(db_path)

        conn = db.get_connection(db_path)
        try:
            conn.execute(
                "INSERT INTO hunts (id, origin, origin_ref, target, status, "
                "created_at, updated_at) "
                "VALUES ('hunt_extra', 'url', 'x', 'x', 'running', 0, 0)"
            )
            conn.commit()
        finally:
            conn.close()

        try:
            db_migrate.import_snapshot(db_path, snapshot_path)
        except RuntimeError as exc:
            assert "conteggi non coincidenti" in str(exc)
        else:
            raise AssertionError("import_snapshot avrebbe dovuto fallire")

        conn = db.get_connection(db_path)
        try:
            assert conn.execute("SELECT COUNT(*) FROM hunts").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM capability_nodes").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 0
        finally:
            conn.close()
