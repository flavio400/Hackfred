
import time

from app.models import (
    CapabilityNode,
    CapabilityStatus,
    CapabilityType,
    ChatMessage,
    HopVerificationOutcome,
    HuntRun,
    Operation,
    RawCapture,
    TechniqueAttempt,
    UploadedFile,
)
from app.store import (
    _CROSS_HUNT_MEMORY_TABLES,
    _PROJECT_MEMORY_TABLES,
    store_for_tests,
)


def _seed_cross_hunt_memory(store) -> None:
    store.record_technique_outcome("tech_demo", HopVerificationOutcome.SUCCESS)
    store.record_technique_outcome("tech_demo", HopVerificationOutcome.FAILURE)
    store.record_technique_stack_outcome(
        "tech_demo", "nginx|php", HopVerificationOutcome.SUCCESS
    )
    store.record_technique_attempt(
        TechniqueAttempt(hunt_id="hunt_old", chain_id="chain_old", technique_id="tech_demo")
    )


def _seed_project_memory(store) -> None:
    store.add_hunt(HuntRun(origin="url", origin_ref="https://example.test", target="example.test"))
    store.add_message(ChatMessage(role="user", content="vecchia chat"))
    store.add_file(
        UploadedFile(
            filename="old.txt",
            path="/tmp/old.txt",
            size=1,
            content_type="text/plain",
        )
    )
    store.add_operation(
        Operation(tool_name="dig", category="recon", args={}, description="vecchia op")
    )


def _row_count(store, table: str) -> int:
    return int(store._sql_rows(f'SELECT COUNT(*) AS n FROM "{table}"')[0]["n"])


def test_reset_project_memory_keeps_cross_hunt():
    store = store_for_tests()
    _seed_cross_hunt_memory(store)
    _seed_project_memory(store)

    result = store.reset_project_memory()

    assert result["cross_hunt_preserved"] == list(_CROSS_HUNT_MEMORY_TABLES)
    assert store.get_technique_stats("tech_demo").successes == 1
    assert store.get_technique_stack_stats("tech_demo", "nginx|php").successes == 1
    assert len(store.list_technique_attempts()) == 1

    for table in _PROJECT_MEMORY_TABLES:
        assert _row_count(store, table) == 0, f"{table} non è stata svuotata"

    assert _row_count(store, "schema_migrations") > 0


def test_reset_all_memory_clears_cross_hunt_too():
    store = store_for_tests()
    _seed_cross_hunt_memory(store)
    _seed_project_memory(store)

    result = store.reset_all_memory()

    assert result["cross_hunt_preserved"] == []
    assert store.get_technique_stats("tech_demo") is None
    assert store.get_technique_stack_stats("tech_demo", "nginx|php") is None
    assert store.list_technique_attempts() == []

    for table in _PROJECT_MEMORY_TABLES + _CROSS_HUNT_MEMORY_TABLES:
        assert _row_count(store, table) == 0, f"{table} non è stata svuotata"

    assert _row_count(store, "schema_migrations") > 0


def test_start_hunt_from_all_seeds_files_captures_and_cross_hunt(monkeypatch):
    from app import hunt_agent

    store = store_for_tests()
    monkeypatch.setattr(hunt_agent, "store", store)
    monkeypatch.setattr(hunt_agent.settings, "dump_signals_enabled", False)
    captured = {}

    def _fake_run(hunt, on_reasoning=None):
        captured["hunt"] = hunt
        return {"status": "paused", "hunt_id": hunt.id, "summary": "stub"}

    monkeypatch.setattr(hunt_agent, "_run_hunt_segment", _fake_run)

    store.add_file(
        UploadedFile(
            filename="a.xml",
            path="/tmp/a.xml",
            size=1,
            content_type="text/xml",
            analysis_summary="dump analizzato",
            analysis_signals=[
                {
                    "capability_type": "ssrf",
                    "target": "https://a.example/api",
                    "params": {},
                    "confidence": 4,
                    "evidence": "evidenza file",
                }
            ],
        )
    )
    store.add_file(
        UploadedFile(
            filename="b.js",
            path="/tmp/b.js",
            size=1,
            content_type="text/javascript",
            kind="js_library",
        )
    )
    store.add_raw_capture(
        RawCapture(
            source_path="/tmp/cap.txt",
            file_mtime=1,
            content_hash="f" * 64,
            size_bytes=1,
            raw_text="output",
            filtered_text="output",
            status="analyzed",
            analysis_summary="capture analizzata",
            capability_node_candidates=[
                {
                    "capability_type": "credential_leak",
                    "target": "https://cap.example/x",
                    "params": {},
                    "confidence": 3,
                    "evidence": "evidenza capture",
                }
            ],
        )
    )

    old_hunt = HuntRun(origin="url", origin_ref="https://old", target="old")
    store.add_hunt(old_hunt)
    old_node = store.add_capability_node(
        CapabilityNode(
            hunt_id=old_hunt.id,
            capability_type=CapabilityType.CREDENTIAL_LEAK,
            target="https://old.example/creds",
            params={},
            evidence="conferma vecchia",
            confidence=5,
            observed_at=time.time(),
            source="manual",
            status=CapabilityStatus.OPEN,
        )
    )
    store.apply_verdict_node_status(
        old_node, CapabilityStatus.CONFIRMED, evidence="conferma vecchia"
    )

    result = hunt_agent.start_hunt_from_all()

    assert result["status"] == "paused"
    hunt = captured["hunt"]
    assert hunt.origin == "all"
    assert len(hunt.attached_file_ids) == 2

    nodes = store.list_capability_nodes(hunt_id=hunt.id)
    assert any(n.source == "analysis" and "a.example" in n.target for n in nodes)
    assert any(n.source == "fast_capture" and "cap.example" in n.target for n in nodes)
    cross = [n for n in nodes if n.source == "cross_hunt"]
    assert cross and "old.example" in cross[0].target
    assert all(n.status == CapabilityStatus.OPEN for n in nodes)
    assert all(n.hunt_id == hunt.id for n in nodes)

    assert len(store.list_hunt_messages(hunt.id)) == 2
