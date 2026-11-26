

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.models import (  # noqa: E402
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
    EvidenceBundle,
    HopVerificationOutcome,
    HuntCheckpoint,
    HuntRun,
    HuntStatus,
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
    TestBatchCandidateStatus,
    UploadedFile,
)
from app.db_mapping import MODEL_TABLES, from_row, to_row  # noqa: E402


def _check(name: str, cond: bool, detail: str = "") -> None:
    if not cond:
        raise AssertionError(f"{name}: {detail}")
    print(f"  ok  {name}")


def _roundtrip(model, name: str, ignore: set[str] | None = None) -> None:
    row = to_row(model)
    rebuilt = from_row(type(model), row)
    a = model.model_dump()
    b = rebuilt.model_dump()
    ignore = ignore or set()
    diffs = [
        k for k in set(a) | set(b)
        if k not in ignore and a.get(k) != b.get(k)
    ]
    _check(f"{name} round-trip", not diffs, f"campi divergenti: {diffs}")


def instances() -> dict:
    hunt = HuntRun(
        origin="url",
        origin_ref="http://target.local",
        target="http://target.local",
        status=HuntStatus.PAUSED,
        iteration=7,
        pending_operation_ids=["op_1", "op_2"],
        pending_batch={"tool_call_id": "tc_1", "results": {"t.local": {"ok": True}}},
        tool_usage={"nmap": 2, "dirsearch": 1},
        attached_file_ids=["file_1"],
        seeded_file_ids=["file_1"],
    )
    checkpoint = HuntCheckpoint(
        hunt_id=hunt.id, iteration=7,
        summary="recon iniziale fatta, proseguire con dirsearch su /admin")
    message = ChatMessage(
        role="assistant", content="procedo con la ricognizione",
        tool_calls=[{"id": "tc_1", "function": {"name": "nmap", "arguments": "{}"}}],
        tool_call_id=None,
    )
    operation = Operation(
        tool_name="nmap", category="recon",
        args={"target": "target.local", "-p": "1-1000"},
        description="port scan iniziale",
        status=OperationStatus.DONE, hunt_id=hunt.id,
        result={"open_ports": [80, 443]},
    )
    node = CapabilityNode(
        hunt_id=hunt.id, capability_type=CapabilityType.SSRF,
        target="http://target.local/api/fetch",
        params={"param": "url", "method": "POST"},
        evidence="request#0: POST /api/fetch?url=http://internal",
        confidence=4, source="auto", status=CapabilityStatus.CONFIRMED,
    )
    node2 = CapabilityNode(
        hunt_id=hunt.id, capability_type=CapabilityType.FILE_READ,
        target="http://target.local/download",
        evidence="request#1: GET /download?path=../../etc/passwd",
        confidence=3,
    )
    edge = CapabilityEdge(
        hunt_id=hunt.id, source_node_id=node.id, target_node_id=node2.id,
        technique_id="tech_ssrf_to_lfi",
    )
    chain = Chain(
        hunt_id=hunt.id,
        nodes=[node, node2],
        edges=[edge],
        technique_ids=["tech_ssrf_to_lfi"],
        score=8.5,
        score_detail={"why": "catena corta con impatto alto"},
        status=ChainStatus.APPROVED,
        budget=ChainBudget(max_requests=50, max_duration_seconds=120.0),
    )
    batch = ChainBatch(
        chain_ids=[chain.id],
        status=ChainBatchStatus.APPROVED,
        aggregate_budget=ChainBudget(max_requests=100),
    )
    replay_entry = ReplayLogEntry(
        chain_id=chain.id, hop_index=0,
        request={"method": "POST", "url": "http://target.local/api/fetch",
                 "body": "url=http://internal"},
        response={"status": 200, "body": "fetched"},
        verification_outcome=HopVerificationOutcome.SUCCESS,
    )
    stats = TechniqueStats(technique_id="tech_ssrf_to_lfi", successes=3, failures=1)
    oob = OutOfBandCallback(
        token="tok_abc123", chain_id=chain.id, edge_id=edge.id,
        raw={"source_ip": "10.0.0.5", "user_agent": "curl/8.0"},
    )
    bundle = EvidenceBundle(
        chain_id=chain.id, hunt_id=hunt.id,
        chain_status=ChainStatus.CONFIRMED, chain_score=chain.score,
        chain_score_detail=chain.score_detail,
        nodes=[node, node2], edges=[edge],
        technique_ids=["tech_ssrf_to_lfi"],
        hops=[], reroutes=[],
        bundle_sha256="deadbeef" * 8,
    )
    asset = SiteAsset(
        host="target.local", scheme="https", port=8443, path="/admin",
        url="https://target.local:8443/admin", status_code=200,
        title="Admin", technologies=["nginx"], methods=["GET", "POST"],
        params=["id"], source_tools=["httpx"],
    )
    scope = ScopeTarget(pattern="*.target.local", note="engagement acme")
    uploaded = UploadedFile(
        filename="burp_export.xml", path="/app/storage/uploads/burp_export.xml",
        size=20480, content_type="application/xml", kind="http_dump",
        parsed=True, analysis_summary="3 richieste, 1 SSRF",
        analysis_signals=[{"target": "http://target.local/api/fetch",
                           "vector_type": "ssrf", "endpoint": "/api/fetch"}],
    )
    capture = RawCapture(
        source_path="/app/storage/fast_capture/scan_out.txt",
        file_mtime=1700000000.0,
        content_hash="a" * 64,
        size_bytes=4096,
        raw_text="$ nmap -p- target.local\n80/tcp open http\n443/tcp open https",
        filtered_text="80/tcp open http\n443/tcp open https",
        filters_applied=["shell_prompt(x1)"],
        status="analyzed",
        analysis_summary="port scan con 2 porte aperte",
        capability_node_candidates=[],
        retry_count=0,
    )
    draft = TechniqueDraft(
        source=TechniqueDraftSource(
            kind="orphan_node",
            capability_node_id=node.id,
            hunt_id=hunt.id,
            capability_type=CapabilityType.SSRF,
            params={"param": "url"},
        ),
        status=TechniqueDraftStatus.PROPOSED,
    )
    attempt = TechniqueAttempt(
        hunt_id=hunt.id, chain_id=chain.id, node_id=node.id,
        node_key="ssrf|target.local/api/fetch|{}", technique_id="tech_ssrf_to_lfi",
        hop_index=0, target=node.target, outcome=HopVerificationOutcome.SUCCESS,
    )
    stack_stats = TechniqueStackStats(
        technique_id="tech_ssrf_to_lfi", stack="nginx|php", successes=2, failures=1,
    )
    feedback = OperatorFeedback(
        hunt_id=hunt.id, kind="test_batch", ref_id="cand_x", decision="denied",
        reason="fuori contesto", target="target.local", subject_node_id=node.id,
    )
    candidate = TestBatchCandidate(
        hunt_id=hunt.id, target="target.local", tool_name="dirsearch",
        args={"url": "http://target.local", "wordlist": "/usr/share/wordlists/dirsearch/db/dicc.txt"},
        rationale="endpoint /admin individuato nel sitemap: fuzzing path",
        status=TestBatchCandidateStatus.PROPOSED,
    )
    return {
        HuntRun: hunt,
        HuntCheckpoint: checkpoint,
        ChatMessage: message,
        Operation: operation,
        CapabilityNode: node,
        CapabilityEdge: edge,
        Chain: chain,
        ChainBatch: batch,
        ReplayLogEntry: replay_entry,
        TechniqueStats: stats,
        TechniqueAttempt: attempt,
        TechniqueStackStats: stack_stats,
        OperatorFeedback: feedback,
        OutOfBandCallback: oob,
        EvidenceBundle: bundle,
        SiteAsset: asset,
        ScopeTarget: scope,
        UploadedFile: uploaded,
        RawCapture: capture,
        TechniqueDraft: draft,
        TestBatchCandidate: candidate,
    }


def main() -> None:
    print("Registro MODEL_TABLES:")
    models = instances()
    _check("registro copre tutti i modelli del test",
           set(models) == set(MODEL_TABLES),
           f"mancanti: {set(models) ^ set(MODEL_TABLES)}")

    for cls, model in models.items():
        print(f"- {cls.__name__} -> {MODEL_TABLES[cls]['table']}")
        _roundtrip(model, cls.__name__)

    row = to_row(instances()[CapabilityNode])
    _check("enum -> value (capability_type)", row["capability_type"] == "ssrf")
    _check("dict -> JSON string (params)",
           isinstance(row["params_json"], str) and '"param"' in row["params_json"])
    _check("target_canonical presente", row["target_canonical"] == "target.local/api/fetch")

    row = to_row(instances()[SiteAsset])
    _check("sitemap dedup_key canonica", row["dedup_key"] == "target.local:8443/admin")

    row = to_row(instances()[RawCapture])
    _check("raw_captures keyed-by-hash", row["capture_hash"] == "a" * 64)

    row = to_row(instances()[TechniqueStats])
    _check("technique_stats proiezioni scalari",
           row["success_count"] == 3 and row["failure_count"] == 1)

    rebuilt = from_row(TechniqueStats, {
        "technique_id": "tech_x", "success_count": 2, "failure_count": 0,
        "payload_json": None, "updated_at": 0.0,
    })
    _check("technique_stats fallback da colonne scalari",
           rebuilt.successes == 2 and rebuilt.failures == 0)

    msg = instances()[ChatMessage]
    row = to_row(msg)
    rebuilt = from_row(ChatMessage, {**row, "seq": 0})
    _check("ChatMessage round-trip", rebuilt.tool_calls == msg.tool_calls)

    print("\nTUTTI I TEST PASSATONI ✔")


if __name__ == "__main__":
    main()
