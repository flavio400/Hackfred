

from __future__ import annotations

import json
import time
from typing import Any

from .canonical import canonical_target
from .models import (
    CapabilityEdge,
    CapabilityNode,
    Chain,
    ChainBatch,
    ChainBudget,
    ChainStatus,
    ChatMessage,
    EvidenceBundle,
    HuntCheckpoint,
    HuntRun,
    MassAnalysisRun,
    MassAnalysisStatus,
    Operation,
    OperatorFeedback,
    OutOfBandCallback,
    RawCapture,
    ReplayLogEntry,
    ScopeTarget,
    SiteAsset,
    TechniqueAttempt,
    TechniqueDraft,
    TechniqueStackStats,
    TechniqueStats,
    TestBatchCandidate,
    UploadedFile,
)


def _plain(value: Any) -> Any:
    if value is None:
        return None
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        return dump()
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


def _dumps(value: Any) -> str | None:
    if value is None:
        return None
    return json.dumps(_plain(value), default=str, ensure_ascii=False)


def _loads(raw: Any) -> Any:
    if raw is None or isinstance(raw, (dict, list)):
        return raw
    return json.loads(raw)


def _enum_value(value: Any) -> Any:
    if value is None:
        return None
    return value.value if hasattr(value, "value") else value


def _canonical(target: str) -> str:
    return canonical_target(target)



def chat_message_to_row(model: ChatMessage, table: str = "messages") -> dict:
    return {
        "role": model.role,
        "content": model.content,
        "name": model.name,
        "tool_call_id": model.tool_call_id,
        "tool_calls_json": _dumps(model.tool_calls),
        "ts": model.ts,
        "_table": table,
    }


def _chat_message_from_row(row: Any) -> ChatMessage:
    return ChatMessage(
        role=row["role"],
        content=row["content"],
        name=row["name"],
        tool_call_id=row["tool_call_id"],
        tool_calls=_loads(row["tool_calls_json"]),
        ts=row["ts"],
    )


def chat_message_from_row(row: Any) -> ChatMessage:
    return _chat_message_from_row(row)


def hunt_message_to_row(model: ChatMessage, hunt_id: str, seq: int) -> dict:
    row = chat_message_to_row(model)
    row["_table"] = "hunt_messages"
    row["hunt_id"] = hunt_id
    row["seq"] = seq
    return row



def hunt_run_to_row(model: HuntRun) -> dict:
    return {
        "id": model.id,
        "origin": model.origin,
        "origin_ref": model.origin_ref,
        "target": model.target,
        "status": _enum_value(model.status),
        "iteration": model.iteration,
        "pending_operation_ids_json": _dumps(model.pending_operation_ids),
        "pending_batch_json": _dumps(model.pending_batch),
        "pending_test_batch_json": _dumps(model.pending_test_batch),
        "pending_access_matrix_json": _dumps(model.pending_access_matrix),
        "last_checkpoint_id": model.last_checkpoint_id,
        "status_before_resume": _enum_value(model.status_before_resume),
        "tool_usage_json": _dumps(model.tool_usage),
        "attached_file_ids_json": _dumps(model.attached_file_ids),
        "seeded_file_ids_json": _dumps(model.seeded_file_ids),
        "created_at": model.created_at,
        "updated_at": model.updated_at,
    }


def hunt_run_from_row(row: Any) -> HuntRun:
    return HuntRun(
        id=row["id"],
        origin=row["origin"],
        origin_ref=row["origin_ref"],
        target=row["target"],
        status=row["status"],
        iteration=row["iteration"],
        pending_operation_ids=_loads(row["pending_operation_ids_json"]) or [],
        pending_batch=_loads(row["pending_batch_json"]),
        pending_test_batch=_loads(row["pending_test_batch_json"]),
        pending_access_matrix=_loads(row["pending_access_matrix_json"]),
        last_checkpoint_id=row["last_checkpoint_id"],
        status_before_resume=row["status_before_resume"],
        tool_usage=_loads(row["tool_usage_json"]) or {},
        attached_file_ids=_loads(row["attached_file_ids_json"]) or [],
        seeded_file_ids=_loads(row["seeded_file_ids_json"]) or [],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def hunt_checkpoint_to_row(model: HuntCheckpoint) -> dict:
    return {
        "id": model.id,
        "hunt_id": model.hunt_id,
        "iteration": model.iteration,
        "summary": model.summary,
        "created_at": model.created_at,
    }


def hunt_checkpoint_from_row(row: Any) -> HuntCheckpoint:
    return HuntCheckpoint(
        id=row["id"],
        hunt_id=row["hunt_id"],
        iteration=row["iteration"],
        summary=row["summary"],
        created_at=row["created_at"],
    )



def operation_to_row(model: Operation) -> dict:
    return {
        "id": model.id,
        "tool_name": model.tool_name,
        "category": model.category,
        "args_json": _dumps(model.args),
        "description": model.description,
        "status": _enum_value(model.status),
        "created_at": model.created_at,
        "updated_at": model.updated_at,
        "result_json": _dumps(model.result),
        "tool_call_id": model.tool_call_id,
        "hunt_id": model.hunt_id,
    }


def operation_from_row(row: Any) -> Operation:
    return Operation(
        id=row["id"],
        tool_name=row["tool_name"],
        category=row["category"],
        args=_loads(row["args_json"]) or {},
        description=row["description"],
        status=row["status"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        result=_loads(row["result_json"]),
        tool_call_id=row["tool_call_id"],
        hunt_id=row["hunt_id"],
    )



def capability_node_to_row(model: CapabilityNode) -> dict:
    return {
        "id": model.id,
        "hunt_id": model.hunt_id,
        "capability_type": _enum_value(model.capability_type),
        "target": model.target,
        "target_canonical": _canonical(model.target),
        "params_json": _dumps(model.params),
        "evidence": model.evidence,
        "confidence": model.confidence,
        "observed_at": model.observed_at,
        "source": model.source,
        "status": _enum_value(model.status),
    }


def capability_node_from_row(row: Any) -> CapabilityNode:
    return CapabilityNode(
        id=row["id"],
        hunt_id=row["hunt_id"],
        capability_type=row["capability_type"],
        target=row["target"],
        params=_loads(row["params_json"]) or {},
        evidence=row["evidence"],
        confidence=row["confidence"],
        observed_at=row["observed_at"],
        source=row["source"],
        status=row["status"],
    )


def capability_edge_to_row(model: CapabilityEdge) -> dict:
    return {
        "id": model.id,
        "hunt_id": model.hunt_id,
        "source_node_id": model.source_node_id,
        "target_node_id": model.target_node_id,
        "technique_id": model.technique_id,
        "created_at": model.created_at,
    }


def capability_edge_from_row(row: Any) -> CapabilityEdge:
    return CapabilityEdge(
        id=row["id"],
        hunt_id=row["hunt_id"],
        source_node_id=row["source_node_id"],
        target_node_id=row["target_node_id"],
        technique_id=row["technique_id"],
        created_at=row["created_at"],
    )



def chain_to_row(model: Chain) -> dict:
    return {
        "id": model.id,
        "hunt_id": model.hunt_id,
        "nodes_json": _dumps(model.nodes),
        "edges_json": _dumps(model.edges),
        "technique_ids_json": _dumps(model.technique_ids),
        "score": model.score,
        "score_detail_json": _dumps(model.score_detail),
        "status": _enum_value(model.status),
        "budget_json": _dumps(model.budget),
        "failure_reason": model.failure_reason,
        "created_at": model.created_at,
        "updated_at": model.updated_at,
    }


def chain_from_row(row: Any) -> Chain:
    return Chain(
        id=row["id"],
        hunt_id=row["hunt_id"],
        nodes=_loads(row["nodes_json"]) or [],
        edges=_loads(row["edges_json"]) or [],
        technique_ids=_loads(row["technique_ids_json"]) or [],
        score=row["score"],
        score_detail=_loads(row["score_detail_json"]) or {},
        status=row["status"],
        budget=_loads(row["budget_json"]),
        failure_reason=row["failure_reason"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def chain_batch_to_row(model: ChainBatch) -> dict:
    return {
        "id": model.id,
        "chain_ids_json": _dumps(model.chain_ids),
        "status": _enum_value(model.status),
        "aggregate_budget_json": _dumps(model.aggregate_budget),
        "created_at": model.created_at,
        "updated_at": model.updated_at,
    }


def chain_batch_from_row(row: Any) -> ChainBatch:
    return ChainBatch(
        id=row["id"],
        chain_ids=_loads(row["chain_ids_json"]) or [],
        status=row["status"],
        aggregate_budget=_loads(row["aggregate_budget_json"]) or ChainBudget(),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )



def replay_log_entry_to_row(model: ReplayLogEntry) -> dict:
    return {
        "id": model.id,
        "chain_id": model.chain_id,
        "payload_json": _dumps(model.model_dump()),
        "hop_index": model.hop_index,
        "created_at": model.timestamp,
    }


def replay_log_entry_from_row(row: Any) -> ReplayLogEntry:
    return ReplayLogEntry(**_loads(row["payload_json"]))


def technique_stats_to_row(model: TechniqueStats) -> dict:
    return {
        "technique_id": model.technique_id,
        "success_count": model.successes,
        "failure_count": model.failures,
        "payload_json": _dumps(model.model_dump()),
        "updated_at": time.time(),
    }
def technique_stats_from_row(row: Any) -> TechniqueStats:
    payload = _loads(row["payload_json"])
    if payload:
        return TechniqueStats(**payload)
    return TechniqueStats(
        technique_id=row["technique_id"],
        successes=row["success_count"],
        failures=row["failure_count"],
    )


def technique_attempt_to_row(model: TechniqueAttempt) -> dict:
    return {
        "id": model.id,
        "hunt_id": model.hunt_id,
        "chain_id": model.chain_id,
        "node_id": model.node_id,
        "node_key": model.node_key,
        "technique_id": model.technique_id,
        "hop_index": model.hop_index,
        "outcome": model.outcome.value,
        "payload_json": _dumps(model.model_dump()),
        "created_at": model.created_at,
    }


def technique_attempt_from_row(row: Any) -> TechniqueAttempt:
    return TechniqueAttempt(**_loads(row["payload_json"]))


def technique_stack_stats_to_row(model: TechniqueStackStats) -> dict:
    return {
        "stats_key": f"{model.technique_id}|{model.stack}",
        "technique_id": model.technique_id,
        "stack": model.stack,
        "success_count": model.successes,
        "failure_count": model.failures,
        "payload_json": _dumps(model.model_dump()),
        "updated_at": time.time(),
    }


def technique_stack_stats_from_row(row: Any) -> TechniqueStackStats:
    payload = _loads(row["payload_json"])
    if payload:
        return TechniqueStackStats(**payload)
    return TechniqueStackStats(
        technique_id=row["technique_id"],
        stack=row["stack"],
        successes=row["success_count"],
        failures=row["failure_count"],
    )


def operator_feedback_to_row(model: OperatorFeedback) -> dict:
    return {
        "id": model.id,
        "hunt_id": model.hunt_id,
        "kind": model.kind,
        "ref_id": model.ref_id,
        "decision": model.decision,
        "reason": model.reason,
        "payload_json": _dumps(model.model_dump()),
        "created_at": model.created_at,
    }


def operator_feedback_from_row(row: Any) -> OperatorFeedback:
    return OperatorFeedback(**_loads(row["payload_json"]))


def oob_callback_to_row(model: OutOfBandCallback) -> dict:
    return {
        "token": model.token,
        "chain_id": model.chain_id,
        "edge_id": model.edge_id,
        "payload_json": _dumps(model.model_dump()),
        "created_at": model.received_at,
    }


def oob_callback_from_row(row: Any) -> OutOfBandCallback:
    return OutOfBandCallback(**_loads(row["payload_json"]))


def evidence_bundle_to_row(model: EvidenceBundle) -> dict:
    return {
        "id": model.id,
        "chain_id": model.chain_id,
        "payload_json": _dumps(model.model_dump()),
        "created_at": model.generated_at,
    }


def evidence_bundle_from_row(row: Any) -> EvidenceBundle:
    return EvidenceBundle(**_loads(row["payload_json"]))



def site_asset_to_row(model: SiteAsset) -> dict:
    key_source = model.url or (
        f"{model.scheme or 'http'}://{model.host}"
        + (f":{model.port}" if model.port else "")
        + (model.path or "")
    )
    return {
        "dedup_key": canonical_target(key_source),
        "payload_json": _dumps(model.model_dump()),
        "created_at": model.first_seen,
    }


def site_asset_from_row(row: Any) -> SiteAsset:
    return SiteAsset(**_loads(row["payload_json"]))


def scope_target_to_row(model: ScopeTarget) -> dict:
    return {
        "id": model.id,
        "payload_json": _dumps(model.model_dump()),
        "created_at": model.created_at,
    }


def scope_target_from_row(row: Any) -> ScopeTarget:
    return ScopeTarget(**_loads(row["payload_json"]))


def uploaded_file_to_row(model: UploadedFile) -> dict:
    return {
        "id": model.id,
        "kind": model.kind,
        "filename": model.filename,
        "analysis_summary": model.analysis_summary,
        "analysis_signals_json": _dumps(model.analysis_signals),
        "payload_json": _dumps(model.model_dump()),
        "created_at": model.uploaded_at,
    }


def uploaded_file_from_row(row: Any) -> UploadedFile:
    return UploadedFile(**_loads(row["payload_json"]))


def raw_capture_to_row(model: RawCapture) -> dict:
    return {
        "id": model.id,
        "capture_hash": model.content_hash,
        "retry_count": model.retry_count,
        "status": model.status,
        "payload_json": _dumps(model.model_dump()),
        "created_at": model.captured_at,
    }


def raw_capture_from_row(row: Any) -> RawCapture:
    return RawCapture(**_loads(row["payload_json"]))



def technique_draft_to_row(model: TechniqueDraft) -> dict:
    return {
        "id": model.id,
        "status": _enum_value(model.status),
        "payload_json": _dumps(model.model_dump()),
        "created_at": model.created_at,
        "updated_at": model.updated_at,
    }


def technique_draft_from_row(row: Any) -> TechniqueDraft:
    return TechniqueDraft(**_loads(row["payload_json"]))


def test_batch_candidate_to_row(model: TestBatchCandidate) -> dict:
    return {
        "id": model.id,
        "hunt_id": model.hunt_id,
        "target": model.target,
        "tool_name": model.tool_name,
        "args_json": _dumps(model.args),
        "rationale": model.rationale,
        "status": _enum_value(model.status),
        "operation_id": model.operation_id,
        "result_preview_json": _dumps(model.result_preview),
        "subject_node_id": model.subject_node_id,
        "created_at": model.created_at,
        "updated_at": model.updated_at,
    }


def test_batch_candidate_from_row(row: Any) -> TestBatchCandidate:
    return TestBatchCandidate(
        id=row["id"],
        hunt_id=row["hunt_id"],
        target=row["target"],
        tool_name=row["tool_name"],
        args=_loads(row["args_json"]) or {},
        rationale=row["rationale"],
        status=row["status"],
        operation_id=row["operation_id"],
        result_preview=_loads(row["result_preview_json"]),
        subject_node_id=(
            row["subject_node_id"]
            if "subject_node_id" in row.keys() and row["subject_node_id"]
            else ""
        ),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )



def mass_analysis_run_to_row(model: MassAnalysisRun) -> dict:
    return {
        "id": model.id,
        "directory": model.directory,
        "status": _enum_value(model.status),
        "current_index": model.current_index,
        "total_files": model.total_files,
        "processed_files_json": _dumps(model.processed_files),
        "files_json": _dumps(model.files),
        "nodes_created": model.nodes_created,
        "created_at": model.created_at,
        "updated_at": model.updated_at,
        "error_message": model.error_message,
        "recursive": 1 if model.recursive else 0,
        "file_types_json": _dumps(model.file_types),
        "hunt_id": model.hunt_id,
        "file_results_json": _dumps(model.file_results),
        "final_report": model.final_report,
        "final_report_generated_at": model.final_report_generated_at,
        "final_report_partial": 1 if model.final_report_partial else 0,
    }


def mass_analysis_run_from_row(row: Any) -> MassAnalysisRun:
    return MassAnalysisRun(
        id=row["id"],
        directory=row["directory"],
        status=row["status"],
        current_index=row["current_index"],
        total_files=row["total_files"],
        processed_files=_loads(row["processed_files_json"]) or [],
        files=_loads(row["files_json"]) or [],
        nodes_created=row["nodes_created"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        error_message=row["error_message"],
        recursive=bool(row["recursive"]),
        file_types=_loads(row["file_types_json"]) or [],
        hunt_id=row["hunt_id"],
        file_results=_loads(row["file_results_json"]) or [],
        final_report=row["final_report"],
        final_report_generated_at=row["final_report_generated_at"],
        final_report_partial=bool(row["final_report_partial"]),
    )



ModelLike = Any

MODEL_TABLES: dict[type, dict[str, Any]] = {
    HuntRun: {"table": "hunts", "to_row": hunt_run_to_row, "from_row": hunt_run_from_row},
    MassAnalysisRun: {"table": "mass_analysis_runs", "to_row": mass_analysis_run_to_row, "from_row": mass_analysis_run_from_row},
    HuntCheckpoint: {"table": "hunt_checkpoints", "to_row": hunt_checkpoint_to_row, "from_row": hunt_checkpoint_from_row},
    Operation: {"table": "operations", "to_row": operation_to_row, "from_row": operation_from_row},
    CapabilityNode: {"table": "capability_nodes", "to_row": capability_node_to_row, "from_row": capability_node_from_row},
    CapabilityEdge: {"table": "capability_edges", "to_row": capability_edge_to_row, "from_row": capability_edge_from_row},
    Chain: {"table": "chains", "to_row": chain_to_row, "from_row": chain_from_row},
    ChainBatch: {"table": "chain_batches", "to_row": chain_batch_to_row, "from_row": chain_batch_from_row},
    ReplayLogEntry: {"table": "replay_log", "to_row": replay_log_entry_to_row, "from_row": replay_log_entry_from_row},
    TechniqueStats: {"table": "technique_stats", "to_row": technique_stats_to_row, "from_row": technique_stats_from_row},
    TechniqueAttempt: {"table": "technique_attempts", "to_row": technique_attempt_to_row, "from_row": technique_attempt_from_row},
    TechniqueStackStats: {"table": "technique_stack_stats", "to_row": technique_stack_stats_to_row, "from_row": technique_stack_stats_from_row},
    OperatorFeedback: {"table": "operator_feedback", "to_row": operator_feedback_to_row, "from_row": operator_feedback_from_row},
    OutOfBandCallback: {"table": "oob_callbacks", "to_row": oob_callback_to_row, "from_row": oob_callback_from_row},
    EvidenceBundle: {"table": "evidence_bundles", "to_row": evidence_bundle_to_row, "from_row": evidence_bundle_from_row},
    SiteAsset: {"table": "sitemap", "to_row": site_asset_to_row, "from_row": site_asset_from_row},
    ScopeTarget: {"table": "scope_targets", "to_row": scope_target_to_row, "from_row": scope_target_from_row},
    UploadedFile: {"table": "files", "to_row": uploaded_file_to_row, "from_row": uploaded_file_from_row},
    RawCapture: {"table": "raw_captures", "to_row": raw_capture_to_row, "from_row": raw_capture_from_row},
    TechniqueDraft: {"table": "technique_drafts", "to_row": technique_draft_to_row, "from_row": technique_draft_from_row},
    TestBatchCandidate: {"table": "test_batch_candidates", "to_row": test_batch_candidate_to_row, "from_row": test_batch_candidate_from_row},
    ChatMessage: {"table": "messages", "to_row": chat_message_to_row, "from_row": _chat_message_from_row},
}


def to_row(model: ModelLike) -> dict:
    entry = MODEL_TABLES.get(type(model))
    if entry is None:
        raise TypeError(f"nessun mapping registrato per {type(model).__name__}")
    return entry["to_row"](model)


def from_row(model_cls: type, row: Any) -> Any:
    entry = MODEL_TABLES.get(model_cls)
    if entry is None:
        raise TypeError(f"nessun mapping registrato per {model_cls.__name__}")
    return entry["from_row"](row)
