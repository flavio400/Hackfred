from __future__ import annotations

import logging
from typing import Optional

from .coverage_engine import build_coverage_proposal
from .events import emit_event
from .models import CoverageScore

logger = logging.getLogger("hackfred.coverage_scheduler")


def _resolve_store(store):
    if store is not None:
        return store
    from .store import store as _default_store

    return _default_store


def on_node_updated(node_id: str, store=None) -> dict:
    resolved_store = _resolve_store(store)

    node = resolved_store.get_capability_node(node_id)
    if node is None:
        raise ValueError(
            f"coverage_scheduler.on_node_updated: nessun CapabilityNode con "
            f"id {node_id!r} - impossibile risolvere hunt_id per ricalcolare "
            f"la proposta di copertura"
        )

    scores: list[CoverageScore] = build_coverage_proposal(
        node.hunt_id, node_id, store=resolved_store
    )

    entry = resolved_store.set_coverage_proposal(node_id, node.hunt_id, scores)

    emit_event(
        {
            "type": "coverage_proposal_ready",
            "hunt_id": node.hunt_id,
            "node_id": node_id,
            "technique_count": len(scores),
            "top_technique_id": scores[0].technique_id if scores else None,
            "top_score": scores[0].total_score if scores else None,
            "computed_at": entry["computed_at"],
            "scores": [s.model_dump() for s in scores],
        }
    )

    return entry


def register_coverage_scheduler(store=None) -> None:
    resolved_store = _resolve_store(store)
    resolved_store.set_capability_node_sink(
        lambda node_id: on_node_updated(node_id, store=resolved_store)
    )


def unregister_coverage_scheduler(store=None) -> None:
    resolved_store = _resolve_store(store)
    resolved_store.set_capability_node_sink(None)
