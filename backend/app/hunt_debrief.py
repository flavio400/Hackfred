from __future__ import annotations

from typing import Optional

from .models import CapabilityStatus, ChainStatus
from .store import store


def _known_gated_tool_names_by_category() -> dict[str, set[str]]:
    try:
        from .tools.registry import openai_tool_schemas
    except Exception:
        return {"recon": set(), "offensive": set()}

    result: dict[str, set[str]] = {}
    for category in ("recon", "offensive"):
        try:
            schemas = openai_tool_schemas(categories={category})
        except Exception:
            result[category] = set()
            continue
        result[category] = {
            schema["function"]["name"]
            for schema in schemas
            if isinstance(schema, dict) and "function" in schema
        }
    return result


def _nodes_by_capability_type(hunt_id: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for n in store.list_capability_nodes(hunt_id=hunt_id):
        key = n.capability_type.value
        counts[key] = counts.get(key, 0) + 1
    return counts


def _nodes_by_status(hunt_id: str) -> dict[str, int]:
    counts = {s.value: 0 for s in CapabilityStatus}
    for n in store.list_capability_nodes(hunt_id=hunt_id):
        counts[n.status.value] = counts.get(n.status.value, 0) + 1
    return counts


def _chains_by_status(hunt_id: str) -> dict[str, int]:
    counts = {s.value: 0 for s in ChainStatus}
    for c in store.list_chains(hunt_id=hunt_id):
        counts[c.status.value] = counts.get(c.status.value, 0) + 1
    return counts


def build_hunt_debrief(hunt_id: str) -> dict:
    hunt = store.get_hunt(hunt_id)
    if hunt is None:
        return {"error": f"hunt '{hunt_id}' non trovata"}

    nodes_by_type = _nodes_by_capability_type(hunt_id)
    nodes_by_status = _nodes_by_status(hunt_id)
    chains_by_status = _chains_by_status(hunt_id)

    return {
        "hunt_id": hunt.id,
        "status": hunt.status.value,
        "origin": hunt.origin,
        "target": hunt.target,
        "iteration": hunt.iteration,
        "checkpoints_count": len(store.list_hunt_checkpoints(hunt_id)),
        "tool_coverage": {
            "tool_usage": dict(sorted(hunt.tool_usage.items())),
            "tools_never_called": {
                category: sorted(
                    name for name in names if hunt.tool_usage.get(name, 0) == 0
                )
                for category, names in _known_gated_tool_names_by_category().items()
            },
        },
        "capability_graph": {
            "total": sum(nodes_by_status.values()),
            "by_capability_type": nodes_by_type,
            "by_status": nodes_by_status,
        },
        "chains": {
            "total": sum(chains_by_status.values()),
            "by_status": chains_by_status,
        },
    }
