from __future__ import annotations

import time
from typing import Any, Optional

from .models import (
    CapabilityEdge,
    CapabilityNode,
    Chain,
    ChainBudget,
    ChainStatus,
)

try:
    from .config import settings as _settings
except Exception:
    _settings = None



DEFAULT_STALE_EVIDENCE_HOURS = 72.0
FRAGILE_CONFIDENCE_THRESHOLD = 2


def _stale_threshold_hours() -> float:
    if _settings is not None and hasattr(_settings, "chain_stale_evidence_hours"):
        try:
            return float(_settings.chain_stale_evidence_hours)
        except (TypeError, ValueError):
            pass
    return DEFAULT_STALE_EVIDENCE_HOURS



BASE_REQUESTS_PER_HOP = 5

FRAGILE_HOP_REQUEST_MULTIPLIER = 2.0

BASE_SECONDS_PER_HOP = 60.0
FRAGILE_HOP_SECONDS_EXTRA = 120.0


def _is_hop_fragile(source_node: Optional[CapabilityNode], now: float) -> bool:
    if source_node is None:
        return False
    stale_threshold_seconds = _stale_threshold_hours() * 3600.0
    is_stale = (now - source_node.observed_at) > stale_threshold_seconds
    is_low_confidence = source_node.confidence <= FRAGILE_CONFIDENCE_THRESHOLD
    return bool(is_stale or is_low_confidence)


def _count_fragile_hops(chain: Chain, now: float) -> int:
    nodes_by_id = {n.id: n for n in chain.nodes}
    count = 0
    for edge in chain.edges:
        source = nodes_by_id.get(edge.source_node_id)
        if _is_hop_fragile(source, now):
            count += 1
    return count


def suggest_chain_budget(chain: Chain, now: Optional[float] = None) -> ChainBudget:
    now = now if now is not None else time.time()
    n_hops = len(chain.edges)

    if n_hops == 0:
        return ChainBudget(
            max_requests=int(BASE_REQUESTS_PER_HOP),
            max_duration_seconds=BASE_SECONDS_PER_HOP,
        )

    n_fragile = _count_fragile_hops(chain, now)
    n_fresh = n_hops - n_fragile

    max_requests = int(
        round(
            n_fresh * BASE_REQUESTS_PER_HOP
            + n_fragile * BASE_REQUESTS_PER_HOP * FRAGILE_HOP_REQUEST_MULTIPLIER
        )
    )
    max_duration_seconds = (
        n_hops * BASE_SECONDS_PER_HOP + n_fragile * FRAGILE_HOP_SECONDS_EXTRA
    )

    return ChainBudget(max_requests=max_requests, max_duration_seconds=max_duration_seconds)




def _lookup_technique(technique_id: str) -> Any:
    try:
        from . import technique_library as _tl
    except Exception:
        return None

    for fn_name in ("get_technique", "get_technique_by_id", "find_technique"):
        fn = getattr(_tl, fn_name, None)
        if callable(fn):
            try:
                result = fn(technique_id)
            except Exception:
                result = None
            if result is not None:
                return result

    registry = getattr(_tl, "TECHNIQUES", None) or getattr(_tl, "TECHNIQUE_LIBRARY", None)
    if isinstance(registry, dict):
        return registry.get(technique_id)
    if isinstance(registry, (list, tuple)):
        for t in registry:
            if getattr(t, "id", None) == technique_id:
                return t
    return None


def _describe_concurrent_legs(technique: Any) -> list[dict]:
    payload_template = getattr(technique, "payload_template", None)
    legs = getattr(payload_template, "legs", None) if payload_template is not None else None
    if not legs:
        return []
    try:
        return [
            {
                "role": getattr(leg, "role", None),
                "repeat": getattr(leg, "repeat", None),
                "expected_side_effect": (getattr(leg, "notes", "") or "").strip() or None,
            }
            for leg in legs
            if getattr(leg, "concurrency", None) == "parallel"
        ]
    except Exception:
        return []


def _describe_technique(technique_id: str) -> dict:
    technique = _lookup_technique(technique_id)
    if technique is None:
        return {
            "id": technique_id,
            "name": None,
            "notes": None,
            "concurrent_side_effects": [],
        }
    return {
        "id": technique_id,
        "name": getattr(technique, "name", None),
        # Technique.notes (models.py) - NON "description" (campo
        "notes": getattr(technique, "notes", None),
        "concurrent_side_effects": _describe_concurrent_legs(technique),
    }




def _describe_node(node: Optional[CapabilityNode]) -> Optional[dict]:
    if node is None:
        return None
    return {
        "id": node.id,
        "capability_type": node.capability_type.value,
        "target": node.target,
        "params": dict(node.params),
        "evidence": node.evidence,
        "confidence": node.confidence,
        "status": node.status.value,
        "source": node.source,
        "observed_at": node.observed_at,
    }


def _describe_hop(
    edge: CapabilityEdge, nodes_by_id: dict[str, CapabilityNode], now: float
) -> dict:
    source_node = nodes_by_id.get(edge.source_node_id)
    result_node = nodes_by_id.get(edge.target_node_id)
    stale_threshold_seconds = _stale_threshold_hours() * 3600.0
    is_stale = source_node is not None and (now - source_node.observed_at) > stale_threshold_seconds
    is_low_confidence = (
        source_node is not None and source_node.confidence <= FRAGILE_CONFIDENCE_THRESHOLD
    )
    technique_detail = _describe_technique(edge.technique_id)
    concurrent_side_effects = technique_detail.get("concurrent_side_effects") or []
    return {
        "source": _describe_node(source_node),
        "technique": technique_detail,
        "result": _describe_node(result_node),
        "evidence_stale": is_stale,
        "evidence_low_confidence": is_low_confidence,
        "evidence_fragile": bool(is_stale or is_low_confidence),
        "has_concurrent_side_effects": bool(concurrent_side_effects),
        "concurrent_side_effects": concurrent_side_effects,
    }


def describe_chain(chain: Chain, now: Optional[float] = None) -> dict:
    now = now if now is not None else time.time()
    nodes_by_id = {n.id: n for n in chain.nodes}

    hops = [_describe_hop(edge, nodes_by_id, now) for edge in chain.edges]
    n_fragile = sum(1 for h in hops if h["evidence_fragile"])
    budget = suggest_chain_budget(chain, now=now)

    concurrent_side_effects_warning = [
        {"hop_index": hop_index, **effect}
        for hop_index, hop in enumerate(hops)
        for effect in hop["concurrent_side_effects"]
    ]

    return {
        "chain_id": chain.id,
        "hunt_id": chain.hunt_id,
        "status": chain.status.value,
        "score": chain.score,
        "score_detail": chain.score_detail,
        "hop_count": len(chain.edges),
        "fragile_hop_count": n_fragile,
        "has_concurrent_side_effects": bool(concurrent_side_effects_warning),
        "concurrent_side_effects_warning": concurrent_side_effects_warning,
        "root": _describe_node(chain.root_node) if chain.nodes else None,
        "objective": _describe_node(chain.final_node) if chain.nodes else None,
        "hops": hops,
        "suggested_budget": {
            "max_requests": budget.max_requests,
            "max_duration_seconds": budget.max_duration_seconds,
        },
        "current_budget": (
            {
                "max_requests": chain.budget.max_requests,
                "max_duration_seconds": chain.budget.max_duration_seconds,
            }
            if chain.budget is not None
            else None
        ),
        "failure_reason": chain.failure_reason,
        "created_at": chain.created_at,
        "updated_at": chain.updated_at,
    }




def list_proposed_chains_detailed(
    hunt_id: Optional[str] = None,
    store=None,
    now: Optional[float] = None,
) -> list[dict]:
    
    if store is None:
        from .store import store as _default_store

        store = _default_store

    now = now if now is not None else time.time()
    chains = store.list_chains(hunt_id=hunt_id, status=ChainStatus.PROPOSED)
    return [describe_chain(chain, now=now) for chain in chains]



def template_candidate_rationale(candidato: dict) -> str:
    tipo = str(candidato.get("tipo", "")).strip() or "sconosciuto"
    target = str(candidato.get("target", "")).strip() or "target non indicato"

    provenienza = candidato.get("provenienza") or {}
    parts: list[str] = []
    if provenienza.get("chain_id"):
        parts.append(f"chain {provenienza['chain_id']}")
    if provenienza.get("node_id"):
        parts.append(f"nodo {provenienza['node_id']}")
    if provenienza.get("technique_id"):
        parts.append(f"tecnica {provenienza['technique_id']}")
    origine = " (" + ", ".join(parts) + ")" if parts else ""

    punteggio = candidato.get("punteggio")
    try:
        score_txt = f", punteggio {float(punteggio):.3f}" if punteggio is not None else ""
    except (TypeError, ValueError):
        score_txt = ""

    rationale = f"Candidato {tipo}{origine} su {target}{score_txt}."

    evidenza = str(candidato.get("evidenza", "") or "").strip()
    if evidenza:
        rationale += f" Evidenza raccolta: \"{evidenza}\"."

    gap = str(candidato.get("gap", "") or "").strip()
    if gap:
        rationale += f" {gap}."

    rationale += (
        " Revisione LLM non disponibile: passa al gate dell'operatore "
        "sulla base dei soli fatti sopra elencati."
    )
    return rationale
