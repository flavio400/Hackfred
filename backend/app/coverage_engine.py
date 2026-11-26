from __future__ import annotations

import logging
from typing import Optional

from .applicability_engine import ApplicabilityResult, compute_applicability_for_hunt
from .coverage_scoring import (
    CoverageScoringConfig,
    HuntCoverageContext,
    score_technique,
)
from .models import CapabilityNode, CoverageScore
from .technique_health import build_health_map
from .technique_library import Technique, list_techniques

logger = logging.getLogger("hackfred.coverage_engine")


def _resolve_store(store):
    if store is not None:
        return store
    from .store import store as _default_store

    return _default_store


def _default_hunt_context(
    resolved_store, techniques: Optional[list[Technique]] = None
) -> HuntCoverageContext:
    return HuntCoverageContext(
        technique_stats=resolved_store.technique_stats_map(),
        tried_technique_ids_for_node=None,
        technique_health=build_health_map(techniques=techniques, store=resolved_store),
    )



_TECHNIQUE_FAMILY_FALLBACK_DEPTH = 2


def technique_family(technique: Technique) -> str:

    if technique.family:
        return technique.family
    parts = technique.id.split("_")
    return "_".join(parts[:_TECHNIQUE_FAMILY_FALLBACK_DEPTH]) or technique.id


def technique_similarity(a: Technique, b: Technique) -> float:

    if a.id == b.id:
        return 1.0
    sim = 0.0
    if technique_family(a) == technique_family(b):
        sim = max(sim, 0.60)
    if a.postcondition.capability_type == b.postcondition.capability_type:
        sim = max(sim, 0.40)
    if a.execution_kind == b.execution_kind:
        sim = max(sim, 0.15)
    tags_a, tags_b = set(a.tags), set(b.tags)
    if tags_a and tags_b:
        jaccard = len(tags_a & tags_b) / len(tags_a | tags_b)
        sim = max(sim, 0.30 * jaccard)
    return max(0.0, min(1.0, sim))


def select_diverse_top_k(
    scores: list[CoverageScore],
    technique_by_id: dict[str, Technique],
    limit: int,
    *,
    lambda_: float = 0.25,
) -> list[CoverageScore]:

    if limit <= 0:
        return []
    lam = max(0.0, min(1.0, lambda_))
    remaining = list(scores)
    selected: list[CoverageScore] = []

    while remaining and len(selected) < limit:
        best: Optional[CoverageScore] = None
        best_key: tuple[float, float, str] | None = None
        for score in remaining:
            technique = technique_by_id.get(score.technique_id)
            redundancy = 0.0
            if technique is not None and selected:
                redundancy = max(
                    (
                        technique_similarity(
                            technique, technique_by_id[s.technique_id]
                        )
                        for s in selected
                        if s.technique_id in technique_by_id
                    ),
                    default=0.0,
                )
            mmr = score.total_score - lam * redundancy
            key = (mmr, score.total_score, score.technique_id)
            if best_key is None or key > best_key:
                best_key = key
                best = score
        if best is None:
            break
        selected.append(best)
        remaining.remove(best)
    return selected


def _score_node(
    node: CapabilityNode,
    node_results: list[ApplicabilityResult],
    technique_by_id: dict[str, Technique],
    hunt_context: Optional[HuntCoverageContext],
    config: Optional[CoverageScoringConfig],
) -> list[CoverageScore]:
    
    scores: list[CoverageScore] = []
    for result in node_results:
        if not result.instantiable:
            continue

        technique = technique_by_id.get(result.technique_id)
        if technique is None:
            logger.warning(
                "build_coverage_proposal: ApplicabilityResult instantiable=True "
                "per la tecnica %s (nodo %s) ma la tecnica non è risolvibile "
                "nella libreria passata a questa chiamata (cache calcolata "
                "contro una libreria precedente?) - risultato scartato, mai "
                "un CoverageScore costruito senza la Technique reale",
                result.technique_id,
                node.id,
            )
            continue

        score = score_technique(technique, node, hunt_context=hunt_context, config=config)
        node_conf = getattr(node, "confidence", None)
        multiplier = 1.0
        if node_conf is not None:
            try:
                multiplier = min(1.0, float(node_conf) / 5.0)
            except (TypeError, ValueError):
                multiplier = 1.0
        if multiplier != 1.0:
            score.total_score = max(0.0, min(1.0, score.total_score * multiplier))
        try:
            score.breakdown["node_confidence"] = float(node_conf) if node_conf is not None else None
            score.breakdown["node_confidence_multiplier"] = multiplier
        except Exception:
            pass
        scores.append(score)

    scores.sort(key=lambda s: (-s.total_score, s.technique_id))
    return scores


def build_coverage_proposal_for_hunt(
    hunt_id: str,
    techniques: Optional[list[Technique]] = None,
    hunt_context_by_node: Optional[dict[str, HuntCoverageContext]] = None,
    config: Optional[CoverageScoringConfig] = None,
    force_recompute_applicability: bool = False,
    store=None,
) -> dict[str, list[CoverageScore]]:
    
    resolved_store = _resolve_store(store)
    resolved_techniques = techniques if techniques is not None else list_techniques()
    technique_by_id = {t.id: t for t in resolved_techniques}

    nodes = resolved_store.list_capability_nodes(hunt_id=hunt_id)

    applicability_by_node = compute_applicability_for_hunt(
        hunt_id,
        techniques=resolved_techniques,
        force_recompute=force_recompute_applicability,
    )

    default_hunt_context = _default_hunt_context(
        resolved_store, techniques=resolved_techniques
    )

    try:
        from .stack_priors import signature_for_target
    except Exception:  # noqa: BLE001 - prior opzionale
        signature_for_target = None
    stack_map_cache: dict[str, dict] = {}

    results: dict[str, list[CoverageScore]] = {}
    for node in nodes:
        node_hunt_context = (
            hunt_context_by_node.get(node.id) if hunt_context_by_node is not None else None
        )
        if node_hunt_context is None:
            node_hunt_context = default_hunt_context
            try:
                tried = resolved_store.attempted_technique_ids_for_node(node.id)
                stack_sig = (
                    signature_for_target(node.target, resolved_store)
                    if signature_for_target is not None
                    else ""
                )
                stack_map = None
                if stack_sig:
                    if stack_sig not in stack_map_cache:
                        stack_map_cache[stack_sig] = (
                            resolved_store.technique_stack_stats_map(stack_sig)
                        )
                    stack_map = stack_map_cache[stack_sig]
                node_hunt_context = HuntCoverageContext(
                    technique_stats=default_hunt_context.technique_stats,
                    tried_technique_ids_for_node=tried,
                    stack_technique_stats=stack_map,
                    stack_signature=stack_sig,
                    technique_health=default_hunt_context.technique_health,
                )
            except Exception:  # noqa: BLE001 - contesto opzionale
                logger.debug(
                    "build_coverage_proposal_for_hunt: contesto esteso non "
                    "disponibile per il nodo %s, uso il default",
                    node.id,
                )

        node_results = applicability_by_node.get(node.id, [])
        results[node.id] = _score_node(
            node, node_results, technique_by_id, node_hunt_context, config
        )

    return results


def build_coverage_proposal(
    hunt_id: str,
    node_id: str,
    techniques: Optional[list[Technique]] = None,
    hunt_context: Optional[HuntCoverageContext] = None,
    config: Optional[CoverageScoringConfig] = None,
    force_recompute_applicability: bool = False,
    store=None,
) -> list[CoverageScore]:
    
    resolved_store = _resolve_store(store)

    node = resolved_store.get_capability_node(node_id)
    if node is None:
        raise ValueError(
            f"build_coverage_proposal: nessun CapabilityNode con id {node_id!r}"
        )
    if node.hunt_id != hunt_id:
        raise ValueError(
            f"build_coverage_proposal: il nodo {node_id!r} appartiene alla hunt "
            f"{node.hunt_id!r}, non a {hunt_id!r} - hunt_id/node_id incoerenti"
        )

    hunt_context_by_node = {node_id: hunt_context} if hunt_context is not None else None

    proposals = build_coverage_proposal_for_hunt(
        hunt_id,
        techniques=techniques,
        hunt_context_by_node=hunt_context_by_node,
        config=config,
        force_recompute_applicability=force_recompute_applicability,
        store=resolved_store,
    )
    return proposals.get(node_id, [])


def build_coverage_proposal_top_k(
    hunt_id: str,
    node_id: str,
    k: int,
    *,
    lambda_: float = 0.25,
    techniques: Optional[list[Technique]] = None,
    hunt_context: Optional[HuntCoverageContext] = None,
    config: Optional[CoverageScoringConfig] = None,
    store=None,
) -> list[CoverageScore]:

    resolved_techniques = techniques if techniques is not None else list_techniques()
    technique_by_id = {t.id: t for t in resolved_techniques}
    scores = build_coverage_proposal(
        hunt_id,
        node_id,
        techniques=resolved_techniques,
        hunt_context=hunt_context,
        config=config,
        store=store,
    )
    return select_diverse_top_k(
        scores, technique_by_id, k, lambda_=lambda_
    )
