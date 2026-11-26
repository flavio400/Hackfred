from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from .models import CapabilityEdge, CapabilityNode, CapabilityStatus
from .technique_library import Technique, match_techniques

logger = logging.getLogger("hackfred.planner")

try:
    from .config import settings as _settings
except Exception:
    _settings = None

from .chain_scoring import ChainScoringConfig, score_chain_detailed




@dataclass
class ChainHop:

    source_node: CapabilityNode
    technique: Technique
    result_node: CapabilityNode


@dataclass
class CandidateChain:
    hunt_id: str
    hops: list[ChainHop]
    score: float
    score_detail: dict
    persisted_id: Optional[str] = None

    @property
    def root_node(self) -> CapabilityNode:
        return self.hops[0].source_node

    @property
    def final_node(self) -> CapabilityNode:
        return self.hops[-1].result_node

    @property
    def nodes(self) -> list[CapabilityNode]:
        nodes = [self.hops[0].source_node]
        for hop in self.hops:
            nodes.append(hop.result_node)
        return nodes

    @property
    def edges(self) -> list[CapabilityEdge]:
        return [_hop_to_edge(self.hunt_id, hop) for hop in self.hops]

    @property
    def technique_ids(self) -> list[str]:
        return [hop.technique.id for hop in self.hops]


def _hop_to_edge(hunt_id: str, hop: ChainHop) -> CapabilityEdge:
    return CapabilityEdge(
        hunt_id=hunt_id,
        source_node_id=hop.source_node.id,
        target_node_id=hop.result_node.id,
        technique_id=hop.technique.id,
    )




class _MissingPlaceholder(KeyError):
    pass


class _SafeFormatDict(dict):
    def __missing__(self, key):  # noqa: D105
        raise _MissingPlaceholder(key)


def _derive_params(
    params_derivation: dict[str, str], source_node: CapabilityNode
) -> Optional[dict[str, str]]:
    
    context = _SafeFormatDict(source_node.params)
    context["target"] = source_node.target

    derived: dict[str, str] = {}
    for key, template in params_derivation.items():
        try:
            derived[key] = template.format_map(context)
        except _MissingPlaceholder:
            return None
        except (KeyError, IndexError, ValueError):
            return None
    return derived


def _derive_confidence(source_node: CapabilityNode, technique: Technique) -> int:
    combined = round((source_node.confidence + technique.confidence_baseline) / 2)
    return max(1, min(5, combined))


def _apply_technique(
    hunt_id: str, source_node: CapabilityNode, technique: Technique, now: float
) -> Optional[CapabilityNode]:
    
    derived_params = _derive_params(technique.postcondition.params_derivation, source_node)
    if derived_params is None:
        return None

    return CapabilityNode(
        hunt_id=hunt_id,
        capability_type=technique.postcondition.capability_type,
        target=source_node.target,
        params=derived_params,
        evidence=(
            f"ipotizzato dal planner: {technique.name} applicata a "
            f"{source_node.capability_type.value} su {source_node.target}"
        ),
        confidence=_derive_confidence(source_node, technique),
        observed_at=now,
        source="planner",
        status=CapabilityStatus.OPEN,
    )




def _node_state_key(node: CapabilityNode) -> tuple:
    return (
        node.capability_type.value,
        node.target,
        tuple(sorted(node.params.items())),
    )


def _expand_from(
    hunt_id: str,
    current_node: CapabilityNode,
    hops_so_far: list[ChainHop],
    visited_states: frozenset,
    now: float,
    out: list[list[ChainHop]],
    max_hops: Optional[int] = None,
    exclude_first_hop_technique_ids: Optional[frozenset] = None,
    failed_lookup: Optional[Callable[[CapabilityNode], set[str]]] = None,
) -> None:
    
    if max_hops is not None and len(hops_so_far) >= max_hops:
        return

    blocked: frozenset[str] = frozenset()
    if failed_lookup is not None:
        try:
            blocked = frozenset(failed_lookup(current_node) or ())
        except Exception:  # noqa: BLE001 - memoria opzionale, mai fatale
            blocked = frozenset()

    for technique in match_techniques(current_node):
        if technique.id in blocked:
            continue
        if (
            not hops_so_far
            and exclude_first_hop_technique_ids
            and technique.id in exclude_first_hop_technique_ids
        ):
            continue

        result_node = _apply_technique(hunt_id, current_node, technique, now)
        if result_node is None:
            continue

        state_key = _node_state_key(result_node)
        if state_key in visited_states:
            continue

        new_hop = ChainHop(
            source_node=current_node, technique=technique, result_node=result_node
        )
        new_hops = hops_so_far + [new_hop]
        out.append(new_hops)

        _expand_from(
            hunt_id,
            result_node,
            new_hops,
            visited_states | {state_key},
            now,
            out,
            max_hops=max_hops,
            exclude_first_hop_technique_ids=exclude_first_hop_technique_ids,
            failed_lookup=failed_lookup,
        )


def _build_failed_lookup(
    store,
) -> Optional[Callable[[CapabilityNode], set[str]]]:
    if _settings is None or store is None:
        return None
    if not bool(getattr(_settings, "attempt_memory_enabled", True)):
        return None
    try:
        from .canonical import capability_state_key
    except Exception:  # noqa: BLE001
        return None

    cache: dict[tuple[str, Optional[float]], frozenset[str]] = {}

    def _lookup(node: CapabilityNode) -> set[str]:
        since = node.observed_at if getattr(node, "source", "manual") != "planner" else None
        state_key = capability_state_key(
            node.capability_type, node.target, node.params
        )
        cache_key = (state_key, since)
        cached = cache.get(cache_key)
        if cached is None:
            cached = frozenset(
                store.failed_technique_ids_for_state_key(state_key, since=since) or ()
            )
            cache[cache_key] = cached
        return set(cached)

    return _lookup


def _search_all_candidate_paths(
    hunt_id: str,
    roots: list[CapabilityNode],
    now: float,
    failed_lookup: Optional[Callable[[CapabilityNode], set[str]]] = None,
) -> list[list[ChainHop]]:
    all_paths: list[list[ChainHop]] = []
    for root in roots:
        root_state = frozenset({_node_state_key(root)})
        _expand_from(
            hunt_id, root, [], root_state, now, all_paths, failed_lookup=failed_lookup
        )
    return all_paths




@dataclass
class PlannerCacheConfig:
    recompute_every_n_new_nodes: int = 5
    recompute_every_minutes: float = 10.0

    @classmethod
    def from_settings(cls) -> "PlannerCacheConfig":
        if _settings is None:
            return cls()
        return cls(
            recompute_every_n_new_nodes=_settings.planner_recompute_every_n_nodes,
            recompute_every_minutes=_settings.planner_recompute_every_minutes,
        )


@dataclass
class _HuntCache:
    root_chains: dict[str, list[CandidateChain]] = field(default_factory=dict)
    dirty_root_ids: set[str] = field(default_factory=set)
    new_node_count_since_recompute: int = 0
    last_recompute_at: float = field(default_factory=time.time)
    initialized: bool = False
    no_match_emitted: set[str] = field(default_factory=set)


_cache_lock = threading.Lock()
_hunt_caches: dict[str, _HuntCache] = {}


def _get_or_create_cache(hunt_id: str) -> _HuntCache:
    with _cache_lock:
        cache = _hunt_caches.get(hunt_id)
        if cache is None:
            cache = _HuntCache()
            _hunt_caches[hunt_id] = cache
        return cache


def invalidate_cache(hunt_id: Optional[str] = None) -> None:
    with _cache_lock:
        if hunt_id is None:
            _hunt_caches.clear()
        else:
            _hunt_caches.pop(hunt_id, None)


def _recompute_root(
    hunt_id: str,
    root: CapabilityNode,
    scoring_config: ChainScoringConfig,
    now: float,
    store,
) -> tuple[list[CandidateChain], list[str]]:
    
    candidate_paths = _search_all_candidate_paths(
        hunt_id, [root], now, failed_lookup=_build_failed_lookup(store)
    )
    chains: list[CandidateChain] = []
    new_chain_ids: list[str] = []
    for path in candidate_paths:
        chain_nodes = [path[0].source_node] + [hop.result_node for hop in path]
        chain_edges = [_hop_to_edge(hunt_id, hop) for hop in path]
        technique_ids = [hop.technique.id for hop in path]
        detail = score_chain_detailed(chain_nodes, chain_edges, config=scoring_config, now=now)

        candidate = CandidateChain(
            hunt_id=hunt_id, hops=path, score=detail["score"], score_detail=detail
        )

        existing = store.find_chain_by_signature(hunt_id, root.id, technique_ids)

        persisted = store.upsert_chain_from_candidate(
            hunt_id=hunt_id,
            nodes=chain_nodes,
            edges=chain_edges,
            technique_ids=technique_ids,
            score=candidate.score,
            score_detail=detail,
        )
        candidate.persisted_id = persisted.id
        if existing is None:
            new_chain_ids.append(persisted.id)

        chains.append(candidate)
    return chains, new_chain_ids


def _emit_planner_event(event: dict) -> None:
    try:
        from .events import emit_event

        emit_event(event)
    except Exception:  # noqa: BLE001
        logger.exception(
            "planner: emissione evento %r fallita (non bloccante)",
            event.get("type"),
        )


def _maybe_recompute(
    hunt_id: str,
    store=None,
    cache_config: Optional[PlannerCacheConfig] = None,
    scoring_config: Optional[ChainScoringConfig] = None,
    now: Optional[float] = None,
    force: bool = False,
) -> _HuntCache:
    
    now = now if now is not None else time.time()
    ccfg = cache_config or PlannerCacheConfig.from_settings()
    scfg = scoring_config or ChainScoringConfig.from_settings()
    cache = _get_or_create_cache(hunt_id)

    if store is None:
        from .store import store as _default_store

        store = _default_store

    with _cache_lock:
        bootstrap = not cache.initialized
        seed_forced = bool(force) and bool(cache.dirty_root_ids)
        n_triggered = cache.new_node_count_since_recompute >= ccfg.recompute_every_n_new_nodes
        elapsed_minutes = (now - cache.last_recompute_at) / 60.0
        t_triggered = bool(cache.dirty_root_ids) and elapsed_minutes >= ccfg.recompute_every_minutes

        if not (bootstrap or seed_forced or n_triggered or t_triggered):
            logger.debug(
                "planner cache HIT hunt_id=%s: nessun trigger (dirty=%d, "
                "nuovi=%d/%d, trascorsi=%.1f/%.1f min) - nessuna chiamata "
                "a match_techniques",
                hunt_id,
                len(cache.dirty_root_ids),
                cache.new_node_count_since_recompute,
                ccfg.recompute_every_n_new_nodes,
                elapsed_minutes,
                ccfg.recompute_every_minutes,
            )
            return cache

        if bootstrap:
            reason = "bootstrap (prima chiamata su questa hunt)"
            target_root_ids: Optional[set[str]] = None
        elif seed_forced:
            reason = "seed forzato (bypass debounce N/T - PROMPT 1)"
            target_root_ids = set(cache.dirty_root_ids)
        elif n_triggered:
            reason = (
                f"soglia N raggiunta "
                f"({cache.new_node_count_since_recompute}/{ccfg.recompute_every_n_new_nodes} nodi nuovi)"
            )
            target_root_ids = set(cache.dirty_root_ids)
        else:
            reason = f"soglia T raggiunta ({elapsed_minutes:.1f}/{ccfg.recompute_every_minutes} min)"
            target_root_ids = set(cache.dirty_root_ids)

        dirty_count = len(cache.dirty_root_ids)
        cache.dirty_root_ids = set()
        cache.new_node_count_since_recompute = 0
        cache.last_recompute_at = now

    if target_root_ids is None:
        roots = [
            node
            for node in store.list_capability_nodes(hunt_id=hunt_id)
            if node.status != CapabilityStatus.DEAD_END
        ]
        logger.info(
            "planner: ricalcolo di bootstrap hunt_id=%s (%d radici)", hunt_id, len(roots)
        )
    else:
        roots = []
        for node_id in target_root_ids:
            node = store.get_capability_node(node_id)
            if node is None or node.hunt_id != hunt_id or node.status == CapabilityStatus.DEAD_END:
                with _cache_lock:
                    cache.root_chains.pop(node_id, None)
                continue
            roots.append(node)
        logger.info(
            "planner: ricalcolo MIRATO hunt_id=%s - %s - %d/%d radici dirty valide",
            hunt_id,
            reason,
            len(roots),
            dirty_count,
        )

    new_chain_ids: list[str] = []
    new_chain_root_ids: list[str] = []
    roots_without_chains: list[CapabilityNode] = []

    for root in roots:
        chains, root_new_ids = _recompute_root(hunt_id, root, scfg, now, store)
        with _cache_lock:
            cache.root_chains[root.id] = chains
        if root_new_ids:
            new_chain_ids.extend(root_new_ids)
            new_chain_root_ids.append(root.id)
        if not chains:
            roots_without_chains.append(root)

    with _cache_lock:
        cache.initialized = True

    _emit_post_recompute_events(
        hunt_id,
        new_chain_ids,
        new_chain_root_ids,
        roots_without_chains,
        cache,
        reason,
    )

    return cache


def _emit_post_recompute_events(
    hunt_id: str,
    new_chain_ids: list[str],
    new_chain_root_ids: list[str],
    roots_without_chains: list[CapabilityNode],
    cache: _HuntCache,
    trigger_reason: str,
) -> None:
    
    if new_chain_ids:
        _emit_planner_event(
            {
                "type": "hunt_chains_proposed",
                "hunt_id": hunt_id,
                "new_chains": len(new_chain_ids),
                "chain_ids": list(new_chain_ids),
                "root_node_ids": list(new_chain_root_ids),
                "trigger": trigger_reason,
                "ts": time.time(),
            }
        )

    for root in roots_without_chains:
        with _cache_lock:
            if root.id in cache.no_match_emitted:
                continue
            cache.no_match_emitted.add(root.id)
        matched = match_techniques(root)
        if matched:
            reason = (
                f"{len(matched)} tecnica/e della libreria hanno la precondition soddisfatta "
                f"da questo nodo, ma nessuna produce una catena espandibile "
                f"(params_derivation irrisolvibile su questa istanza - es. placeholder "
                f"senza valore osservato nei params del nodo)"
            )
        else:
            reason = (
                "nessuna tecnica in techniques.yaml ha una precondition soddisfatta da "
                "questo nodo (capability_type/params non coperti dalla libreria corrente) - "
                "candidato per technique_curation (nodo orfano)"
            )
        _emit_planner_event(
            {
                "type": "no_technique_match",
                "hunt_id": hunt_id,
                "node_id": root.id,
                "target": root.target,
                "capability_type": root.capability_type.value,
                "reason": reason,
                "ts": time.time(),
            }
        )


def notify_graph_updated(
    hunt_id: str,
    added_node_ids: Optional[list[str]] = None,
    modified_node_ids: Optional[list[str]] = None,
    store=None,
    cache_config: Optional[PlannerCacheConfig] = None,
    scoring_config: Optional[ChainScoringConfig] = None,
    now: Optional[float] = None,
    force_recompute: bool = False,
) -> None:
    
    added = list(added_node_ids or [])
    modified = list(modified_node_ids or [])
    if not added and not modified:
        return

    cache = _get_or_create_cache(hunt_id)
    with _cache_lock:
        cache.dirty_root_ids.update(added)
        cache.dirty_root_ids.update(modified)
        cache.new_node_count_since_recompute += len(added)

    _maybe_recompute(
        hunt_id,
        store=store,
        cache_config=cache_config,
        scoring_config=scoring_config,
        now=now,
        force=force_recompute,
    )




def find_chains(
    hunt_id: str,
    store=None,
    min_score: Optional[float] = None,
    scoring_config: Optional[ChainScoringConfig] = None,
    cache_config: Optional[PlannerCacheConfig] = None,
    now: Optional[float] = None,
) -> list[CandidateChain]:
    
    now = now if now is not None else time.time()

    if min_score is None:
        if _settings is None:
            raise ValueError(
                "find_chains: min_score omesso e config.py non disponibile - "
                "passa min_score esplicitamente"
            )
        min_score = _settings.planner_min_chain_score

    cache = _maybe_recompute(
        hunt_id, store=store, cache_config=cache_config, scoring_config=scoring_config, now=now
    )

    with _cache_lock:
        all_chains = [chain for chains in cache.root_chains.values() for chain in chains]

    filtered = [c for c in all_chains if c.score >= min_score]
    deduplicated = _deduplicate_by_final_objective(filtered)
    deduplicated.sort(key=lambda c: c.score, reverse=True)
    return deduplicated


def _deduplicate_by_final_objective(chains: list[CandidateChain]) -> list[CandidateChain]:
    best_by_objective: dict[tuple, CandidateChain] = {}
    for chain in chains:
        final = chain.final_node
        key = (final.capability_type.value, final.target)
        current_best = best_by_objective.get(key)
        if current_best is None or chain.score > current_best.score:
            best_by_objective[key] = chain
    return list(best_by_objective.values())


# failure_reason): PRIMA di arrendersi e marcare la Chain FAILED, si cerca


def find_reroute_for_failed_hop(
    chain,
    hop_index: int,
    store=None,
    max_hops: Optional[int] = None,
    scoring_config: Optional[ChainScoringConfig] = None,
    now: Optional[float] = None,
) -> Optional[CandidateChain]:
    
    if max_hops is not None and max_hops <= 0:
        return None

    if hop_index < 0 or hop_index >= len(chain.edges):
        raise ValueError(
            f"find_reroute_for_failed_hop: hop_index={hop_index} fuori range "
            f"per una Chain con {len(chain.edges)} edge"
        )

    now = now if now is not None else time.time()
    scfg = scoring_config or ChainScoringConfig.from_settings()

    from_node = chain.nodes[hop_index]
    final_node = chain.nodes[-1]
    objective_capability_type = final_node.capability_type
    objective_target = final_node.target
    failed_technique_id = chain.edges[hop_index].technique_id

    visited_states = frozenset(_node_state_key(n) for n in chain.nodes[: hop_index + 1])

    candidate_paths: list[list[ChainHop]] = []
    _expand_from(
        chain.hunt_id,
        from_node,
        [],
        visited_states,
        now,
        candidate_paths,
        max_hops=max_hops,
        exclude_first_hop_technique_ids=frozenset({failed_technique_id}),
    )

    matching_paths = [
        path
        for path in candidate_paths
        if path[-1].result_node.capability_type == objective_capability_type
        and path[-1].result_node.target == objective_target
    ]
    if not matching_paths:
        return None

    best: Optional[CandidateChain] = None
    for path in matching_paths:
        chain_nodes = [from_node] + [hop.result_node for hop in path]
        chain_edges = [_hop_to_edge(chain.hunt_id, hop) for hop in path]
        detail = score_chain_detailed(chain_nodes, chain_edges, config=scfg, now=now)
        candidate = CandidateChain(
            hunt_id=chain.hunt_id, hops=path, score=detail["score"], score_detail=detail
        )
        if best is None or candidate.score > best.score:
            best = candidate
    return best


def build_rerouted_chain_snapshot(
    chain,
    hop_index: int,
    alternative: CandidateChain,
    scoring_config: Optional[ChainScoringConfig] = None,
    now: Optional[float] = None,
) -> dict:
    
    now = now if now is not None else time.time()
    scfg = scoring_config or ChainScoringConfig.from_settings()

    if alternative.root_node.id != chain.nodes[hop_index].id:
        raise ValueError(
            "build_rerouted_chain_snapshot: alternative.root_node non "
            "corrisponde a chain.nodes[hop_index] - probabile mismatch fra "
            "la Chain passata e la CandidateChain trovata per essa"
        )

    prefix_nodes = list(chain.nodes[: hop_index + 1])
    prefix_edges = list(chain.edges[:hop_index])
    prefix_technique_ids = list(chain.technique_ids[:hop_index])

    full_nodes = prefix_nodes + alternative.nodes[1:]
    full_edges = prefix_edges + alternative.edges
    full_technique_ids = prefix_technique_ids + alternative.technique_ids

    detail = score_chain_detailed(full_nodes, full_edges, config=scfg, now=now)
    return {
        "nodes": full_nodes,
        "edges": full_edges,
        "technique_ids": full_technique_ids,
        "score": detail["score"],
        "score_detail": detail,
    }
