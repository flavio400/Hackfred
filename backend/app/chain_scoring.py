from __future__ import annotations

import statistics
import time
from dataclasses import dataclass, field
from typing import Optional

from .models import CapabilityEdge, CapabilityNode, TechniqueStats

try:
    from .config import settings as _settings
except Exception:
    _settings = None


@dataclass
class ChainScoringConfig:
    impact_weights: dict[str, float]
    weight_impact: float = 0.8
    weight_confidence: float = 0.2
    confidence_mean_weight: float = 0.5
    confidence_min_weight: float = 0.5
    staleness_thresholds_hours: tuple[float, ...] = (6.0, 24.0, 72.0, 168.0)
    staleness_penalties: tuple[float, ...] = (0.05, 0.15, 0.3, 0.5)
    length_penalty_per_edge: float = 0.0
    weight_historical: float = 0.1
    historical_prior_strength: float = 10.0
    historical_neutral_rate: float = 0.5
    impact_scale_max: float = 5.0
    confidence_scale_max: float = 5.0

    def __post_init__(self) -> None:
        if len(self.staleness_thresholds_hours) != len(self.staleness_penalties):
            raise ValueError(
                "staleness_thresholds_hours e staleness_penalties devono "
                "avere la stessa lunghezza"
            )

    @classmethod
    def from_settings(cls) -> "ChainScoringConfig":
        if _settings is None:
            return cls(impact_weights={})
        return cls(
            impact_weights=dict(_settings.chain_impact_weights),
            weight_impact=_settings.chain_scoring_weight_impact,
            weight_confidence=_settings.chain_scoring_weight_confidence,
            confidence_mean_weight=_settings.chain_scoring_confidence_mean_weight,
            confidence_min_weight=_settings.chain_scoring_confidence_min_weight,
            staleness_thresholds_hours=tuple(
                _settings.chain_scoring_staleness_thresholds_hours
            ),
            staleness_penalties=tuple(_settings.chain_scoring_staleness_penalties),
            length_penalty_per_edge=_settings.chain_scoring_length_penalty_per_edge,
            weight_historical=_settings.chain_scoring_weight_historical,
            historical_prior_strength=_settings.chain_scoring_historical_prior_strength,
        )


def _impact_weight(capability_type: str, config: ChainScoringConfig) -> float:
    return config.impact_weights.get(capability_type, 1.0)


def _terminal_nodes(
    nodes: list[CapabilityNode], edges: list[CapabilityEdge]
) -> list[CapabilityNode]:
    
    if not edges:
        return list(nodes)

    by_id = {n.id: n for n in nodes}
    source_ids = {e.source_node_id for e in edges}
    target_ids = {e.target_node_id for e in edges}
    sink_ids = [tid for tid in target_ids if tid not in source_ids]

    if not sink_ids:
        sink_ids = list(target_ids) or list(by_id.keys())

    terminals = [by_id[tid] for tid in sink_ids if tid in by_id]
    return terminals or list(nodes)


def _confidence_component(nodes: list[CapabilityNode], config: ChainScoringConfig) -> float:
    confidences = [n.confidence for n in nodes]
    mean_conf = statistics.mean(confidences) / config.confidence_scale_max
    min_conf = min(confidences) / config.confidence_scale_max

    total_weight = config.confidence_mean_weight + config.confidence_min_weight
    if total_weight <= 0:
        return mean_conf

    return (
        mean_conf * config.confidence_mean_weight
        + min_conf * config.confidence_min_weight
    ) / total_weight


def _staleness_penalty(
    nodes: list[CapabilityNode], config: ChainScoringConfig, now: float
) -> float:
    
    ages_hours = [max(0.0, (now - n.observed_at) / 3600.0) for n in nodes]
    max_age_hours = max(ages_hours)

    penalty = 0.0
    for threshold, step_penalty in zip(
        config.staleness_thresholds_hours, config.staleness_penalties
    ):
        if max_age_hours >= threshold:
            penalty = step_penalty
        else:
            break
    return penalty


def _shrunk_technique_reliability(
    technique_id: str,
    technique_stats: dict[str, TechniqueStats],
    config: ChainScoringConfig,
) -> float:
    
    stats = technique_stats.get(technique_id)
    successes = stats.successes if stats is not None else 0
    failures = stats.failures if stats is not None else 0
    total = successes + failures

    k = config.historical_prior_strength
    p = config.historical_neutral_rate
    return (successes + k * p) / (total + k)


def _historical_reliability_component(
    edges: list[CapabilityEdge],
    config: ChainScoringConfig,
    technique_stats: Optional[dict[str, TechniqueStats]],
) -> tuple[float, dict]:
    
    technique_ids = sorted({e.technique_id for e in edges if e.technique_id})
    if not technique_ids or technique_stats is None:
        return config.historical_neutral_rate, {}

    per_technique = {
        tid: _shrunk_technique_reliability(tid, technique_stats, config)
        for tid in technique_ids
    }
    return min(per_technique.values()), per_technique


def score_chain_detailed(
    nodes: list[CapabilityNode],
    edges: list[CapabilityEdge],
    config: Optional[ChainScoringConfig] = None,
    now: Optional[float] = None,
    technique_stats: Optional[dict[str, TechniqueStats]] = None,
) -> dict:
    
    if not nodes:
        raise ValueError("score_chain: 'nodes' non puo' essere vuoto")

    cfg = config or ChainScoringConfig.from_settings()
    now = now if now is not None else time.time()

    terminals = _terminal_nodes(nodes, edges)
    objective_impact = max(
        _impact_weight(t.capability_type.value, cfg) for t in terminals
    )
    impact_norm = objective_impact / cfg.impact_scale_max

    confidence_component = _confidence_component(nodes, cfg)

    weight_total = cfg.weight_impact + cfg.weight_confidence
    if weight_total <= 0:
        raise ValueError(
            "score_chain: weight_impact + weight_confidence deve essere > 0"
        )
    raw_score = (
        impact_norm * cfg.weight_impact
        + confidence_component * cfg.weight_confidence
    ) / weight_total

    staleness_penalty = _staleness_penalty(nodes, cfg, now)
    length_penalty = cfg.length_penalty_per_edge * len(edges)

    historical_component, historical_detail = _historical_reliability_component(
        edges, cfg, technique_stats
    )
    historical_modulation = 1.0 + cfg.weight_historical * (
        2.0 * historical_component - 1.0
    )
    historical_modulation = max(0.0, historical_modulation)

    score = raw_score * (1.0 - staleness_penalty) * historical_modulation - length_penalty
    score = max(0.0, min(1.0, score))

    return {
        "score": score,
        "objective_impact_raw": objective_impact,
        "impact_normalized": impact_norm,
        "confidence_component": confidence_component,
        "staleness_penalty": staleness_penalty,
        "historical_component": historical_component,
        "historical_modulation": historical_modulation,
        "historical_detail": historical_detail,
        "length_penalty": length_penalty,
        "raw_score_before_penalties": raw_score,
        "terminal_node_ids": [t.id for t in terminals],
    }


def score_chain(
    nodes: list[CapabilityNode],
    edges: list[CapabilityEdge],
    config: Optional[ChainScoringConfig] = None,
    now: Optional[float] = None,
    technique_stats: Optional[dict[str, TechniqueStats]] = None,
) -> float:
    
    return score_chain_detailed(
        nodes, edges, config=config, now=now, technique_stats=technique_stats
    )["score"]
