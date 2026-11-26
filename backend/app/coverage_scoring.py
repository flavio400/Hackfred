from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .chain_scoring import ChainScoringConfig, _shrunk_technique_reliability
from .models import CapabilityNode, CoverageScore, TechniqueStats
from .technique_health import TechniqueHealth
from .technique_library import Technique

try:
    from .config import settings as _settings
except Exception:
    _settings = None


@dataclass
class CoverageScoringConfig:
    weight_success: float = 0.30
    weight_risk: float = 0.20
    weight_cost: float = 0.10
    weight_never_tried: float = 0.20

    weight_specificity: float = 0.10
    weight_health: float = 0.05
    weight_confidence: float = 0.05

    chain_bridge_bonus: float = 0.15

    historical_prior_strength: float = 10.0
    historical_neutral_rate: float = 0.5

    # Quando l'host del nodo ha tecnologie note e per quella firma esistono
    stack_prior_weight: float = 0.4

    http_cost_seconds: float = 3.0
    tool_cost_seconds: float = 90.0
    browser_cost_seconds: float = 45.0
    cost_scale_max_seconds: float = 90.0

    risk_scale_max: int = 5

    def __post_init__(self) -> None:
        if self.cost_scale_max_seconds <= 0:
            raise ValueError(
                "CoverageScoringConfig: cost_scale_max_seconds deve essere > 0"
            )

    @classmethod
    def from_settings(cls) -> "CoverageScoringConfig":
        if _settings is None:
            return cls()
        return cls(
            weight_success=getattr(_settings, "coverage_scoring_weight_success", cls.weight_success),
            weight_risk=getattr(_settings, "coverage_scoring_weight_risk", cls.weight_risk),
            weight_cost=getattr(_settings, "coverage_scoring_weight_cost", cls.weight_cost),
            weight_never_tried=getattr(
                _settings, "coverage_scoring_weight_never_tried", cls.weight_never_tried
            ),
            weight_specificity=getattr(
                _settings,
                "coverage_scoring_weight_specificity",
                cls.weight_specificity,
            ),
            weight_health=getattr(
                _settings, "coverage_scoring_weight_health", cls.weight_health
            ),
            weight_confidence=getattr(
                _settings, "coverage_scoring_weight_confidence", cls.weight_confidence
            ),
            chain_bridge_bonus=getattr(
                _settings, "chain_bridge_bonus", cls.chain_bridge_bonus
            ),
            historical_prior_strength=getattr(
                _settings,
                "coverage_scoring_historical_prior_strength",
                getattr(_settings, "chain_scoring_historical_prior_strength", cls.historical_prior_strength),
            ),
            stack_prior_weight=getattr(
                _settings, "coverage_scoring_stack_prior_weight", cls.stack_prior_weight
            ),
            http_cost_seconds=getattr(_settings, "coverage_scoring_http_cost_seconds", cls.http_cost_seconds),
            tool_cost_seconds=getattr(_settings, "coverage_scoring_tool_cost_seconds", cls.tool_cost_seconds),
            browser_cost_seconds=getattr(
                _settings, "coverage_scoring_browser_cost_seconds", cls.browser_cost_seconds
            ),
            cost_scale_max_seconds=getattr(
                _settings, "coverage_scoring_cost_scale_max_seconds", cls.cost_scale_max_seconds
            ),
        )


@dataclass
class HuntCoverageContext:
    technique_stats: Optional[dict[str, TechniqueStats]] = None
    tried_technique_ids_for_node: Optional[set[str]] = field(default=None)
    stack_technique_stats: Optional[dict[str, TechniqueStats]] = None
    stack_signature: str = ""
    # Technique (active/quarantine/deprecated), senza storico.
    technique_health: Optional[dict[str, TechniqueHealth]] = None


def _success_probability_component(
    technique: Technique,
    hunt_context: Optional[HuntCoverageContext],
    cfg: CoverageScoringConfig,
) -> float:
    
    technique_stats = hunt_context.technique_stats if hunt_context is not None else None
    if technique_stats is None:
        return cfg.historical_neutral_rate

    bridge_config = ChainScoringConfig(
        impact_weights={},
        historical_prior_strength=cfg.historical_prior_strength,
        historical_neutral_rate=cfg.historical_neutral_rate,
    )
    global_rate = _shrunk_technique_reliability(
        technique.id, technique_stats, bridge_config
    )

    stack_stats = hunt_context.stack_technique_stats if hunt_context is not None else None
    if not stack_stats or cfg.stack_prior_weight <= 0.0:
        return global_rate
    local_stats = stack_stats.get(technique.id)
    if local_stats is None or local_stats.total <= 0:
        return global_rate
    local_rate = _shrunk_technique_reliability(
        technique.id, stack_stats, bridge_config
    )
    weight = max(0.0, min(1.0, cfg.stack_prior_weight))
    return (1.0 - weight) * global_rate + weight * local_rate


def _risk_component(technique: Technique, cfg: CoverageScoringConfig) -> float:
    normalized = (technique.risk_level - 1) / (cfg.risk_scale_max - 1)
    return 1.0 - normalized


def _cost_component(technique: Technique, cfg: CoverageScoringConfig) -> tuple[float, float]:
    if technique.execution_kind == "http":
        raw_cost = cfg.http_cost_seconds
    elif technique.execution_kind == "tool":
        raw_cost = cfg.tool_cost_seconds
    elif technique.execution_kind == "browser":
        raw_cost = cfg.browser_cost_seconds
    else:
        raw_cost = cfg.cost_scale_max_seconds

    normalized = min(1.0, raw_cost / cfg.cost_scale_max_seconds)
    return raw_cost, 1.0 - normalized


def _never_tried_bonus(
    technique: Technique, hunt_context: Optional[HuntCoverageContext]
) -> float:
    
    if hunt_context is None or hunt_context.tried_technique_ids_for_node is None:
        return 1.0
    return 0.0 if technique.id in hunt_context.tried_technique_ids_for_node else 1.0


def _specificity_component(technique: Technique) -> float:

    patterns = technique.precondition.params_pattern
    if not patterns:
        return 0.0
    keys = len(patterns)
    non_wildcard = sum(1 for p in patterns.values() if p != "*")
    key_score = min(1.0, keys / 3.0)
    precision = non_wildcard / keys
    return max(0.0, min(1.0, 0.5 * key_score + 0.5 * precision))


def _health_component(
    technique: Technique,
    hunt_context: Optional[HuntCoverageContext],
    cfg: CoverageScoringConfig,
) -> tuple[float, str]:

    if hunt_context is not None and hunt_context.technique_health:
        health = hunt_context.technique_health.get(technique.id)
        if health is not None:
            return health.health_component, health.effective_status

    status = technique.status.value
    if status == "deprecated":
        return 0.0, status
    if status == "quarantine":
        return 0.20, status
    return 0.75, status


def _confidence_component(technique: Technique) -> float:
    return max(0.0, min(1.0, (technique.confidence_baseline - 1) / 4.0))


def score_technique(
    technique: Technique,
    node: CapabilityNode,
    hunt_context: Optional[HuntCoverageContext] = None,
    config: Optional[CoverageScoringConfig] = None,
) -> CoverageScore:
    
    cfg = config or CoverageScoringConfig.from_settings()

    success_probability = _success_probability_component(technique, hunt_context, cfg)
    risk_component = _risk_component(technique, cfg)
    estimated_cost_seconds, cost_component = _cost_component(technique, cfg)
    never_tried_bonus = _never_tried_bonus(technique, hunt_context)
    specificity_component = _specificity_component(technique)
    health_component, effective_status = _health_component(
        technique, hunt_context, cfg
    )
    confidence_component = _confidence_component(technique)

    weight_total = (
        cfg.weight_success
        + cfg.weight_risk
        + cfg.weight_cost
        + cfg.weight_never_tried
        + cfg.weight_specificity
        + cfg.weight_health
        + cfg.weight_confidence
    )
    if weight_total <= 0:
        raise ValueError(
            "CoverageScoringConfig: la somma dei sette pesi deve essere > 0"
        )

    raw_total = (
        success_probability * cfg.weight_success
        + risk_component * cfg.weight_risk
        + cost_component * cfg.weight_cost
        + never_tried_bonus * cfg.weight_never_tried
        + specificity_component * cfg.weight_specificity
        + health_component * cfg.weight_health
        + confidence_component * cfg.weight_confidence
    ) / weight_total
    total_score = max(0.0, min(1.0, raw_total))

    bridge_applied = False
    try:
        from .config import settings as _cfg_settings
        orphan_targets = list(getattr(_cfg_settings, "orphan_targets", []) or [])
    except Exception:
        orphan_targets = []
    orphan_set = set(orphan_targets)
    post_cap = getattr(technique.postcondition, "capability_type", None)
    post_val = getattr(post_cap, "value", post_cap)
    if post_val is not None and str(post_val) in orphan_set:
        total_score = max(0.0, min(1.0, total_score + float(cfg.chain_bridge_bonus)))
        bridge_applied = True

    return CoverageScore(
        technique_id=technique.id,
        success_probability=success_probability,
        risk_level=technique.risk_level,
        estimated_cost_seconds=estimated_cost_seconds,
        never_tried_bonus=never_tried_bonus,
        total_score=total_score,
        specificity_component=specificity_component,
        health_component=health_component,
        confidence_component=confidence_component,
        effective_status=effective_status,
        breakdown={
            "success_probability": success_probability,
            "risk_component": risk_component,
            "cost_component": cost_component,
            "never_tried_bonus": never_tried_bonus,
            "specificity_component": specificity_component,
            "health_component": health_component,
            "confidence_component": confidence_component,
            "chain_bridge_bonus": (float(cfg.chain_bridge_bonus) if bridge_applied else 0.0),
            "effective_status": effective_status,
            "weight_success": cfg.weight_success,
            "weight_risk": cfg.weight_risk,
            "weight_cost": cfg.weight_cost,
            "weight_never_tried": cfg.weight_never_tried,
            "weight_specificity": cfg.weight_specificity,
            "weight_health": cfg.weight_health,
            "weight_confidence": cfg.weight_confidence,
            "raw_total_before_clamp": raw_total,
        },
    )
