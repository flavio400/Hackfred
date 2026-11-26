from __future__ import annotations

from app.coverage_engine import (
    select_diverse_top_k,
    technique_family,
    technique_similarity,
)
from app.coverage_scoring import CoverageScoringConfig, score_technique
from app.models import CapabilityNode, CapabilityType, CoverageScore, Technique
from app.technique_health import TechniqueHealthConfig, compute_health


def _technique(
    tid: str,
    *,
    pre: str = "sqli_error",
    post: str = "rce",
    target: str = "{target}?id=1",
    params_pattern: dict | None = None,
    source: str = "curated",
) -> Technique:
    return Technique(
        id=tid,
        name=tid,
        precondition={
            "capability_type": pre,
            "params_pattern": params_pattern or {"param": "*"},
        },
        postcondition={"capability_type": post, "params_derivation": {}},
        payload_template={
            "description": "test",
            "method": "GET",
            "target_hint": target,
            "notes": "",
        },
        verification={"type": "body_contains", "expected": "marker_ok"},
        source=source,
    )


def _score(tid: str, total: float) -> CoverageScore:
    return CoverageScore(
        technique_id=tid,
        success_probability=total,
        risk_level=3,
        estimated_cost_seconds=3.0,
        never_tried_bonus=1.0,
        total_score=total,
    )


def test_family_is_explicit_or_derived_from_id() -> None:
    assert technique_family(_technique("sqli_error_union_1")) == "sqli_error"
    explicit = _technique("whatever_1")
    explicit.family = "sql_injection"
    assert technique_family(explicit) == "sql_injection"


def test_diversity_selector_avoids_two_variants_of_the_same_idea() -> None:
    a = _technique("sqli_error_union_1")
    b = _technique("sqli_error_boolean_1")
    c = _technique("ssrf_metadata_1", pre="ssrf", post="credential_leak")

    scores = [_score(a.id, 0.90), _score(b.id, 0.88), _score(c.id, 0.80)]
    by_id = {t.id: t for t in (a, b, c)}

    selected = select_diverse_top_k(scores, by_id, 2, lambda_=0.25)
    assert [s.technique_id for s in selected] == [a.id, c.id]

    selected_plain = select_diverse_top_k(scores, by_id, 2, lambda_=0.0)
    assert [s.technique_id for s in selected_plain] == [a.id, b.id]


def test_similarity_is_deterministic_and_bounded() -> None:
    a = _technique("sqli_error_union_1")
    b = _technique("sqli_error_boolean_1")
    c = _technique("ssrf_metadata_1", pre="ssrf", post="credential_leak")
    assert technique_similarity(a, b) > technique_similarity(a, c)
    for x in (a, b, c):
        for y in (a, b, c):
            assert 0.0 <= technique_similarity(x, y) <= 1.0


def test_specificity_component_breaks_ties_toward_the_precise_technique() -> None:
    node = CapabilityNode(
        hunt_id="hunt-cov",
        capability_type=CapabilityType.SQLI_ERROR,
        target="https://target.example/item?id=1",
        params={"param": "id", "method": "GET"},
    )
    specific = _technique(
        "sqli_specific",
        params_pattern={"param": "id", "method": "GET"},
    )
    generic = _technique("sqli_generic", params_pattern={})

    sc_specific = score_technique(specific, node)
    sc_generic = score_technique(generic, node)

    assert sc_specific.specificity_component > sc_generic.specificity_component
    assert sc_specific.total_score > sc_generic.total_score


def test_health_quarantines_only_generated_techniques() -> None:
    cfg = TechniqueHealthConfig()
    attempts = {
        "attempts": 10,
        "successes": 0,
        "failures": 10,
        "last_success_at": None,
        "last_failure_at": 100.0,
        "consecutive_failures": 10,
    }
    generated = _technique("generated_bad", source="generated")
    curated = _technique("curated_bad", source="curated")

    h_generated = compute_health(generated, attempt_summary=attempts, cfg=cfg)
    h_curated = compute_health(curated, attempt_summary=attempts, cfg=cfg)

    assert h_generated.effective_status == "quarantine"
    assert h_generated.quarantine_reason == "low_success_rate"
    assert h_generated.health_component < h_curated.health_component
    assert h_curated.effective_status == "active"


def test_health_does_not_punish_untested_techniques() -> None:
    cfg = TechniqueHealthConfig()
    health = compute_health(_technique("never_tried"), cfg=cfg)
    assert health.attempts == 0
    assert health.effective_status == "active"
    assert health.health_component == cfg.untested_health


def test_weights_are_configurable_and_renormalized() -> None:
    node = CapabilityNode(
        hunt_id="hunt-cov",
        capability_type=CapabilityType.SQLI_ERROR,
        target="https://target.example/item?id=1",
        params={"param": "id"},
    )
    technique = _technique("sqli_weighted")
    cfg = CoverageScoringConfig(
        weight_success=1.0,
        weight_risk=0.0,
        weight_cost=0.0,
        weight_never_tried=0.0,
        weight_specificity=0.0,
        weight_health=0.0,
        weight_confidence=0.0,
    )
    score = score_technique(technique, node, config=cfg)
    assert 0.0 <= score.total_score <= 1.0
    assert score.total_score == score.success_probability
