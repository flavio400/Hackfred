import time

from app.models import CapabilityEdge, CapabilityNode, CapabilityType, TechniqueStats
from app.chain_scoring import ChainScoringConfig, score_chain, score_chain_detailed

HUNT_ID = "hunt_fake_test"
NOW = time.time()


def _node(capability_type: CapabilityType, confidence: int, age_hours: float) -> CapabilityNode:
    return CapabilityNode(
        hunt_id=HUNT_ID,
        capability_type=capability_type,
        target="https://fake-target.example",
        confidence=confidence,
        observed_at=NOW - age_hours * 3600.0,
    )


def _edge(source: CapabilityNode, target: CapabilityNode, technique_id: str) -> CapabilityEdge:
    return CapabilityEdge(
        hunt_id=HUNT_ID,
        source_node_id=source.id,
        target_node_id=target.id,
        technique_id=technique_id,
    )


def build_chain_fresh_high_impact():
    n1 = _node(CapabilityType.SSRF, confidence=4, age_hours=0.05)
    n2 = _node(CapabilityType.FILE_READ, confidence=4, age_hours=0.05)
    n3 = _node(CapabilityType.CREDENTIAL_LEAK, confidence=5, age_hours=0.02)
    edges = [
        _edge(n1, n2, "ssrf_to_internal_file_read"),
        _edge(n2, n3, "file_read_credentials_dump"),
    ]
    return [n1, n2, n3], edges


def build_chain_stale_high_impact():
    n1 = _node(CapabilityType.SSRF, confidence=4, age_hours=240.0)
    n2 = _node(CapabilityType.FILE_READ, confidence=4, age_hours=235.0)
    n3 = _node(CapabilityType.CREDENTIAL_LEAK, confidence=5, age_hours=230.0)
    edges = [
        _edge(n1, n2, "ssrf_to_internal_file_read"),
        _edge(n2, n3, "file_read_credentials_dump"),
    ]
    return [n1, n2, n3], edges


def build_chain_low_impact_fresh():
    n1 = _node(CapabilityType.OPEN_REDIRECT, confidence=5, age_hours=0.1)
    n2 = _node(CapabilityType.INFO_DISCLOSURE, confidence=5, age_hours=0.05)
    edges = [_edge(n1, n2, "open_redirect_to_info_disclosure_demo")]
    return [n1, n2], edges


def build_chain_historical_twin(technique_id: str):
    n1 = _node(CapabilityType.SSRF, confidence=4, age_hours=0.05)
    n2 = _node(CapabilityType.FILE_READ, confidence=4, age_hours=0.05)
    n3 = _node(CapabilityType.CREDENTIAL_LEAK, confidence=5, age_hours=0.02)
    edges = [
        _edge(n1, n2, technique_id),
        _edge(n2, n3, "file_read_credentials_dump"),
    ]
    return [n1, n2, n3], edges


def main() -> None:
    config = ChainScoringConfig.from_settings()

    chains = {
        "fresh_high_impact": build_chain_fresh_high_impact(),
        "stale_high_impact": build_chain_stale_high_impact(),
        "low_impact_fresh": build_chain_low_impact_fresh(),
    }

    results = {}
    for name, (nodes, edges) in chains.items():
        detail = score_chain_detailed(nodes, edges, config=config, now=NOW)
        results[name] = detail
        print(f"--- {name} ---")
        for key, value in detail.items():
            print(f"  {key}: {value}")

    s_fresh = results["fresh_high_impact"]["score"]
    s_stale = results["stale_high_impact"]["score"]
    s_low = results["low_impact_fresh"]["score"]

    print()
    print(f"score fresh_high_impact = {s_fresh:.4f}")
    print(f"score stale_high_impact = {s_stale:.4f}")
    print(f"score low_impact_fresh  = {s_low:.4f}")

    assert s_fresh > s_stale, "la catena fresca deve battere la gemella stale"
    assert s_stale > s_low, (
        "la catena stale ad alto impatto deve comunque restare sopra la "
        "catena a basso impatto fresca (vedi rationale nel docstring)"
    )
    assert results["stale_high_impact"]["staleness_penalty"] > 0.0
    assert results["fresh_high_impact"]["staleness_penalty"] == 0.0
    assert results["low_impact_fresh"]["staleness_penalty"] == 0.0

    assert score_chain(*chains["fresh_high_impact"], config=config, now=NOW) == s_fresh

    print()
    print("OK: ordinamento atteso confermato (fresh_high > stale_high > low_impact_fresh)")

    tid_small = "ssrf_to_internal_file_read_small_history"
    tid_large = "ssrf_to_internal_file_read_large_history"

    nodes_no_history, edges_no_history = build_chain_historical_twin(
        "ssrf_to_internal_file_read_no_history"
    )
    nodes_small, edges_small = build_chain_historical_twin(tid_small)
    nodes_large, edges_large = build_chain_historical_twin(tid_large)

    stats_small = {tid_small: TechniqueStats(technique_id=tid_small, successes=0, failures=2)}
    stats_large = {tid_large: TechniqueStats(technique_id=tid_large, successes=20, failures=180)}

    detail_no_history = score_chain_detailed(
        nodes_no_history, edges_no_history, config=config, now=NOW, technique_stats={}
    )
    detail_small_history = score_chain_detailed(
        nodes_small, edges_small, config=config, now=NOW, technique_stats=stats_small
    )
    detail_large_history = score_chain_detailed(
        nodes_large, edges_large, config=config, now=NOW, technique_stats=stats_large
    )

    s_no_history = detail_no_history["score"]
    s_small_history = detail_small_history["score"]
    s_large_history = detail_large_history["score"]

    print()
    print(f"score no_history     = {s_no_history:.4f}  (historical_component={detail_no_history['historical_component']:.4f})")
    print(f"score small_history   = {s_small_history:.4f}  (historical_component={detail_small_history['historical_component']:.4f})")
    print(f"score large_history   = {s_large_history:.4f}  (historical_component={detail_large_history['historical_component']:.4f})")

    assert s_small_history < s_no_history, (
        "una tecnica con storico di fallimenti deve ottenere uno score "
        "piu' basso della gemella senza storico negativo"
    )
    assert s_large_history < s_no_history, (
        "stesso criterio, storico ampio: deve valere a maggior ragione"
    )

    assert detail_no_history["historical_component"] == config.historical_neutral_rate
    assert detail_no_history["historical_modulation"] == 1.0

    assert detail_large_history["historical_component"] < detail_small_history["historical_component"]
    assert s_large_history < s_small_history, (
        "lo stesso tasso di fallimento sorretto da molte piu' osservazioni "
        "deve penalizzare la catena di piu' di poche osservazioni (shrinkage)"
    )
    assert (s_no_history - s_small_history) < (s_no_history - s_large_history)

    print()
    print(
        "OK: fattore storico confermato (no_history > small_history > "
        "large_history, shrinkage proporzionale al numero di osservazioni)"
    )


if __name__ == "__main__":
    main()
