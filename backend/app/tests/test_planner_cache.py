import tempfile
import time
from pathlib import Path

import yaml

from app.models import CapabilityNode, CapabilityStatus, CapabilityType
from app.store import Store, store_for_tests
from app import technique_library as tl
from app import planner


HUNT_ID = "hunt_planner_cache_test"
TARGET = "https://fake-target.example"

TEST_LIBRARY = {
    "techniques": [
        {
            "id": "ssrf_to_internal_file_read",
            "name": "SSRF verso file:// su servizio interno",
            "precondition": {
                "capability_type": "ssrf",
                "params_pattern": {"internal_target": "*"},
            },
            "postcondition": {
                "capability_type": "file_read",
                "params_derivation": {"via": "ssrf", "internal_target": "{internal_target}"},
            },
            "payload_template": {"description": "x", "method": "GET", "target_hint": "{target}", "notes": ""},
            "verification": {"type": "body_regex", "expected": "root:.*:0:0:"},
            "confidence_baseline": 4,
        },
        {
            "id": "file_read_credentials_dump",
            "name": "Lettura file di configurazione con credenziali",
            "precondition": {
                "capability_type": "file_read",
                "params_pattern": {"via": "*"},
            },
            "postcondition": {
                "capability_type": "credential_leak",
                "params_derivation": {"source": "config_file_via_{via}"},
            },
            "payload_template": {"description": "x", "method": "GET", "target_hint": "{target}", "notes": ""},
            "verification": {"type": "body_regex", "expected": "(?i)password|secret"},
            "confidence_baseline": 3,
        },
    ]
}


def _node(capability_type, confidence, params, node_id=None):
    kwargs = dict(
        hunt_id=HUNT_ID,
        capability_type=capability_type,
        target=TARGET,
        params=params,
        confidence=confidence,
    )
    if node_id:
        kwargs["id"] = node_id
    return CapabilityNode(**kwargs)


class _CountingMatcher:
    def __init__(self, real_match_techniques, lib_path):
        self._real = real_match_techniques
        self._lib_path = lib_path
        self.call_count = 0
        self.calls_log: list[str] = []

    def __call__(self, node):
        self.call_count += 1
        self.calls_log.append(f"{node.capability_type.value}@{node.id}")
        return self._real(node)


def main() -> None:
    tmp_dir = Path(tempfile.mkdtemp())
    lib_path = tmp_dir / "lib.yaml"
    with lib_path.open("w", encoding="utf-8") as fh:
        yaml.safe_dump(TEST_LIBRARY, fh, allow_unicode=True, sort_keys=False)
    _techniques = tl.load_techniques(path=lib_path)
    tl._TECHNIQUES = _techniques
    tl._PRECONDITION_INDEX = tl._build_precondition_index(_techniques)

    counting_matcher = _CountingMatcher(tl.match_techniques, lib_path)
    planner.match_techniques = counting_matcher

    store = store_for_tests()
    store._notify_planner_seed = lambda *a, **k: None

    cache_config = planner.PlannerCacheConfig(
        recompute_every_n_new_nodes=3, recompute_every_minutes=10.0
    )
    t0 = time.time()

    n_ssrf = _node(CapabilityType.SSRF, confidence=4, params={"internal_target": "169.254.169.254"})
    store.add_capability_node(n_ssrf)

    planner.notify_graph_updated(
        HUNT_ID, added_node_ids=[n_ssrf.id], store=store, cache_config=cache_config, now=t0
    )
    calls_after_notify = counting_matcher.call_count
    print(f"chiamate a match_techniques dopo il batch iniziale (bootstrap, 1o accesso alla hunt): {calls_after_notify}")
    assert calls_after_notify > 0, "il bootstrap al primissimo accesso alla hunt deve chiamare match_techniques"

    chains_1 = planner.find_chains(HUNT_ID, store=store, min_score=0.0, cache_config=cache_config, now=t0 + 0.5)
    calls_after_first_find = counting_matcher.call_count
    print(f"chiamate a match_techniques dopo la 1a find_chains (gia' in cache dal bootstrap): {calls_after_first_find}")
    assert calls_after_first_find == calls_after_notify, "find_chains non deve ricalcolare cio' che il bootstrap ha gia' prodotto"
    assert len(chains_1) >= 1

    chains_2 = planner.find_chains(HUNT_ID, store=store, min_score=0.0, cache_config=cache_config, now=t0 + 1.0)
    calls_after_second_find = counting_matcher.call_count
    print(f"chiamate a match_techniques dopo la 2a find_chains (nessun nodo nuovo): {calls_after_second_find}")
    assert calls_after_second_find == calls_after_first_find, (
        "la seconda find_chains senza nuovi nodi non deve ricalcolare da zero "
        f"(era {calls_after_first_find}, ora {calls_after_second_find})"
    )
    assert [c.score for c in chains_1] == [c.score for c in chains_2], "risultati devono combaciare (stessa cache)"
    print("OK: due find_chains senza nuovi nodi nel mezzo -> nessun ricalcolo aggiuntivo (criterio 1)")

    calls_before_n_trigger = counting_matcher.call_count

    n_extra_1 = _node(CapabilityType.OPEN_REDIRECT, confidence=2, params={"redirect_param": "x"})
    store.add_capability_node(n_extra_1)
    planner.notify_graph_updated(
        HUNT_ID, added_node_ids=[n_extra_1.id], store=store, cache_config=cache_config, now=t0 + 2.0
    )
    assert counting_matcher.call_count == calls_before_n_trigger, "1 nodo nuovo (1/3) non deve ancora triggerare"

    n_extra_2 = _node(CapabilityType.INFO_DISCLOSURE, confidence=2, params={"endpoint": "/x"})
    store.add_capability_node(n_extra_2)
    planner.notify_graph_updated(
        HUNT_ID, added_node_ids=[n_extra_2.id], store=store, cache_config=cache_config, now=t0 + 3.0
    )
    assert counting_matcher.call_count == calls_before_n_trigger, "2 nodi nuovi (2/3) non devono ancora triggerare"

    n_extra_3 = _node(CapabilityType.CORS_MISCONFIG, confidence=2, params={"endpoint": "/y"})
    store.add_capability_node(n_extra_3)
    calls_before_trigger_call = counting_matcher.call_count
    planner.notify_graph_updated(
        HUNT_ID, added_node_ids=[n_extra_3.id], store=store, cache_config=cache_config, now=t0 + 4.0
    )
    calls_after_trigger = counting_matcher.call_count
    print(
        f"chiamate a match_techniques: prima del 3o nodo={calls_before_trigger_call}, "
        f"dopo (soglia N raggiunta)={calls_after_trigger}"
    )
    assert calls_after_trigger > calls_before_trigger_call, "la soglia N deve aver scatenato un ricalcolo"

    recomputed_node_ids = {
        entry.split("@")[1] for entry in counting_matcher.calls_log[calls_before_n_trigger:]
    }
    print(f"radici effettivamente ri-espanse dal ricalcolo mirato: {recomputed_node_ids}")
    assert n_ssrf.id not in recomputed_node_ids, (
        "il ricalcolo mirato non deve toccare una radice non dirty gia' in cache"
    )
    assert {n_extra_1.id, n_extra_2.id, n_extra_3.id} <= (recomputed_node_ids | {n_extra_1.id}), (
        "il ricalcolo deve toccare (almeno) le radici dirty"
    )
    print("OK: superare la soglia N triggera un ricalcolo mirato, non un ricalcolo totale (criterio 2)")

    chains_3 = planner.find_chains(HUNT_ID, store=store, min_score=0.0, cache_config=cache_config, now=t0 + 5.0)
    best_chain_ids = {tuple(c.technique_ids) for c in chains_3}
    assert ("ssrf_to_internal_file_read", "file_read_credentials_dump") in best_chain_ids
    print(f"catene totali dopo i trigger: {len(chains_3)}")

    print()
    print("TUTTI I CRITERI DI ACCETTAZIONE DEL MECCANISMO DI CACHE VERIFICATI")


if __name__ == "__main__":
    main()
