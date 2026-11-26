import tempfile
import time
from pathlib import Path

import yaml

from app.models import CapabilityEdge, CapabilityNode, CapabilityStatus, CapabilityType
from app.store import Store, store_for_tests
from app import technique_library as tl
from app import planner


HUNT_ID = "hunt_planner_test"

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
                "params_derivation": {
                    "via": "ssrf",
                    "internal_target": "{internal_target}",
                },
            },
            "payload_template": {
                "description": "placeholder",
                "method": "GET",
                "target_hint": "{target}",
                "notes": "",
            },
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
            "payload_template": {
                "description": "placeholder",
                "method": "GET",
                "target_hint": "{target}",
                "notes": "",
            },
            "verification": {"type": "body_regex", "expected": "(?i)password|secret"},
            "confidence_baseline": 3,
        },
        {
            "id": "open_redirect_phishing_credential_harvest",
            "name": "Open redirect usato per raccolta credenziali (debole, bassa confidence)",
            "precondition": {
                "capability_type": "open_redirect",
                "params_pattern": {"redirect_param": "*"},
            },
            "postcondition": {
                "capability_type": "credential_leak",
                "params_derivation": {"source": "phishing_via_open_redirect"},
            },
            "payload_template": {
                "description": "placeholder",
                "method": "GET",
                "target_hint": "{target}",
                "notes": "",
            },
            "verification": {"type": "out_of_band_callback", "expected": "credenziali ricevute"},
            "confidence_baseline": 1,
        },
        {
            "id": "cors_misconfig_reflected_origin",
            "name": "CORS misconfig (non applicabile in questo grafo di test)",
            "precondition": {
                "capability_type": "cors_misconfig",
                "params_pattern": {"endpoint": "*"},
            },
            "postcondition": {
                "capability_type": "cors_misconfig",
                "params_derivation": {"detail": "origin_reflected"},
            },
            "payload_template": {
                "description": "placeholder",
                "method": "GET",
                "target_hint": "{target}",
                "notes": "",
            },
            "verification": {"type": "header_present", "expected": "ACAO riflette Origin"},
            "confidence_baseline": 4,
        },
    ]
}


def _node(capability_type, confidence, params, status=CapabilityStatus.OPEN, target="https://fake-target.example"):
    return CapabilityNode(
        hunt_id=HUNT_ID,
        capability_type=capability_type,
        target=target,
        params=params,
        confidence=confidence,
        status=status,
    )


def main() -> None:
    tmp_dir = Path(tempfile.mkdtemp())
    lib_path = tmp_dir / "tmp_technique_library.yaml"
    with lib_path.open("w", encoding="utf-8") as fh:
        yaml.safe_dump(TEST_LIBRARY, fh, allow_unicode=True, sort_keys=False)
    _techniques = tl.load_techniques(path=lib_path)
    tl._TECHNIQUES = _techniques
    tl._PRECONDITION_INDEX = tl._build_precondition_index(_techniques)

    store = store_for_tests()

    n_ssrf = _node(
        CapabilityType.SSRF,
        confidence=4,
        params={"internal_target": "169.254.169.254"},
    )
    n_open_redirect = _node(
        CapabilityType.OPEN_REDIRECT,
        confidence=3,
        params={"redirect_param": "next"},
    )
    n_dead_cors = _node(
        CapabilityType.CORS_MISCONFIG,
        confidence=2,
        params={"endpoint": "/api/x"},
    )

    for n in (n_ssrf, n_open_redirect, n_dead_cors):
        store.add_capability_node(n)
    store.apply_verdict_node_status(n_dead_cors, CapabilityStatus.DEAD_END)

    now = time.time()
    chains = planner.find_chains(
        hunt_id=HUNT_ID,
        store=store,
        min_score=0.2,
        now=now,
    )

    print(f"catene trovate (dopo soglia+dedup): {len(chains)}")
    for c in chains:
        print(
            f"  score={c.score:.4f}  hops={len(c.hops)}  "
            f"tecniche={c.technique_ids}  "
            f"obiettivo_finale={c.final_node.capability_type.value}@{c.final_node.target} "
            f"params={c.final_node.params}"
        )


    best = max(chains, key=lambda c: c.score)
    assert len(best.hops) == 2, f"attesi 2 hop nella catena migliore, trovati {len(best.hops)}"
    assert best.technique_ids == [
        "ssrf_to_internal_file_read",
        "file_read_credentials_dump",
    ], best.technique_ids
    assert best.root_node.id == n_ssrf.id
    assert best.final_node.capability_type == CapabilityType.CREDENTIAL_LEAK
    assert best.final_node.params["source"] == "config_file_via_ssrf"
    print("OK: catena a 2 hop attesa trovata, con la tecnica giusta ad ogni passo")

    from app.chain_scoring import score_chain

    independent_score = score_chain(best.nodes, best.edges, now=now)
    assert abs(independent_score - best.score) < 1e-9, (
        independent_score,
        best.score,
    )
    print(f"OK: score della catena migliore coerente con score_chain indipendente ({best.score:.4f})")

    final_objectives = [(c.final_node.capability_type, c.final_node.target) for c in chains]
    assert final_objectives.count((CapabilityType.CREDENTIAL_LEAK, "https://fake-target.example")) == 1, (
        "la deduplica doveva lasciare una sola catena per l'obiettivo credential_leak"
    )
    weak_chain_present = any(
        c.technique_ids == ["open_redirect_phishing_credential_harvest"] for c in chains
    )
    assert not weak_chain_present, "la catena debole ridondante doveva essere scartata dalla deduplica"
    print("OK: catena ridondante verso lo stesso obiettivo deduplicata (tenuta solo la migliore)")

    assert all(c.root_node.id != n_dead_cors.id for c in chains)
    print("OK: nessuna catena parte da un nodo dead_end")

    assert all("cors_misconfig_reflected_origin" not in c.technique_ids for c in chains)
    print("OK: nessuna tecnica non applicabile e' entrata nelle catene trovate")

    print()
    print("TUTTI I CRITERI DI ACCETTAZIONE VERIFICATI")


if __name__ == "__main__":
    main()
