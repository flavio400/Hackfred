from __future__ import annotations

import re
import sys
import uuid

from app.events import reset_event_sink, set_event_sink
from app.models import CapabilityNode, CapabilityStatus, ChainStatus
from app.tests._support import install_test_store

store = install_test_store()
from app.technique_library import list_techniques


def _seedable_nodes(count: int) -> list[CapabilityNode]:
    nodes: list[CapabilityNode] = []
    hunt_id = f"test-spine-{uuid.uuid4().hex[:12]}"
    for technique in list_techniques():
        params: dict[str, str] = {}
        for key, pattern in technique.precondition.params_pattern.items():
            if pattern == "*":
                params[key] = "anything"
            elif pattern.startswith("regex:"):
                expr = pattern[len("regex:"):]
                for candidate in ("GET", "200", "admin", "id", "1", "a"):
                    if re.match(expr, candidate):
                        params[key] = candidate
                        break
                if key not in params:
                    params[key] = "GET"
            else:
                params[key] = pattern
        nodes.append(
            CapabilityNode(
                hunt_id=hunt_id,
                capability_type=technique.precondition.capability_type,
                target="http://spine-test.example.com/",
                params=params,
                evidence="test seed deterministico (PROMPT 1)",
                source="auto",
            )
        )
        if len(nodes) >= count:
            break
    return nodes


def main() -> int:
    events: list[dict] = []
    token = set_event_sink(events.append)
    llm_calls_before = sum(1 for e in events if e.get("type") == "llm_call_end")
    failures: list[str] = []
    event_chain_ids: set[str] = set()
    green_nodes: list[CapabilityNode] = []
    try:
        green_nodes = _seedable_nodes(3)
        if not green_nodes:
            print(
                "SKIP: nessuna tecnica seedabile dalla libreria corrente "
                "(verifica techniques.yaml)",
                file=sys.stderr,
            )
            return 0
        orphan_hunt = f"test-spine-orphan-{uuid.uuid4().hex[:12]}"
        orphan = CapabilityNode(
            hunt_id=orphan_hunt,
            capability_type=green_nodes[0].capability_type,
            target="http://orphan-test.example.com/",
            params={},
            evidence="nodo orfano atteso (PROMPT 1)",
        )

        seeded_ids = [n.id for n in green_nodes]
        for node in green_nodes + [orphan]:
            store.add_capability_node(node)

        for hunt_id in {n.hunt_id for n in green_nodes}:
            proposed = store.list_chains(hunt_id=hunt_id, status=ChainStatus.PROPOSED)
            if not proposed:
                failures.append(
                    f"nessuna chain PROPOSED nello store per {hunt_id} "
                    "immediatamente dopo il seed (debounce non bypassato?)"
                )

        proposed_events = [
            e for e in events if e.get("type") == "hunt_chains_proposed"
        ]
        event_chain_ids = {cid for e in proposed_events for cid in e.get("chain_ids", [])}
        if not event_chain_ids:
            failures.append("nessun evento hunt_chains_proposed con chain_ids")
        else:
            for cid in event_chain_ids:
                if store.get_chain(cid) is None:
                    failures.append(f"evento riferisce chain {cid} non persistita")

        llm_calls_after = sum(1 for e in events if e.get("type") == "llm_call_end")
        if llm_calls_after != llm_calls_before:
            failures.append(
                f"trovate {llm_calls_after - llm_calls_before} chiamate LLM "
                "(llm_call_end) fra seed e proposta: il percorso NON e' "
                "interamente deterministico"
            )

        no_match_nodes = {
            e.get("node_id") for e in events if e.get("type") == "no_technique_match"
        }
        for nid in seeded_ids + [orphan.id]:
            has_chain = any(
                c.nodes and c.nodes[0].id == nid
                for c in store.list_chains(
                    hunt_id=store.get_capability_node(nid).hunt_id
                )
            )
            if not has_chain and nid not in no_match_nodes:
                failures.append(
                    f"nodo {nid}: NE' chain NE' evento no_technique_match "
                    "- violazione della garanzia di copertura (silenzio)"
                )

        for e in events:
            if "coverage_batch" in str(e.get("type", "")):
                failures.append(f"evento residuo di proposta automatica: {e.get('type')}")
    finally:
        reset_event_sink(token)

    if failures:
        for f in failures:
            print(f"FAIL: {f}", file=sys.stderr)
        return 1
    print(
        f"OK: spina dorsale deterministica - {len(green_nodes)} nodi verdi + 1 orfano, "
        f"{len(event_chain_ids)} chain nuove proposte, 0 chiamate LLM, copertura completa"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
