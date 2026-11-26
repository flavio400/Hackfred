import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(__file__))

from app.models import CapabilityStatus, CapabilityType  # noqa: E402
from app.store import Store, store_for_tests  # noqa: E402


def main() -> None:
    snapshot_path = os.path.join(
        tempfile.gettempdir(), "hackfred_test_state", "state_snapshot.json"
    )
    if os.path.exists(snapshot_path):
        os.remove(snapshot_path)

    store = store_for_tests()
    node = store.add_capability_node(
        __import__("app.models", fromlist=["CapabilityNode"]).CapabilityNode(
            hunt_id="hunt_test1",
            capability_type=CapabilityType.SSRF,
            target="https://victim.example/api/fetch?url=",
            params={"param": "url", "method": "GET"},
            evidence="risposta con Server: internal-metadata-proxy",
            confidence=4,
            source="manual",
        )
    )
    original_observed_at = node.observed_at
    print(f"[1] creato CapabilityNode id={node.id} observed_at={original_observed_at}")

    fetched = store.get_capability_node(node.id)
    assert fetched is not None, "get_capability_node ha restituito None per un id esistente"
    assert fetched.id == node.id
    assert fetched.capability_type == CapabilityType.SSRF
    assert fetched.target == "https://victim.example/api/fetch?url="
    assert fetched.confidence == 4
    assert fetched.status == CapabilityStatus.OPEN
    print("[2a] get_capability_node OK")

    assert store.get_capability_node("cap_non_esiste") is None
    print("[2a] get_capability_node su id inesistente -> None OK")

    noise = store.add_capability_node(
        __import__("app.models", fromlist=["CapabilityNode"]).CapabilityNode(
            hunt_id="hunt_altra",
            capability_type=CapabilityType.XSS_STORED,
            target="https://altro.example/",
            source="auto",
        )
    )

    by_hunt = store.list_capability_nodes(hunt_id="hunt_test1")
    assert [n.id for n in by_hunt] == [node.id], by_hunt

    by_type = store.list_capability_nodes(capability_type=CapabilityType.SSRF)
    assert node.id in [n.id for n in by_type]
    assert noise.id not in [n.id for n in by_type]

    by_status = store.list_capability_nodes(status=CapabilityStatus.OPEN)
    assert node.id in [n.id for n in by_status]

    by_combo = store.list_capability_nodes(
        hunt_id="hunt_test1", capability_type=CapabilityType.SSRF, status=CapabilityStatus.OPEN
    )
    assert [n.id for n in by_combo] == [node.id]

    by_combo_miss = store.list_capability_nodes(
        hunt_id="hunt_test1", capability_type=CapabilityType.XSS_STORED
    )
    assert by_combo_miss == []
    print("[2b] list_capability_nodes filtrata (hunt_id/capability_type/status) OK")

    updated = store.update_capability_node(
        node.id,
        evidence="confermato: risposta 200 con metadata IAM del cloud provider",
        confidence=5,
    )
    updated = store.apply_verdict_node_status(
        store.get_capability_node(node.id),
        CapabilityStatus.CONFIRMED,
    )
    assert updated is not None
    assert updated.status == CapabilityStatus.CONFIRMED
    assert updated.confidence == 5
    assert updated.evidence == "confermato: risposta 200 con metadata IAM del cloud provider"
    assert updated.target == "https://victim.example/api/fetch?url="
    assert updated.capability_type == CapabilityType.SSRF
    assert updated.observed_at == original_observed_at, (
        f"observed_at alterato senza richiesta esplicita: "
        f"{updated.observed_at} != {original_observed_at}"
    )
    print("[3a] update_capability_node parziale OK, observed_at invariato OK")

    new_observed_at = original_observed_at + 3600.0
    updated2 = store.update_capability_node(node.id, observed_at=new_observed_at)
    assert updated2 is not None
    assert updated2.observed_at == new_observed_at, "observed_at non aggiornato pur essendo stato passato esplicitamente"
    assert updated2.status == CapabilityStatus.CONFIRMED
    print("[3b] update_capability_node con observed_at esplicito OK")

    updated3 = store.update_capability_node(node.id, confidence=99)
    assert updated3.confidence == 5
    updated4 = store.update_capability_node(node.id, confidence=-3)
    assert updated4.confidence == 1
    store.update_capability_node(node.id, confidence=5)
    print("[3c] clamp di confidence fuori range (1-5) OK")

    assert store.update_capability_node("cap_non_esiste", confidence=3) is None
    print("[3d] update_capability_node su id inesistente -> None OK")

    assert store.get_capability_node(node.id) is not None, "nodo assente dal DB"

    store2 = Store(db_path=store._db_path)
    reloaded = store2.get_capability_node(node.id)
    assert reloaded is not None, "il nodo non sopravvive a un reload dello store"
    assert reloaded.status == CapabilityStatus.CONFIRMED
    assert reloaded.confidence == 5
    assert reloaded.observed_at == new_observed_at
    assert reloaded.evidence == "confermato: risposta 200 con metadata IAM del cloud provider"
    assert reloaded.capability_type == CapabilityType.SSRF
    assert reloaded.target == "https://victim.example/api/fetch?url="

    reloaded_noise = store2.get_capability_node(noise.id)
    assert reloaded_noise is not None
    assert reloaded_noise.hunt_id == "hunt_altra"

    reloaded_list = store2.list_capability_nodes(hunt_id="hunt_test1")
    assert [n.id for n in reloaded_list] == [node.id]
    print("[4] persistenza su disco e reload simulato dello store OK")

    print("\nTUTTI I CONTROLLI SUPERATI")


if __name__ == "__main__":
    main()
