import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(__file__))

os.environ.setdefault(
    "HACKFRED_DB_PATH",
    os.path.join(tempfile.mkdtemp(prefix="hackfred_api_test_"), "bootstrap.db"),
)

from fastapi.testclient import TestClient  # noqa: E402

from app.config import settings  # noqa: E402
from app.models import CapabilityStatus  # noqa: E402
from app.tests._support import install_test_store  # noqa: E402

store = install_test_store()

from app.main import app  # noqa: E402

client = TestClient(app)
_login = client.post("/auth/login", json={"password": settings.hackfred_password})
assert _login.status_code == 200, _login.text
client.headers["Authorization"] = f"Bearer {_login.json()['token']}"


def main() -> None:
    snapshot = os.path.join(
        tempfile.gettempdir(), "hackfred_test_state", "state_snapshot.json"
    )
    if os.path.exists(snapshot):
        os.remove(snapshot)

    resp = client.post(
        "/capability-nodes",
        json={
            "hunt_id": "hunt_manual1",
            "capability_type": "idor",
            "target": "https://victim.example/api/orders/123",
            "params": {"param": "order_id"},
            "evidence": "cambiando order_id vedo ordini di altri utenti",
            "confidence": 4,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["capability_type"] == "idor"
    assert body["source"] == "manual", "source non forzato a 'manual'"
    assert body["status"] == CapabilityStatus.OPEN.value
    assert body["hunt_id"] == "hunt_manual1"
    node_id = body["id"]
    print("[OK] POST con capability_type valido crea il nodo, source='manual'")

    stored = store.get_capability_node(node_id)
    assert stored is not None
    assert stored.source == "manual"
    print("[OK] il nodo è presente in store.capability_nodes come un nodo qualsiasi")

    before_count = len(store.list_capability_nodes())
    resp2 = client.post(
        "/capability-nodes",
        json={
            "hunt_id": "hunt_manual1",
            "capability_type": "sql_injection_tipo_non_esiste",
            "target": "https://victim.example/",
        },
    )
    assert 400 <= resp2.status_code < 500, f"status inatteso: {resp2.status_code}"
    detail = resp2.json().get("detail", "")
    assert "sql_injection_tipo_non_esiste" in detail, detail
    assert "idor" in detail or "ssrf" in detail, "il messaggio non elenca i valori ammessi"
    after_count = len(store.list_capability_nodes())
    assert after_count == before_count, "un nodo con tipo invalido è stato comunque creato (scartato in silenzio NO, qui proprio creato!)"
    print(f"[OK] POST con capability_type invalido -> {resp2.status_code}, messaggio chiaro, nessun nodo creato")
    print(f"     detail: {detail}")

    resp3 = client.post(
        "/capability-nodes",
        json={"hunt_id": "hunt_manual1", "capability_type": "ssrf", "target": "   "},
    )
    assert resp3.status_code == 400, resp3.text
    print("[OK] target vuoto -> 400")

    print("\nTUTTI I CONTROLLI SUPERATI")


if __name__ == "__main__":
    main()
