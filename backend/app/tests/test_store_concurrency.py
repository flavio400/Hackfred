
from __future__ import annotations

import threading

from app.models import CapabilityNode, CapabilityType, ChatMessage
from app.store import store_for_tests


def test_concurrent_add_message_and_list_capability_nodes() -> None:
    store = store_for_tests()
    hunt_id = "hunt_concurrency"
    for index in range(20):
        store.add_capability_node(
            CapabilityNode(
                hunt_id=hunt_id,
                capability_type=CapabilityType.SSRF,
                target=f"https://target.local/{index}",
                confidence=3,
            )
        )

    errors: list[BaseException] = []
    barrier = threading.Barrier(8)

    def writer(worker: int) -> None:
        try:
            barrier.wait(timeout=5)
            for index in range(25):
                store.add_message(
                    ChatMessage(role="user", content=f"w{worker}-{index}")
                )
        except BaseException as exc:  # noqa: BLE001 - raccolto e riassertato
            errors.append(exc)

    def reader() -> None:
        try:
            barrier.wait(timeout=5)
            for _ in range(50):
                nodes = store.list_capability_nodes(hunt_id=hunt_id)
                assert len(nodes) == 20
        except BaseException as exc:  # noqa: BLE001 - raccolto e riassertato
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(4)]
    threads += [threading.Thread(target=reader) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
        assert not thread.is_alive(), "thread bloccato (deadlock o lock SQLite)"

    assert not errors, errors
    assert len(store.list_messages()) == 100
    assert len(store.list_capability_nodes(hunt_id=hunt_id)) == 20
