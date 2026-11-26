
from __future__ import annotations

from app.models import HuntRun, HuntStatus, Operation, OperationStatus
from app.store import store_for_tests


def _hunt(store) -> HuntRun:
    return store.add_hunt(
        HuntRun(
            origin="url",
            origin_ref="http://target.local",
            target="http://target.local",
            status=HuntStatus.RUNNING,
        )
    )


def test_stale_write_cannot_undo_stop() -> None:
    store = store_for_tests()
    hunt = _hunt(store)

    stopping = store.get_hunt(hunt.id)
    assert stopping is not None
    stopping.status = HuntStatus.STOPPED
    stopping.pending_operation_ids = []
    store.update_hunt(stopping)
    assert store.get_hunt(hunt.id).status == HuntStatus.STOPPED

    stale = store.get_hunt(hunt.id)
    assert stale is not None
    stale.status = HuntStatus.RUNNING
    stale.pending_operation_ids = ["op_stale"]
    store.update_hunt(stale)

    persisted = store.get_hunt(hunt.id)
    assert persisted.status == HuntStatus.STOPPED
    assert persisted.pending_operation_ids == []


def test_force_status_is_the_only_exit_from_stopped() -> None:
    store = store_for_tests()
    hunt = _hunt(store)

    stopped = store.get_hunt(hunt.id)
    stopped.status = HuntStatus.STOPPED
    store.update_hunt(stopped)

    resumed = store.get_hunt(hunt.id)
    resumed.status = HuntStatus.RUNNING
    store.update_hunt(resumed, force_status=True)

    assert store.get_hunt(hunt.id).status == HuntStatus.RUNNING


def test_stopped_write_itself_is_always_allowed() -> None:
    store = store_for_tests()
    hunt = _hunt(store)

    stopping = store.get_hunt(hunt.id)
    stopping.status = HuntStatus.STOPPED
    store.update_hunt(stopping)

    assert store.get_hunt(hunt.id).status == HuntStatus.STOPPED


def test_operation_hunt_id_survives_stale_snapshot() -> None:
    store = store_for_tests()
    hunt = _hunt(store)

    op = Operation(
        tool_name="nmap",
        category="recon",
        args={"target": "target.local"},
        description="port scan",
    )
    store.add_operation(op)
    assert store.get_operation(op.id).hunt_id is None

    tagged = store.get_operation(op.id)
    tagged.hunt_id = hunt.id
    store.update_operation(tagged)
    assert store.get_operation(op.id).hunt_id == hunt.id

    stale = store.get_operation(op.id)
    stale.hunt_id = None
    stale.status = OperationStatus.RUNNING
    store.update_operation(stale)

    persisted = store.get_operation(op.id)
    assert persisted.hunt_id == hunt.id
    assert persisted.status == OperationStatus.RUNNING


def test_operation_created_with_hunt_id_persists_it() -> None:
    store = store_for_tests()
    hunt = _hunt(store)

    op = Operation(
        tool_name="dirsearch",
        category="recon",
        args={"url": "http://target.local"},
        description="fuzzing path",
        hunt_id=hunt.id,
    )
    store.add_operation(op)

    assert store.get_operation(op.id).hunt_id == hunt.id
