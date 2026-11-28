import asyncio
import os
import time

import pytest

from app import hunt_agent, mass_analysis, main as main_module
from app.mass_analysis import MassAnalysisOrchestrator, MassAnalysisNotFoundError
from app.models import HuntRun, HuntStatus, MassAnalysisRun, MassAnalysisStatus
from app.store import store_for_tests
from app.tests._support import install_test_store


def _fake_http(instruction, verbatim_user_request=None, **kwargs):
    time.sleep(0.05)
    return {"status": "done", "summary": "ok", "capability_nodes": [], "findings": []}


def _fake_js(instruction, verbatim_user_request=None, **kwargs):
    time.sleep(0.05)
    return {"status": "done", "summary": "ok", "capability_candidates": [], "findings": []}


def _slow_http(instruction, verbatim_user_request=None, **kwargs):
    time.sleep(0.5)
    return {"status": "done", "summary": "ok", "capability_nodes": [], "findings": []}


def _slow_js(instruction, verbatim_user_request=None, **kwargs):
    time.sleep(0.5)
    return {"status": "done", "summary": "ok", "capability_candidates": [], "findings": []}


@pytest.fixture(autouse=True)
def _reset_orchestrator():
    MassAnalysisOrchestrator._active_run_id = None
    with MassAnalysisOrchestrator._lock:
        MassAnalysisOrchestrator._tasks.clear()
        MassAnalysisOrchestrator._cancel_events.clear()
    yield
    MassAnalysisOrchestrator._active_run_id = None
    with MassAnalysisOrchestrator._lock:
        MassAnalysisOrchestrator._tasks.clear()
        MassAnalysisOrchestrator._cancel_events.clear()


@pytest.fixture
def fresh_store(monkeypatch):
    s = install_test_store()
    monkeypatch.setattr(hunt_agent, "store", s)
    monkeypatch.setattr(mass_analysis, "store", s)
    monkeypatch.setattr(main_module, "store", s)
    return s


def _patch_agents(monkeypatch, http=_fake_http, js=_fake_js):
    monkeypatch.setattr("app.analysis_agent.run_analysis_subagent", http)
    monkeypatch.setattr("app.js_analysis_agent.run_js_analysis_subagent", js)

    class _Msg:
        content = "# report"

    class _Choice:
        message = _Msg()

    class _Resp:
        choices = [_Choice()]

    fake_client = type("C", (), {"chat": lambda self, messages, tools=None: _Resp()})()
    monkeypatch.setattr("app.mass_analysis.llm_client_hunt", fake_client)


def test_two_files_done(monkeypatch, tmp_path, fresh_store):
    _patch_agents(monkeypatch)
    d = tmp_path / "dir"
    d.mkdir()
    (d / "a.txt").write_text("GET / HTTP/1.1\n")
    (d / "b.js").write_text("function x(){}\n")

    async def main():
        run = await MassAnalysisOrchestrator.start(directory=str(d), recursive=False)
        assert run.total_files == 2
        for _ in range(100):
            await asyncio.sleep(0.1)
            st = await MassAnalysisOrchestrator.get_status(run.id)
            if st.status.value in ("done", "error", "stopped"):
                break
        st = await MassAnalysisOrchestrator.get_status(run.id)
        assert st.status.value == "done", st.status.value
        assert st.current_index == 2
        hunt = fresh_store.get_hunt(run.hunt_id)
        assert hunt is not None
        assert hunt.status == HuntStatus.DONE

    asyncio.run(main())


def test_stop_hunt_stops_mass(monkeypatch, tmp_path, fresh_store):
    _patch_agents(monkeypatch, http=_slow_http, js=_slow_js)
    d = tmp_path / "dir"
    d.mkdir()
    (d / "a.txt").write_text("GET / HTTP/1.1\n")
    (d / "b.txt").write_text("GET /x HTTP/1.1\n")
    (d / "c.txt").write_text("GET /y HTTP/1.1\n")

    async def main():
        run = await MassAnalysisOrchestrator.start(directory=str(d), recursive=False)
        await asyncio.sleep(0.15)
        hunt = fresh_store.get_hunt(run.hunt_id)
        hunt_agent.stop_hunt(hunt.id)
        # wait for cooperative stop to finish
        for _ in range(50):
            await asyncio.sleep(0.1)
            st = fresh_store.get_mass_analysis_run(run.id)
            if st.status.value in ("stopped", "done", "error"):
                break
        st = fresh_store.get_mass_analysis_run(run.id)
        assert st.status == MassAnalysisStatus.STOPPED
        assert st.current_index < st.total_files

    asyncio.run(main())


def test_stop_mass_stops_hunt(monkeypatch, tmp_path, fresh_store):
    _patch_agents(monkeypatch, http=_slow_http, js=_slow_js)
    d = tmp_path / "dir"
    d.mkdir()
    (d / "a.txt").write_text("GET / HTTP/1.1\n")
    (d / "b.txt").write_text("GET /x HTTP/1.1\n")

    async def main():
        run = await MassAnalysisOrchestrator.start(directory=str(d), recursive=False)
        await asyncio.sleep(0.1)
        await MassAnalysisOrchestrator.stop(run.id)
        for _ in range(50):
            await asyncio.sleep(0.1)
            h = fresh_store.get_hunt(run.hunt_id)
            if h.status in (HuntStatus.STOPPED, HuntStatus.DONE, HuntStatus.ERROR):
                break
        h = fresh_store.get_hunt(run.hunt_id)
        assert h.status == HuntStatus.STOPPED

    asyncio.run(main())


def test_resolve_run_hunt_id_and_not_found(monkeypatch, tmp_path, fresh_store):
    _patch_agents(monkeypatch, http=_slow_http, js=_slow_js)
    d = tmp_path / "dir"
    d.mkdir()
    (d / "a.txt").write_text("GET / HTTP/1.1\n")
    (d / "b.txt").write_text("GET /x HTTP/1.1\n")

    async def main():
        run = await MassAnalysisOrchestrator.start(directory=str(d), recursive=False)
        await asyncio.sleep(0.1)
        run2 = fresh_store.get_mass_analysis_run(run.id)
        hunt_id = run2.hunt_id
        assert hunt_id is not None
        await MassAnalysisOrchestrator.stop(run.id)
        for _ in range(50):
            await asyncio.sleep(0.1)
            st = await MassAnalysisOrchestrator.get_status(run.id)
            if st.status.value in ("stopped", "done", "error"):
                break
        continued = await MassAnalysisOrchestrator.continue_run(hunt_id)
        assert continued.id == run.id
        for _ in range(50):
            await asyncio.sleep(0.1)
            st = await MassAnalysisOrchestrator.get_status(run.id)
            if st.status.value in ("done", "error", "stopped"):
                break
        # nonexistent
        with pytest.raises(MassAnalysisNotFoundError):
            await MassAnalysisOrchestrator.stop("mass_does_not_exist")
        with pytest.raises(MassAnalysisNotFoundError):
            await MassAnalysisOrchestrator.stop("hunt_does_not_exist")

    asyncio.run(main())


def test_stop_then_start_no_already_running(monkeypatch, tmp_path, fresh_store):
    _patch_agents(monkeypatch)
    d = tmp_path / "dir"
    d.mkdir()
    (d / "a.txt").write_text("GET / HTTP/1.1\n")

    async def main():
        run = await MassAnalysisOrchestrator.start(directory=str(d), recursive=False)
        for _ in range(50):
            await asyncio.sleep(0.1)
            st = await MassAnalysisOrchestrator.get_status(run.id)
            if st.status.value in ("done", "error", "stopped"):
                break
        await MassAnalysisOrchestrator.stop(run.id)
        # ensure task finished
        for _ in range(50):
            await asyncio.sleep(0.1)
            if MassAnalysisOrchestrator._active() is None:
                break
        d2 = tmp_path / "dir2"
        d2.mkdir()
        (d2 / "b.txt").write_text("GET / HTTP/1.1\n")
        run2 = await MassAnalysisOrchestrator.start(directory=str(d2), recursive=False)
        assert run2.id != run.id

    asyncio.run(main())


def test_empty_and_nested_recursive(monkeypatch, tmp_path, fresh_store):
    _patch_agents(monkeypatch)
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(RuntimeError) as exc:
        asyncio.run(MassAnalysisOrchestrator.start(directory=str(empty), recursive=False))
    assert "nessun file trovato" in str(exc.value)
    assert fresh_store.list_mass_analysis_runs() == []
    assert fresh_store.list_hunts() == []

    nested = tmp_path / "nested"
    (nested / "sub").mkdir(parents=True)
    (nested / "sub" / "x.txt").write_text("GET / HTTP/1.1\n")
    with pytest.raises(RuntimeError) as exc2:
        asyncio.run(MassAnalysisOrchestrator.start(directory=str(nested), recursive=False))
    assert "nessun file trovato" in str(exc2.value)
    assert fresh_store.list_mass_analysis_runs() == []
    assert fresh_store.list_hunts() == []

    async def main():
        run = await MassAnalysisOrchestrator.start(directory=str(nested), recursive=True)
        assert run.total_files == 1
        for _ in range(50):
            await asyncio.sleep(0.1)
            st = await MassAnalysisOrchestrator.get_status(run.id)
            if st.status.value in ("done", "error", "stopped"):
                break

    asyncio.run(main())


def test_create_run_error_no_orphan_hunt(monkeypatch, tmp_path, fresh_store):
    _patch_agents(monkeypatch)
    d = tmp_path / "dir"
    d.mkdir()
    (d / "a.txt").write_text("GET / HTTP/1.1\n")

    def boom(run):
        raise RuntimeError("boom")

    monkeypatch.setattr(fresh_store, "create_mass_analysis_run", boom)

    async def main():
        with pytest.raises(RuntimeError):
            await MassAnalysisOrchestrator.start(directory=str(d), recursive=False)

    asyncio.run(main())
    assert fresh_store.list_hunts() == []
    assert fresh_store.list_mass_analysis_runs() == []


def test_reset_with_mass_running(monkeypatch, tmp_path, fresh_store):
    _patch_agents(monkeypatch, http=_slow_http, js=_slow_js)
    d = tmp_path / "dir"
    d.mkdir()
    (d / "a.txt").write_text("GET / HTTP/1.1\n")

    async def start_run():
        run = await MassAnalysisOrchestrator.start(directory=str(d), recursive=False)
        await asyncio.sleep(0.1)
        return run

    run = asyncio.run(start_run())
    # quiesce
    main_module._quiesce_running_work()
    # reset project memory
    result = fresh_store.reset_project_memory()
    assert fresh_store.list_mass_analysis_runs() == []
    assert fresh_store.list_hunts() == []
    assert "mass_analysis_runs" in result["deleted"]


def test_reconcile_running_at_startup(fresh_store):
    from app.models import MassAnalysisRun
    r = MassAnalysisRun(directory="/tmp/x", status=MassAnalysisStatus.RUNNING, total_files=1)
    fresh_store.create_mass_analysis_run(r)
    MassAnalysisOrchestrator._active_run_id = r.id
    reconciled = MassAnalysisOrchestrator.reconcile_running_runs()
    assert r.id in reconciled
    assert MassAnalysisOrchestrator._active() is None
    assert fresh_store.get_mass_analysis_run(r.id).status == MassAnalysisStatus.ERROR
    assert fresh_store.get_mass_analysis_run(r.id).error_message == "interrotta dal riavvio del backend"
