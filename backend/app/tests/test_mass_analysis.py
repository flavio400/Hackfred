import os
import tempfile
import asyncio

from app.mass_analysis import MassAnalysisOrchestrator
from app import mass_analysis as ma
from app.store import store
from app.db import configure_db_path


def test_mass_analysis_orchestrator(monkeypatch, tmp_path):
    configure_db_path(":memory:")
    def fake_http(instruction, verbatim_user_request=None):
        return {"status": "done", "summary": "ok", "capability_nodes": []}
    def fake_js(instruction, verbatim_user_request=None):
        return {"status": "done", "summary": "ok", "capability_candidates": []}
    monkeypatch.setattr("app.analysis_agent.run_analysis_subagent", fake_http)
    monkeypatch.setattr("app.js_analysis_agent.run_js_analysis_subagent", fake_js)

    d = tmp_path / "dir"
    d.mkdir()
    (d / "a.txt").write_text("GET / HTTP/1.1\n")
    (d / "b.js").write_text("function x(){}\n")

    async def main():
        run = await MassAnalysisOrchestrator.start(directory=str(d), recursive=False)
        assert run.total_files == 2
        for _ in range(50):
            await asyncio.sleep(0.2)
            st = await MassAnalysisOrchestrator.get_status(run.id)
            if st.status.value in ("done", "error", "stopped"):
                break
        st = await MassAnalysisOrchestrator.get_status(run.id)
        assert st.status.value == "done"
        assert st.current_index == 2

    asyncio.run(main())
