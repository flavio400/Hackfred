from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from typing import Optional

from .config import settings
from .events import emit_event
from .models import HuntRun, MassAnalysisRun, MassAnalysisStatus, UploadedFile
from .store import store
from .hunt_agent import _persist_capability_candidates

logger = logging.getLogger("hackfred.mass_analysis")

_HTTP_EXTS = {".txt", ".log", ".har", ".json", ".jsonl", ".xml"}
_JS_EXTS = {".js", ".mjs"}


def _collect_files(directory: str, recursive: bool, file_types: Optional[list[str]]) -> list[str]:
    files: list[str] = []
    if recursive:
        for root, _dirs, fnames in os.walk(directory):
            for fn in fnames:
                files.append(os.path.join(root, fn))
    else:
        for fn in os.listdir(directory):
            p = os.path.join(directory, fn)
            if os.path.isfile(p):
                files.append(p)
    if file_types:
        allowed = set(file_types)
        files = [f for f in files if os.path.splitext(f)[1].lower().lstrip(".") in allowed or os.path.splitext(f)[1].lower() in allowed]
    files.sort()
    return files


class MassAnalysisOrchestrator:
    _active_run_id: Optional[str] = None
    _lock = threading.Lock()

    @classmethod
    def _set_active(cls, run_id: Optional[str]) -> None:
        with cls._lock:
            cls._active_run_id = run_id

    @classmethod
    def _active(cls) -> Optional[str]:
        with cls._lock:
            return cls._active_run_id

    @classmethod
    async def start(
        cls,
        directory: str,
        recursive: bool = False,
        file_types: Optional[list[str]] = None,
        hunt_id: Optional[str] = None,
    ) -> MassAnalysisRun:
        if cls._active() is not None:
            active = store.get_mass_analysis_run(cls._active())
            if active is not None and active.status == MassAnalysisStatus.RUNNING:
                raise RuntimeError("mass analysis già in esecuzione")
            cls._set_active(None)

        if not os.path.isdir(directory):
            raise RuntimeError(f"directory inesistente: {directory}")

        files = _collect_files(directory, recursive, file_types)

        if hunt_id is None:
            hunt = HuntRun(origin="mass_analysis", origin_ref=directory, target=directory)
            store.add_hunt(hunt)
            hunt_id = hunt.id

        run = MassAnalysisRun(
            directory=directory,
            status=MassAnalysisStatus.RUNNING,
            total_files=len(files),
            recursive=recursive,
            file_types=list(file_types or []),
            hunt_id=hunt_id,
            files=files,
        )
        store.create_mass_analysis_run(run)
        cls._set_active(run.id)
        asyncio.create_task(cls._run_loop(run.id))
        return run

    @classmethod
    async def _run_loop(cls, run_id: str) -> None:
        try:
            run = store.get_mass_analysis_run(run_id)
            if run is None:
                return
            files = list(run.files or [])
            if not files:
                files = _collect_files(run.directory, run.recursive, run.file_types)
                run.files = files
                run.total_files = len(files)
                store.update_mass_analysis_run(run)
            i = run.current_index
            while i < len(files):
                run = store.get_mass_analysis_run(run_id)
                if run is None:
                    break
                if run.status in (MassAnalysisStatus.STOPPED, MassAnalysisStatus.PAUSED):
                    break
                path = files[i]
                try:
                    count = await asyncio.to_thread(cls._process_file_sync, path, run)
                except Exception as e:  # noqa: BLE001
                    logger.warning("mass_analysis: errore su %s: %s", path, e)
                    count = 0
                run = store.get_mass_analysis_run(run_id)
                if run is None:
                    break
                run.current_index = i + 1
                run.processed_files = list(run.processed_files) + [path]
                run.nodes_created = (run.nodes_created or 0) + (count or 0)
                run.updated_at = time.time()
                store.update_mass_analysis_run(run)
                emit_event({
                    "type": "mass_analysis_progress",
                    "run_id": run.id,
                    "current_index": run.current_index,
                    "total_files": run.total_files,
                    "nodes_created": run.nodes_created,
                    "current_file": path,
                })
                i += 1
                await asyncio.sleep(0.1)
            run = store.get_mass_analysis_run(run_id)
            if run is not None and run.status == MassAnalysisStatus.RUNNING:
                run.status = MassAnalysisStatus.DONE
                run.updated_at = time.time()
                store.update_mass_analysis_run(run)
                emit_event({"type": "mass_analysis_progress", "run_id": run.id, "status": "done"})
        except Exception as e:  # noqa: BLE001
            logger.exception("mass_analysis: loop fallito")
            run = store.get_mass_analysis_run(run_id)
            if run is not None:
                run.status = MassAnalysisStatus.ERROR
                run.error_message = str(e)
                run.updated_at = time.time()
                store.update_mass_analysis_run(run)
        finally:
            if cls._active() == run_id:
                cls._set_active(None)

    @classmethod
    def _process_file_sync(cls, path: str, run: MassAnalysisRun) -> int:
        kind = _detect_type(path)
        import uuid
        file_id = f"file_{uuid.uuid4().hex[:10]}"
        uf = UploadedFile(
            id=file_id,
            filename=os.path.basename(path),
            path=path,
            size=os.path.getsize(path) if os.path.exists(path) else 0,
            content_type="text/plain",
            kind="js_library" if kind == "js" else "http_dump",
        )
        store.add_file(uf)

        hunt = store.get_hunt(run.hunt_id) if run.hunt_id else None
        if hunt is None:
            hunt = HuntRun(origin="mass_analysis", origin_ref=run.directory, target=run.directory)
            store.add_hunt(hunt)
            run.hunt_id = hunt.id
            store.update_mass_analysis_run(run)

        if kind == "js":
            from .js_analysis_agent import run_js_analysis_subagent
            instruction = f"FILE_ID: {file_id}\n\nAnalizza la libreria JS."
            result = run_js_analysis_subagent(instruction, verbatim_user_request=None)
            nodes = result.get("capability_candidates") or []
            source_label = "js_analysis"
        else:
            from .analysis_agent import run_analysis_subagent
            instruction = f"FILE_ID: {file_id}\n\nAnalizza il dump HTTP."
            result = run_analysis_subagent(instruction, verbatim_user_request=None)
            nodes = result.get("capability_nodes") or []
            source_label = "analysis"

        if result.get("status") != "error":
            try:
                store.set_file_analysis_result(file_id, result.get("summary") or "", nodes)
            except Exception:
                pass

        try:
            added, modified = _persist_capability_candidates(hunt, nodes, source_label)
            return len(added) + len(modified)
        except Exception as e:  # noqa: BLE001
            logger.warning("mass_analysis: seed fallito per %s: %s", path, e)
            return 0

    @classmethod
    async def stop(cls, run_id: str) -> MassAnalysisRun:
        run = store.get_mass_analysis_run(run_id)
        if run is None:
            raise RuntimeError("run non trovata")
        run.status = MassAnalysisStatus.STOPPED
        run.updated_at = time.time()
        store.update_mass_analysis_run(run)
        return run

    @classmethod
    async def continue_run(cls, run_id: str) -> MassAnalysisRun:
        run = store.get_mass_analysis_run(run_id)
        if run is None:
            raise RuntimeError("run non trovata")
        if run.status not in (MassAnalysisStatus.STOPPED, MassAnalysisStatus.PAUSED, MassAnalysisStatus.ERROR):
            raise RuntimeError("run non ripristinabile")
        if not run.files:
            run.files = _collect_files(run.directory, run.recursive, run.file_types)
            run.total_files = len(run.files)
        run.status = MassAnalysisStatus.RUNNING
        run.updated_at = time.time()
        store.update_mass_analysis_run(run)
        if cls._active() is None:
            cls._set_active(run_id)
            asyncio.create_task(cls._run_loop(run_id))
        return run

    @classmethod
    async def get_status(cls, run_id: str) -> MassAnalysisRun:
        run = store.get_mass_analysis_run(run_id)
        if run is None:
            raise RuntimeError("run non trovata")
        return run


def _detect_type(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    if ext in _JS_EXTS:
        return "js"
    if ext in _HTTP_EXTS:
        return "http"
    try:
        with open(path, "rb") as f:
            head = f.read(200)
        text = head.decode("utf-8", errors="replace").lower()
        if "http/" in text:
            return "http"
        if "function" in text or "var " in text:
            return "js"
    except Exception:
        pass
    return "http"
