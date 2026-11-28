from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from typing import Optional

from .config import settings
from .events import emit_event
from .models import ChatMessage, HuntRun, HuntStatus, MassAnalysisRun, MassAnalysisStatus, UploadedFile
from .store import store
from .hunt_agent import _persist_capability_candidates
from .llm_client import llm_client_hunt
try:
    from .analysis_agent import MASS_ANALYSIS_SYSTEM_PROMPT as HTTP_MASS_PROMPT
except Exception:  # noqa: BLE001
    HTTP_MASS_PROMPT = ""
try:
    from .js_analysis_agent import MASS_ANALYSIS_SYSTEM_PROMPT as JS_MASS_PROMPT
except Exception:  # noqa: BLE001
    JS_MASS_PROMPT = ""

MASS_ANALYSIS_SYSTEM_PROMPT = HTTP_MASS_PROMPT or JS_MASS_PROMPT
MASS_ANALYSIS_FINAL_REPORT_SYSTEM_PROMPT = """\\
Sei un analista senior di sicurezza. Genera UN SOLO report finale in markdown, lungo e dettagliato,
basato sui findings strutturati forniti. Includi: executive summary; metodologia e perimetro;
riepilogo findings per severità; sezioni dettagliate per finding (descrizione, file/posizione,
evidenza, impatto, riproduzione se applicabile, remediation); findings correlati/cross-file
deduplicati; appendice per file; limiti e file non analizzati.
NON reinviare codice sorgente completo, solo findings ed evidenze.
"""

logger = logging.getLogger("hackfred.mass_analysis")

_HTTP_EXTS = {".txt", ".log", ".har", ".json", ".jsonl", ".xml"}
_JS_EXTS = {".js", ".mjs"}


class MassAnalysisNotFoundError(RuntimeError):
    """Eccezione distinta per run mass analysis inesistente."""


class MassAnalysisStateError(RuntimeError):
    """Stato non valido per l'operazione richiesta."""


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
        files = [
            f
            for f in files
            if os.path.splitext(f)[1].lower().lstrip(".") in allowed
            or os.path.splitext(f)[1].lower() in allowed
        ]
    files.sort()
    return files


def _resolve_run(run_id: str) -> MassAnalysisRun:
    run = store.get_mass_analysis_run(run_id)
    if run is not None:
        return run
    if run_id.startswith("hunt_"):
        run = store.get_mass_analysis_run_by_hunt(run_id)
        if run is not None:
            return run
    raise MassAnalysisNotFoundError(f"mass analysis non trovata per id {run_id}")


class MassAnalysisOrchestrator:
    _active_run_id: Optional[str] = None
    _lock = threading.Lock()
    _tasks: dict[str, asyncio.Task] = {}
    _cancel_events: dict[str, threading.Event] = {}

    @classmethod
    def _set_active(cls, run_id: Optional[str]) -> None:
        with cls._lock:
            cls._active_run_id = run_id

    @classmethod
    def _active(cls) -> Optional[str]:
        with cls._lock:
            return cls._active_run_id

    @classmethod
    def _get_task(cls, run_id: str) -> Optional[asyncio.Task]:
        with cls._lock:
            return cls._tasks.get(run_id)

    @classmethod
    def _cancel_event(cls, run_id: str, create: bool = True) -> Optional[threading.Event]:
        with cls._lock:
            ev = cls._cancel_events.get(run_id)
            if ev is None and create:
                ev = threading.Event()
                cls._cancel_events[run_id] = ev
            return ev

    @classmethod
    def _register_task(cls, run_id: str, task: asyncio.Task) -> None:
        with cls._lock:
            cls._tasks[run_id] = task

    @classmethod
    def _remove_task(cls, run_id: str, task: asyncio.Task) -> None:
        with cls._lock:
            if cls._tasks.get(run_id) is task:
                del cls._tasks[run_id]

    @classmethod
    def _sync_hunt_status(cls, run: MassAnalysisRun, status: HuntStatus) -> None:
        if run is None or not run.hunt_id:
            return
        try:
            hunt = store.get_hunt(run.hunt_id)
        except Exception:  # noqa: BLE001
            logger.exception("mass_analysis: lettura hunt fallita")
            return
        if hunt is None:
            return
        # Non sovrascrivere mai uno stato STOPPED con DONE (o altri).
        if hunt.status == HuntStatus.STOPPED and status != HuntStatus.STOPPED:
            return
        hunt.status = status
        try:
            store.update_hunt(hunt)
        except Exception:  # noqa: BLE001
            logger.exception("mass_analysis: aggiornamento hunt fallito")

    @classmethod
    async def start(
        cls,
        directory: str,
        recursive: bool = False,
        file_types: Optional[list[str]] = None,
        hunt_id: Optional[str] = None,
    ) -> MassAnalysisRun:
        active_id = cls._active()
        if active_id is not None:
            active = store.get_mass_analysis_run(active_id)
            if active is not None and active.status == MassAnalysisStatus.RUNNING:
                raise RuntimeError("mass analysis già in esecuzione")
            cls._set_active(None)

        if not os.path.isdir(directory):
            raise RuntimeError(f"directory inesistente: {directory}")

        files = _collect_files(directory, recursive, file_types)
        if not files:
            raise RuntimeError(f"nessun file trovato nella directory {directory}")

        run: Optional[MassAnalysisRun] = None
        created_hunt_id: Optional[str] = None
        try:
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

            if hunt_id is None:
                hunt = HuntRun(origin="mass_analysis", origin_ref=directory, target=directory)
                store.add_hunt(hunt)
                hunt_id = hunt.id
                created_hunt_id = hunt.id
            else:
                hunt = store.get_hunt(hunt_id)
                if hunt is None:
                    raise RuntimeError(f"hunt non trovata: {hunt_id}")

            run.hunt_id = hunt_id
            store.update_mass_analysis_run(run)

            cls._sync_hunt_status(run, HuntStatus.RUNNING)
            cls._set_active(run.id)
            cls._cancel_event(run.id, create=True)
            task = asyncio.create_task(cls._run_loop(run.id))
            cls._register_task(run.id, task)
            task.add_done_callback(lambda t, rid=run.id: cls._task_done_callback(rid, t))
            emit_event(
                {
                    "type": "mass_analysis_started",
                    "run_id": run.id,
                    "total_files": run.total_files,
                    "recursive": run.recursive,
                }
            )
            return run
        except Exception:
            if created_hunt_id is not None:
                try:
                    store.delete_hunt(created_hunt_id)
                except Exception:  # noqa: BLE001
                    logger.exception("mass_analysis: rollback hunt fallito")
            if run is not None:
                try:
                    store.delete_mass_analysis_run(run.id)
                except Exception:  # noqa: BLE001
                    logger.exception("mass_analysis: rollback run fallito")
            raise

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
            event = cls._cancel_event(run_id, create=True)
            while i < len(files):
                if event is not None and event.is_set():
                    break
                run = store.get_mass_analysis_run(run_id)
                if run is None:
                    break
                if run.status in (MassAnalysisStatus.STOPPED, MassAnalysisStatus.PAUSED):
                    break
                path = files[i]
                try:
                    count, findings, status = await asyncio.to_thread(cls._process_file_sync, path, run)
                except Exception as e:  # noqa: BLE001
                    logger.warning("mass_analysis: errore su %s: %s", path, e)
                    count, findings, status = 0, [], "error"
                if status == "stopped" or (event is not None and event.is_set()):
                    break
                run = store.get_mass_analysis_run(run_id)
                if run is None:
                    break
                run.current_index = i + 1
                run.processed_files = list(run.processed_files) + [path]
                run.nodes_created = (run.nodes_created or 0) + (count or 0)
                run.file_results = list(run.file_results or []) + [
                    {"file": path, "findings": findings or [], "status": status}
                ]
                run.updated_at = time.time()
                store.update_mass_analysis_run(run)
                emit_event(
                    {
                        "type": "mass_analysis_progress",
                        "run_id": run.id,
                        "current_index": run.current_index,
                        "total_files": run.total_files,
                        "nodes_created": run.nodes_created,
                        "current_file": path,
                    }
                )
                # riga deterministica in chat
                try:
                    next_path = files[i + 1] if i + 1 < len(files) else None
                    if next_path:
                        line = f"{os.path.basename(path)} analizzato, procedo con {os.path.basename(next_path)}"
                    else:
                        line = f"{os.path.basename(path)} analizzato."
                    store.add_hunt_console_message(ChatMessage(role="assistant", content=line))
                except Exception:  # noqa: BLE001
                    pass
                i += 1
                if event is not None and event.is_set():
                    break
                run = store.get_mass_analysis_run(run_id)
                if run is None or run.status in (MassAnalysisStatus.STOPPED, MassAnalysisStatus.PAUSED):
                    break
                await asyncio.sleep(0.1)
            run = store.get_mass_analysis_run(run_id)
            if run is not None and run.status == MassAnalysisStatus.RUNNING:
                run.status = MassAnalysisStatus.DONE
                run.updated_at = time.time()
                store.update_mass_analysis_run(run)
                cls._sync_hunt_status(run, HuntStatus.DONE)
                emit_event({"type": "mass_analysis_progress", "run_id": run.id, "status": "done"})
                # genera report finale
                try:
                    await asyncio.to_thread(cls.generate_final_report_sync, run.id, False)
                    run = store.get_mass_analysis_run(run_id)
                    if run is not None:
                        store.add_hunt_console_message(
                            ChatMessage(role="assistant", content="mass analysis completata, report finale disponibile")
                        )
                except Exception:  # noqa: BLE001
                    logger.exception("mass_analysis: generazione report finale fallita")
                    try:
                        store.add_hunt_console_message(
                            ChatMessage(role="assistant", content="mass analysis completata, report finale non ancora disponibile")
                        )
                    except Exception:  # noqa: BLE001
                        pass
        except Exception as e:  # noqa: BLE001
            logger.exception("mass_analysis: loop fallito")
            run = store.get_mass_analysis_run(run_id)
            if run is not None and run.status not in (MassAnalysisStatus.STOPPED,):
                run.status = MassAnalysisStatus.ERROR
                run.error_message = str(e)
                run.updated_at = time.time()
                store.update_mass_analysis_run(run)
                cls._sync_hunt_status(run, HuntStatus.ERROR)
        finally:
            if cls._active() == run_id:
                cls._set_active(None)

    @classmethod
    def _process_file_sync(cls, path: str, run: MassAnalysisRun):
        cancel_token = cls._cancel_event(run.id, create=False)
        if cancel_token is not None and cancel_token.is_set():
            return 0, [], "stopped"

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

        hunt = cls._ensure_hunt(run)
        if hunt is None:
            return 0, [], "stopped"

        if kind == "js":
            from .js_analysis_agent import run_js_analysis_subagent

            instruction = f"FILE_ID: {file_id}\n\nAnalizza la libreria JS."
            result = run_js_analysis_subagent(
                instruction, verbatim_user_request=None, mass_mode=True, cancel_token=cancel_token
            )
            nodes = result.get("capability_candidates") or []
            source_label = "js_analysis"
        else:
            from .analysis_agent import run_analysis_subagent

            instruction = f"FILE_ID: {file_id}\n\nAnalizza il dump HTTP."
            result = run_analysis_subagent(
                instruction, verbatim_user_request=None, mass_mode=True, cancel_token=cancel_token
            )
            nodes = result.get("capability_nodes") or []
            source_label = "analysis"

        findings = result.get("findings") or []

        if result.get("status") == "stopped":
            return 0, findings, "stopped"

        if result.get("status") != "error":
            try:
                store.set_file_analysis_result(file_id, result.get("summary") or "", nodes)
            except Exception:  # noqa: BLE001
                pass

        try:
            added, modified = _persist_capability_candidates(hunt, nodes, source_label)
            count = len(added) + len(modified)
        except Exception as e:  # noqa: BLE001
            logger.warning("mass_analysis: seed fallito per %s: %s", path, e)
            count = 0

        if result.get("status") == "error":
            return 0, findings, "error"
        return count, findings, "done"

    @classmethod
    def _ensure_hunt(cls, run: MassAnalysisRun) -> Optional[HuntRun]:
        if run.hunt_id:
            try:
                hunt = store.get_hunt(run.hunt_id)
            except Exception:  # noqa: BLE001
                hunt = None
            if hunt is not None:
                return hunt
        # Non ricreare se la run è stata cancellata/annullata.
        try:
            current = store.get_mass_analysis_run(run.id)
        except Exception:  # noqa: BLE001
            current = None
        if current is None:
            return None
        if current.status in (MassAnalysisStatus.STOPPED, MassAnalysisStatus.DONE, MassAnalysisStatus.ERROR):
            return None
        try:
            hunt = HuntRun(origin="mass_analysis", origin_ref=run.directory, target=run.directory)
            store.add_hunt(hunt)
            run.hunt_id = hunt.id
            store.update_mass_analysis_run(run)
            return hunt
        except Exception:  # noqa: BLE001
            logger.exception("mass_analysis: creazione hunt fallita")
            return None

    @classmethod
    def request_stop(cls, run_id: str) -> MassAnalysisRun:
        run = _resolve_run(run_id)
        if run.status == MassAnalysisStatus.DONE:
            return run
        if run.status == MassAnalysisStatus.STOPPED:
            return run
        event = cls._cancel_event(run.id, create=True)
        if event is not None:
            event.set()
        run.status = MassAnalysisStatus.STOPPED
        run.updated_at = time.time()
        store.update_mass_analysis_run(run)
        cls._sync_hunt_status(run, HuntStatus.STOPPED)
        emit_event({"type": "mass_analysis_progress", "run_id": run.id, "status": "stopped"})
        return run

    @classmethod
    async def stop(cls, run_id: str) -> MassAnalysisRun:
        run = cls.request_stop(run_id)
        # Attendi il termine del task corrente (file in corso finisce).
        task = cls._get_task(run.id)
        if task is not None and not task.done():
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=60)
            except Exception:  # noqa: BLE001
                pass
        with cls._lock:
            if cls._active_run_id == run.id:
                cls._active_run_id = None
        return run

    @classmethod
    async def continue_run(cls, run_id: str) -> MassAnalysisRun:
        run = _resolve_run(run_id)
        active_id = cls._active()
        if active_id is not None and active_id != run.id:
            raise MassAnalysisStateError("un'altra mass analysis è in esecuzione")

        if run.status not in (
            MassAnalysisStatus.STOPPED,
            MassAnalysisStatus.PAUSED,
            MassAnalysisStatus.ERROR,
        ):
            raise MassAnalysisStateError("run non ripristinabile")

        if not run.files:
            run.files = _collect_files(run.directory, run.recursive, run.file_types)
            run.total_files = len(run.files)
            if not run.files:
                raise RuntimeError(f"nessun file trovato nella directory {run.directory}")

        run.status = MassAnalysisStatus.RUNNING
        run.updated_at = time.time()
        store.update_mass_analysis_run(run)
        cls._sync_hunt_status(run, HuntStatus.RUNNING)

        # Non creare un secondo task per la stessa run.
        task = cls._get_task(run.id)
        if task is None or task.done():
            ev = cls._cancel_event(run.id, create=True)
            if ev is not None:
                ev.clear()
            cls._set_active(run.id)
            new_task = asyncio.create_task(cls._run_loop(run.id))
            cls._register_task(run.id, new_task)
            new_task.add_done_callback(
                lambda t, rid=run.id: cls._task_done_callback(rid, t)
            )
        else:
            ev = cls._cancel_event(run.id, create=False)
            if ev is not None:
                ev.clear()
            cls._set_active(run.id)
        return run

    @classmethod
    async def get_status(cls, run_id: str) -> MassAnalysisRun:
        return _resolve_run(run_id)

    @classmethod
    def _task_done_callback(cls, run_id: str, task: asyncio.Task) -> None:
        cls._remove_task(run_id, task)
        if task.cancelled():
            return
        try:
            exc = task.exception()
        except Exception:  # noqa: BLE001
            exc = None
        if exc is not None:
            run = store.get_mass_analysis_run(run_id)
            if run is not None and run.status not in (
                MassAnalysisStatus.STOPPED,
                MassAnalysisStatus.DONE,
            ):
                run.status = MassAnalysisStatus.ERROR
                run.error_message = str(exc)
                run.updated_at = time.time()
                store.update_mass_analysis_run(run)
                cls._sync_hunt_status(run, HuntStatus.ERROR)
        with cls._lock:
            if cls._active_run_id == run_id:
                cls._active_run_id = None

    @classmethod
    def reconcile_running_runs(cls) -> list[str]:
        reconciled: list[str] = []
        try:
            runs = store.list_mass_analysis_runs(status=MassAnalysisStatus.RUNNING, limit=10000)
        except Exception:  # noqa: BLE001
            runs = []
        for run in runs:
            run.status = MassAnalysisStatus.ERROR
            run.error_message = "interrotta dal riavvio del backend"
            run.updated_at = time.time()
            store.update_mass_analysis_run(run)
            cls._sync_hunt_status(run, HuntStatus.ERROR)
            reconciled.append(run.id)
        cls._set_active(None)
        with cls._lock:
            cls._tasks.clear()
            cls._cancel_events.clear()
        return reconciled

    @classmethod
    def generate_final_report_sync(cls, run_id: str, partial: bool | None = None) -> str:
        import json

        run = _resolve_run(run_id)
        if partial is None:
            partial = run.status in (MassAnalysisStatus.STOPPED, MassAnalysisStatus.ERROR)
        findings = run.file_results or []
        files_analyzed = [r.get("file") for r in findings]
        files_errored = [r.get("file") for r in findings if r.get("status") == "error"]

        def _single_call(payload_findings, extra_note=""):
            messages = [
                {"role": "system", "content": MASS_ANALYSIS_FINAL_REPORT_SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": (
                        f"Directory: {run.directory}\\nRicorsivo: {run.recursive}\\n"
                        f"File totali: {run.total_files}\\nFile analizzati: {len(run.processed_files or [])}\\n"
                        f"File in errore: {len(files_errored)}\\n"
                        f"Parziale: {bool(partial)}\\n{extra_note}\\n"
                        f"Findings strutturati (JSON):\\n{json.dumps(payload_findings, ensure_ascii=False)}"
                    ),
                },
            ]
            completion = llm_client_hunt.chat(messages, tools=None)
            return completion.choices[0].message.content or ""

        serialized = json.dumps(findings, ensure_ascii=False)
        report = ""
        if len(serialized) < 60000 or len(findings) <= 30:
            report = _single_call(findings)
        else:
            # map phase: gruppi da 10
            groups = [findings[i : i + 10] for i in range(0, len(findings), 10)]
            summaries = []
            for idx, g in enumerate(groups):
                s = _single_call(g, extra_note=f"Gruppo {idx + 1}/{len(groups)}: sintetizza i finding di questo gruppo.")
                summaries.append(s)
            # reduce
            messages = [
                {"role": "system", "content": MASS_ANALYSIS_FINAL_REPORT_SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": (
                        f"Unisci e deduplica i seguenti riassunti parziali in un unico report finale.\\n"
                        f"Parziale: {bool(partial)}\\n" + "\\n\\n".join(summaries)
                    ),
                },
            ]
            completion = llm_client_hunt.chat(messages, tools=None)
            report = completion.choices[0].message.content or ""

        run.final_report = report
        run.final_report_generated_at = time.time()
        run.final_report_partial = bool(partial)
        store.update_mass_analysis_run(run)
        return report

    @classmethod
    async def generate_final_report(cls, run_id: str, partial: bool | None = None) -> str:
        return await asyncio.to_thread(cls.generate_final_report_sync, run_id, partial)

    @classmethod
    def cancel_tasks(cls) -> None:
        with cls._lock:
            tasks = list(cls._tasks.values())
            cls._tasks.clear()
            cls._cancel_events.clear()
            cls._active_run_id = None
        for task in tasks:
            try:
                loop = task.get_loop()
                loop.call_soon_threadsafe(task.cancel)
            except Exception:  # noqa: BLE001
                try:
                    task.cancel()
                except Exception:  # noqa: BLE001
                    pass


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
    except Exception:  # noqa: BLE001
        pass
    return "http"