
from __future__ import annotations

from dataclasses import asdict
from typing import Callable
import asyncio
import json
import logging
import os
import re
import shutil
import time
import uuid
import yaml
from contextlib import asynccontextmanager
from pathlib import Path
from threading import Lock

import hmac
import secrets

import httpx
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from .agent import (
    inject_operation_update,
    run_agent_reaction_to_operation,
    run_agent_turn,
    run_dump_analysis_command,
    run_js_analysis_command,
    run_operations_analysis_command,
)
from .authorization import (
    deny_operation,
    execute_operation,
    mark_operation_timeout,
    request_cancel,
    start_operation,
)
from .config import settings
from . import digest
from .digest import get_digest_by_id, get_latest_digest, list_digest_history, run_digest_job
from . import event_log
from .events import reset_event_sink, set_event_sink
from . import fast_capture_agent
from . import fast_capture_watcher
from . import mass_analysis
from .models import MassAnalysisStatus as _MassAnalysisStatus
MassAnalysisStatus = _MassAnalysisStatus
from .hunt_debrief import build_hunt_debrief
from .llm_client import hunt_llm_call_counts
from .hunt_scheduler import acquire_hunt_slot, hunt_slot, release_hunt_slot
from .hunt_agent import (
    approve_access_matrix,
    approve_test_batch_candidate,
    deny_access_matrix,
    deny_test_batch_candidate,
    edit_test_batch_candidate,
    reconcile_stuck_hunts,
    remove_test_batch_candidate,
    resume_hunt_after_operation,
    resume_hunt_from_checkpoint,
    start_hunt_from_all,
    start_hunt_from_file,
    start_hunt_from_url,
    stop_hunt,
    toggle_access_matrix_cell,
)
from .applicability_engine import check_applicability
from .coverage_engine import build_coverage_proposal, build_coverage_proposal_for_hunt
from . import technique_library
from . import technique_coverage_audit
from .models import (
    CapabilityStatus,
    CapabilityType,
    Chain,
    ChainBatch,
    ChainBatchStatus,
    ChainBudget,
    ChainStatus,
    ChatMessage,
    ChatRequest,
    HuntStatus,
    Operation,
    OperationStatus,
    ScopeTarget,
    TechniqueDraftStatus,
    TestBatchCandidateStatus,
    UploadedFile,
)
from . import chain_worker_pool
from .chain_approval import ChainApprovalError, approve_chain, deny_chain
from .batch_approval import (
    BatchApprovalError,
    approve_proposed_batch,
    deny_proposed_batch,
    propose_batch,
)
from . import evidence_bundle
from .evidence_bundle import EvidenceBundleError, export_bundle
from .report_builder import build_hunt_report
from . import kill_switch
from .operation_scheduler import reset_operation_runner, set_operation_runner
from .store import store
from .technique_draft_review import (
    TechniqueDraftReviewError,
    accept_technique_draft,
    list_proposed_drafts,
    reject_technique_draft,
)
import sys as _sys
from pathlib import Path as _Path
_repo_root = str(_Path(__file__).resolve().parent.parent.parent)
if _repo_root not in _sys.path:
    _sys.path.insert(0, _repo_root)
from mcp import default as recon

# Scan manuale (tab "Hack" -> pannello a tab verticali): esegue DIRETTAMENTE
MANUAL_SCAN_TOOLS = {
    "subdomain_enum": recon.run_subdomain_enum,
    "assetfinder": recon.run_assetfinder,
    "amass_enum": recon.run_amass_enum,
    "theharvester": recon.run_theharvester,
    "gau": recon.run_gau,
    "waymore": recon.run_waymore,
    "dig": recon.run_dig,
    "whatweb": recon.run_whatweb,
    "httpx_probe": recon.run_httpx_probe,
    "bbot": recon.run_bbot,
    "port_scan": recon.run_port_scan,
    "naabu": recon.run_naabu,
    "katana": recon.run_katana,
    "dirsearch": recon.run_dirsearch,
    "netcat_probe": recon.run_netcat_probe,
    "enum4linux": recon.run_enum4linux,
    "wpscan": recon.run_wpscan,
    "kiterunner_scan": recon.run_kiterunner_scan,
    "secret_scan": recon.run_secret_scan,
    "dnsx": recon.run_dnsx,
    "massdns": recon.run_massdns,
    "puredns": recon.run_puredns,
    "dnsrecon": recon.run_dnsrecon,
    "asnmap": recon.run_asnmap,
    "uncover": recon.run_uncover,
    "subjs": recon.run_subjs,
    "linkfinder": recon.run_linkfinder,
    "github_subdomains": recon.run_github_subdomains,
    "cloud_enum": recon.run_cloud_enum,
    "fav_up": recon.run_fav_up,
    "gowitness": recon.run_gowitness,
    "testssl": recon.run_testssl,
    "wafw00f": recon.run_wafw00f,
    "arjun": recon.run_arjun,
    "subjack": recon.run_subjack,
    "graphw00f": recon.run_graphw00f,
}

_manual_runs: dict[str, dict] = {}
_manual_runs_lock = Lock()

MANUAL_SCAN_CATEGORY = {
    "subdomain_enum": "recon", "assetfinder": "recon", "amass_enum": "recon",
    "theharvester": "recon", "gau": "recon", "waymore": "recon", "dig": "recon",
    "whatweb": "recon", "httpx_probe": "recon", "bbot": "recon",
    "port_scan": "offensive", "naabu": "offensive", "katana": "offensive",
    "dirsearch": "offensive", "netcat_probe": "offensive", "enum4linux": "offensive",
    "wpscan": "offensive", "kiterunner_scan": "offensive", "secret_scan": "offensive",
    "dnsx": "recon", "massdns": "recon", "puredns": "recon", "dnsrecon": "recon",
    "asnmap": "recon", "uncover": "recon", "subjs": "recon", "linkfinder": "recon",
    "github_subdomains": "recon", "cloud_enum": "recon", "fav_up": "recon",
    "gowitness": "offensive", "testssl": "offensive", "wafw00f": "offensive",
    "arjun": "offensive", "subjack": "offensive", "graphw00f": "offensive",
}


def _manual_run_as_operation(record: dict) -> dict:
    params_preview = ", ".join(f"{k}={v}" for k, v in (record["params"] or {}).items())
    return {
        "id": record["id"],
        "tool_name": record["tool"],
        "category": MANUAL_SCAN_CATEGORY.get(record["tool"], "recon"),
        "status": record["status"],
        "description": f"Scan manuale ({params_preview})" if params_preview else "Scan manuale",
        "result": record["result"],
        "updated_at": record["finished_at"] or record["started_at"],
    }


_ANALYZE_COMMAND_RE = re.compile(r"^/analyze-(all|(?P<op_id>[A-Za-z0-9_]+))\s*$", re.IGNORECASE)

_ANALYZE_DUMP_COMMAND_RE = re.compile(r"^/analyze-dump-(?P<file_id>[A-Za-z0-9_]+)\s*$", re.IGNORECASE)

_ANALYZE_JS_COMMAND_RE = re.compile(r"^/analyze-js-(?P<file_id>[A-Za-z0-9_]+)\s*$", re.IGNORECASE)

_HUNT_URL_COMMAND_RE = re.compile(r"^/hunt-url-(?P<url>\S+)\s*$", re.IGNORECASE)
_HUNT_FROM_COMMAND_RE = re.compile(r"^/hunt-from-(?P<file_id>[A-Za-z0-9_]+)\s*$", re.IGNORECASE)
_HUNT_CONTINUE_COMMAND_RE = re.compile(r"^/hunt-continue-(?P<hunt_id>[A-Za-z0-9_]+)\s*$", re.IGNORECASE)
_HUNT_STOP_COMMAND_RE = re.compile(r"^/hunt-stop-(?P<hunt_id>[A-Za-z0-9_]+)\s*$", re.IGNORECASE)

_HUNT_FROM_ALL_COMMAND_RE = re.compile(r"^/hunt-from-all\s*$", re.IGNORECASE)

_MASS_ANALYZE_PATH_COMMAND_RE = re.compile(r"^/mass-analyze-(?P<path>.+?)\s*$", re.IGNORECASE)
_MASS_ANALYZE_STOP_COMMAND_RE = re.compile(r"^/stop-mass-analysis-(?P<run_id>[A-Za-z0-9_]+)\s*$", re.IGNORECASE)
_MASS_ANALYZE_CONTINUE_COMMAND_RE = re.compile(r"^/continue-mass-analysis-(?P<run_id>[A-Za-z0-9_]+)\s*$", re.IGNORECASE)

_CLEAR_COMMAND_RE = re.compile(r"^/clear\s*$", re.IGNORECASE)
_DELETE_COMMAND_RE = re.compile(r"^/delete\s*$", re.IGNORECASE)
_REFRESH_COMMAND_RE = re.compile(r"^/refresh\s*$", re.IGNORECASE)

_PIPELINES_LIST_COMMAND_RE = re.compile(r"^/pipelines\s*$", re.IGNORECASE)
_PIPELINE_CREATE_COMMAND_RE = re.compile(r"^/create-pipeline\s*$", re.IGNORECASE)
_PIPELINE_RUN_COMMAND_RE = re.compile(r"^/run-pipeline\s+(?P<name>\S+)(?:\s+(?P<target>.+))?\s*$", re.IGNORECASE)
_PIPELINE_SET_COMMAND_RE = re.compile(r"^/set-pipeline\s+(?P<name>\S+)(?:\s+(?P<hunt_id>[A-Za-z0-9_]+))?\s*$", re.IGNORECASE)

_SET_MCP_COMMAND_RE = re.compile(r"^/set-mcp-(?P<filename>\S+)\s*$", re.IGNORECASE)
_MCP_LIST_COMMAND_RE = re.compile(r"^/mcp\s*$", re.IGNORECASE)

_JS_FILE_EXTENSIONS = (".js", ".mjs", ".cjs", ".jsx")


def _infer_upload_kind(requested_kind: str, filename: str) -> str:
    if requested_kind in ("http_dump", "js_library"):
        return requested_kind
    lower = (filename or "").lower()
    if lower.endswith(_JS_FILE_EXTENSIONS):
        return "js_library"
    return "http_dump"

_ANALYZABLE_STATUSES = {"done", "error"}


def _collect_analysis_targets(op_id: str | None) -> tuple[list[dict], str | None]:
    normalized: list[dict] = []
    all_store_ops = store.list_operations()
    for o in all_store_ops:
        if o.status.value not in _ANALYZABLE_STATUSES or o.result is None:
            continue
        normalized.append({
            "id": o.id,
            "tool_name": o.tool_name,
            "category": o.category,
            "description": o.description,
            "status": o.status.value,
            "result": o.result,
        })

    with _manual_runs_lock:
        manual_snapshot = list(_manual_runs.values())
    for r in manual_snapshot:
        if r["status"] not in _ANALYZABLE_STATUSES or r["result"] is None:
            continue
        normalized.append({
            "id": r["id"],
            "tool_name": r["tool"],
            "category": MANUAL_SCAN_CATEGORY.get(r["tool"], "recon"),
            "description": f"Scan manuale ({r['tool']})",
            "status": r["status"],
            "result": r["result"],
        })

    if op_id is None:
        return normalized, None

    match = next((t for t in normalized if t["id"] == op_id), None)
    if match is not None:
        return [match], None

    exists_without_result = any(o.id == op_id for o in all_store_ops) or any(
        r["id"] == op_id for r in manual_snapshot
    )
    if exists_without_result:
        return [], (
            f"L'operazione '{op_id}' esiste ma non ha ancora un risultato utilizzabile "
            "(deve essere in stato done/error): aspetta che finisca e riprova."
        )
    return [], f"Nessuna operazione con id '{op_id}' trovata (controlla la tab Operazioni)."


class ManualOperationRequest(BaseModel):
    tool: str
    params: dict = {}
    
class ScopeCreateRequest(BaseModel):
    pattern: str
    note: str = ""


class SessionCookieRequest(BaseModel):
    cookie: str


class HuntUrlRequest(BaseModel):
    url: str


class HuntFileRequest(BaseModel):
    file_id: str


class HuntFileAttachRequest(BaseModel):
    file_id: str
    
class HuntContinueRequest(BaseModel):
    checkpoint_id: str | None = None


class TestBatchEditRequest(BaseModel):
    target: str | None = None
    tool_name: str | None = None
    args: dict | None = None
    rationale: str | None = None


class KnownIdentityCreateRequest(BaseModel):
    name: str
    headers: dict = {}
    cookies: dict = {}
    notes: str = ""
    domain: str = ""
    default: bool = False


class IdentityInjectionRequest(BaseModel):
    enabled: bool


class AccessMatrixCellToggleRequest(BaseModel):
    selected: bool


class AccessMatrixDenyRequest(BaseModel):
    reason: str = ""


class TechniqueDraftRejectRequest(BaseModel):
    reason: str = ""


class CapabilityNodeCreateRequest(BaseModel):
    hunt_id: str
    capability_type: str
    target: str
    params: dict[str, str] = {}
    evidence: str = ""
    confidence: int = 3


class CapabilityNodeUpdateRequest(BaseModel):
    status: str | None = None
    evidence: str | None = None
    confidence: int | None = None
    observed_at: float | None = None


class ChainApproveRequest(BaseModel):
    max_requests: int | None = None
    max_duration_seconds: float | None = None
    budget_explicit: bool = False


class ChainDenyRequest(BaseModel):
    reason: str = ""


class ChainBatchProposeRequest(BaseModel):
    chain_ids: list[str]
    max_requests: int | None = None
    max_duration_seconds: float | None = None


def _parse_capability_type(raw: str) -> CapabilityType:
    try:
        return CapabilityType(raw)
    except ValueError:
        allowed = ", ".join(t.value for t in CapabilityType)
        raise HTTPException(
            status_code=400,
            detail=f"capability_type non valido: '{raw}'. Valori ammessi: {allowed}",
        )


def _parse_capability_status(raw: str) -> CapabilityStatus:
    try:
        return CapabilityStatus(raw)
    except ValueError:
        allowed = ", ".join(s.value for s in CapabilityStatus)
        raise HTTPException(
            status_code=400,
            detail=f"status non valido: '{raw}'. Valori ammessi: {allowed}",
        )


def _parse_chain_status(raw: str) -> ChainStatus:
    try:
        return ChainStatus(raw)
    except ValueError:
        allowed = ", ".join(s.value for s in ChainStatus)
        raise HTTPException(
            status_code=400,
            detail=f"status non valido: '{raw}'. Valori ammessi: {allowed}",
        )


def _resolve_batch_member_chains(batch: ChainBatch) -> dict[str, Chain | None]:
    return {chain_id: store.get_chain(chain_id) for chain_id in batch.chain_ids}


def _compute_batch_aggregate_status(
    member_chains: dict[str, "Chain | None"],
) -> ChainBatchStatus:
    
    statuses = [chain.status for chain in member_chains.values() if chain is not None]

    if any(status == ChainStatus.FAILED for status in statuses):
        return ChainBatchStatus.FAILED
    if any(status == ChainStatus.EXECUTING for status in statuses):
        return ChainBatchStatus.EXECUTING
    if statuses and all(status == ChainStatus.CONFIRMED for status in statuses):
        return ChainBatchStatus.CONFIRMED
    if statuses and all(
        status in (ChainStatus.APPROVED, ChainStatus.CONFIRMED) for status in statuses
    ):
        return ChainBatchStatus.APPROVED
    return ChainBatchStatus.PROPOSED


logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Applica l'eventuale override del path delle tecniche salvato in kv
    # (scelto dall'operatore via TUI) prima di ogni altra cosa.
    try:
        from .technique_library import init_techniques_path_from_store

        init_techniques_path_from_store()
    except Exception:  # noqa: BLE001
        logger.exception("startup: init_techniques_path_from_store fallita")

    try:
        from .mcp_loader import autoload_default

        autoload_default()
    except Exception:  # noqa: BLE001
        logger.exception("startup: autoload_default MCP fallita")

    if getattr(settings, "technique_library_strict", False):
        from .technique_library import TechniqueLibraryError, last_load_report

        report = last_load_report()
        if not report.ok:
            raise TechniqueLibraryError(report)
        logger.info(
            "startup: libreria tecniche strict OK (%d voci caricate, %d gruppi "
            "duplicati segnalati)",
            report.loaded_count,
            len(report.duplicate_signatures),
        )

    try:
        await _validate_llm_startup()
        logger.info(
            "startup: provider LLM '%s' validato, tutti i modelli presenti",
            settings.llm_provider,
        )
    except Exception:  # noqa: BLE001
        logger.exception("startup: validazione LLM fallita")
        raise

    loop = asyncio.get_event_loop()
    from .events import set_global_event_sink

    def _global_subagent_event(event: dict) -> None:
        try:
            asyncio.run_coroutine_threadsafe(
                manager.broadcast({"type": "agent_event", **event}), loop
            )
        except Exception:  # noqa: BLE001
            pass

    set_global_event_sink(_global_subagent_event)
    store.set_chain_proposed_sink(_make_chain_proposed_broadcaster(loop))
    chain_worker_pool.pool.start(on_event=_make_chain_event_broadcaster(loop))

    fast_capture_watcher.start_fast_capture_watcher()
    fast_capture_agent.start_fast_capture_agent()
    digest.start_digest_scheduler()

    try:
        repaired = await asyncio.to_thread(reconcile_stuck_hunts)
        if repaired:
            logger.warning(
                "startup: %d hunt bloccate riconciliate in PAUSED: %s",
                len(repaired),
                ", ".join(item["hunt_id"] for item in repaired),
            )
    except Exception:  # noqa: BLE001
        logger.exception("startup: riconciliazione delle hunt bloccate fallita")

    try:
        reconciled_mass = await asyncio.to_thread(mass_analysis.MassAnalysisOrchestrator.reconcile_running_runs)
        if reconciled_mass:
            logger.warning(
                "startup: %d mass analysis RUNNING riconciliate in ERROR: %s",
                len(reconciled_mass),
                ", ".join(reconciled_mass),
            )
    except Exception:  # noqa: BLE001
        logger.exception("startup: riconciliazione delle mass analysis fallita")

    try:
        yield
    finally:
        digest.stop_digest_scheduler()
        fast_capture_agent.stop_fast_capture_agent()
        fast_capture_watcher.stop_fast_capture_watcher()


app = FastAPI(title="Pentest Assistant Backend", lifespan=lifespan)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

os.makedirs(settings.upload_dir, exist_ok=True)


# Autenticazione (vedi config.py:hackfred_password): una sola password
# settings.hackfred_password (letta da env var) e nel confronto qui sotto,

_auth_tokens: dict[str, float] = {}
_auth_tokens_lock = Lock()

_AUTH_EXEMPT_PATHS = {"/auth/login"}


def _issue_auth_token() -> dict:
    now = time.time()
    token = secrets.token_urlsafe(32)
    expires_at = now + settings.auth_token_ttl_seconds
    with _auth_tokens_lock:
        for t, exp in list(_auth_tokens.items()):
            if exp <= now:
                del _auth_tokens[t]
        _auth_tokens[token] = expires_at
    return {"token": token, "expires_at": expires_at}


def _is_valid_auth_token(token: str | None) -> bool:
    if not token:
        return False
    now = time.time()
    with _auth_tokens_lock:
        expires_at = _auth_tokens.get(token)
        if expires_at is None:
            return False
        if expires_at <= now:
            del _auth_tokens[token]
            return False
        return True


def _extract_auth_token(request: Request) -> str | None:
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return request.query_params.get("token")


class LoginRequest(BaseModel):
    password: str


@app.post("/auth/login")
async def login(req: LoginRequest) -> dict:
    if not hmac.compare_digest(req.password, settings.hackfred_password):
        raise HTTPException(status_code=401, detail="password errata")
    return _issue_auth_token()


@app.post("/admin/invalidate-memos")
async def invalidate_memos() -> dict:
    store.invalidate_analysis_memos()
    store.invalidate_payload_memos()
    return {"ok": True}


@app.middleware("http")
async def _enforce_auth(request: Request, call_next):
    if request.method == "OPTIONS" or request.url.path in _AUTH_EXEMPT_PATHS:
        return await call_next(request)
    if not _is_valid_auth_token(_extract_auth_token(request)):
        return JSONResponse(status_code=401, content={"detail": "non autenticato"})
    return await call_next(request)



class ConnectionManager:
    def __init__(self) -> None:
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, payload: dict) -> None:
        try:
            event_log.record_event(payload)
        except Exception:  # noqa: BLE001
            logger.exception("event_log.record_event ha sollevato oltre la sua stessa gestione interna")
        dead = []
        for ws in self.active:
            try:
                await ws.send_json(payload)
            except Exception:  # noqa: BLE001
                dead.append(ws)
        for d in dead:
            self.disconnect(d)


manager = ConnectionManager()


def _make_operation_runner(loop: "asyncio.AbstractEventLoop") -> Callable[[Operation], None]:
    def _runner(op: Operation) -> None:
        try:
            op = start_operation(op.id)
        except ValueError:
            return
        asyncio.run_coroutine_threadsafe(
            manager.broadcast({"type": "operation_update", "operation": op.model_dump()}), loop
        )
        asyncio.run_coroutine_threadsafe(_execute_operation_and_broadcast(op), loop)

    return _runner


async def _execute_operation_and_broadcast(op: Operation) -> None:
    try:
        finished = await asyncio.wait_for(
            asyncio.to_thread(execute_operation, op),
            timeout=settings.tool_timeout_seconds,
        )
    except asyncio.TimeoutError:
        logger.error(
            "Timeout (%ss) nell'esecuzione dell'operazione %s (%s): il tool "
            "potrebbe essere ancora in esecuzione in background, non viene "
            "interrotto forzatamente.",
            settings.tool_timeout_seconds,
            op.id,
            op.tool_name,
        )
        try:
            finished = mark_operation_timeout(op.id)
        except ValueError:
            return
    except Exception:  # noqa: BLE001
        logger.exception(
            "Errore non gestito nell'esecuzione in background dell'operazione %s",
            op.id,
        )
        return

    try:
        fresh = store.get_operation(finished.id)
        if fresh is not None:
            finished = fresh
    except Exception:  # noqa: BLE001
        logger.exception(
            "Rilettura dell'operazione %s prima del routing fallita", finished.id
        )

    await manager.broadcast({"type": "operation_update", "operation": finished.model_dump()})

    if finished.hunt_id:
        await _resume_hunt_and_broadcast(finished)
        return

    inject_operation_update(finished)
    await _react_to_finished_operation(finished)


async def _resume_hunt_and_broadcast(finished_operation: Operation) -> None:
    hunt_id = finished_operation.hunt_id or ""
    loop = asyncio.get_running_loop()

    def _on_reasoning_chunk(text: str) -> None:
        asyncio.run_coroutine_threadsafe(
            manager.broadcast({"type": "hunt_reasoning", "hunt_id": hunt_id, "text": text}), loop
        )

    def _on_hunt_event(event: dict) -> None:
        asyncio.run_coroutine_threadsafe(manager.broadcast(event), loop)

    await acquire_hunt_slot()

    event_token = set_event_sink(_on_hunt_event)
    operation_token = set_operation_runner(_make_operation_runner(loop))
    try:
        result = await asyncio.to_thread(
            resume_hunt_after_operation, finished_operation, _on_reasoning_chunk
        )
    except Exception:  # noqa: BLE001
        logger.exception(
            "Errore non gestito nella ripresa della hunt %s dopo l'operazione %s",
            hunt_id, finished_operation.id,
        )
        result = {"status": "error", "error": "Errore interno imprevisto. Controlla i log del backend."}
    finally:
        reset_event_sink(event_token)
        reset_operation_runner(operation_token)
        release_hunt_slot()

    # FIX (bug gemello di quello in _run_hunt_task/_finalize): prima il
    reply = _hunt_result_to_chat_reply(result, hunt_id_fallback=hunt_id)
    store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
    await manager.broadcast({"type": "hunt_console_update"})
    await manager.broadcast({"type": "hunt_list_update"})
    await manager.broadcast({"type": "hunt_segment_done", "hunt_id": hunt_id})


async def _run_hunt_batch_action_and_broadcast(hunt_id: str, action) -> dict:
    loop = asyncio.get_running_loop()

    def _on_reasoning_chunk(text: str) -> None:
        asyncio.run_coroutine_threadsafe(
            manager.broadcast({"type": "hunt_reasoning", "hunt_id": hunt_id, "text": text}), loop
        )

    def _on_hunt_event(event: dict) -> None:
        asyncio.run_coroutine_threadsafe(manager.broadcast(event), loop)

    # voluta, non un bug - questi percorsi sono già rapidi oggi.
    async with hunt_slot():
        event_token = set_event_sink(_on_hunt_event)
        operation_token = set_operation_runner(_make_operation_runner(loop))
        try:
            candidate, segment_result = await asyncio.to_thread(action, on_reasoning=_on_reasoning_chunk)
        finally:
            reset_event_sink(event_token)
            reset_operation_runner(operation_token)

    await manager.broadcast(
        {"type": "hunt_test_batch_item_update", "hunt_id": hunt_id, "candidate": candidate.model_dump()}
    )

    if segment_result is not None:
        reply = _hunt_result_to_chat_reply(segment_result, hunt_id_fallback=hunt_id)
        store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
        await manager.broadcast({"type": "hunt_console_update"})
        await manager.broadcast({"type": "hunt_list_update"})
        await manager.broadcast({"type": "hunt_segment_done", "hunt_id": hunt_id})

    return candidate.model_dump()


async def _run_access_matrix_action_and_broadcast(hunt_id: str, action) -> dict:
    loop = asyncio.get_running_loop()

    def _on_reasoning_chunk(text: str) -> None:
        asyncio.run_coroutine_threadsafe(
            manager.broadcast({"type": "hunt_reasoning", "hunt_id": hunt_id, "text": text}), loop
        )

    def _on_hunt_event(event: dict) -> None:
        asyncio.run_coroutine_threadsafe(manager.broadcast(event), loop)

    async with hunt_slot():
        event_token = set_event_sink(_on_hunt_event)
        operation_token = set_operation_runner(_make_operation_runner(loop))
        try:
            result = await asyncio.to_thread(action, on_reasoning=_on_reasoning_chunk)
        finally:
            reset_event_sink(event_token)
            reset_operation_runner(operation_token)

    if result.get("status") != "executing":
        reply = _hunt_result_to_chat_reply(result, hunt_id_fallback=hunt_id)
        store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
        await manager.broadcast({"type": "hunt_console_update"})
        await manager.broadcast({"type": "hunt_list_update"})
        await manager.broadcast({"type": "hunt_segment_done", "hunt_id": hunt_id})

    await manager.broadcast({"type": "hunt_access_matrix_update", "hunt_id": hunt_id})
    return result


async def _run_hunt_task(
    fn: Callable[[Callable[[str], None]], dict],
    *,
    hunt_label: str,
    hunt_id_fallback: str | None = None,
) -> dict:
    
    loop = asyncio.get_running_loop()

    # quindi può finire direttamente nel broadcast di "hunt_reasoning"), qui
    # ancora quando _on_reasoning_chunk viene definita: HuntRun viene creato
    # chunk di reasoning veniva broadcastato SENZA hunt_id, e il frontend
    # (handleHuntReasoningEvent) scarta ogni evento privo di hunt_id - quindi
    # il pannello di reasoning non riceveva MAI nulla per una hunt appena
    # emessi PRIMA che parta lo streaming di reasoning - vedi
    # hunt_agent.py) cosicché _on_reasoning_chunk possa taggare ogni chunk
    _known_hunt_id = {"id": hunt_id_fallback}

    def _on_reasoning_chunk(text: str) -> None:
        asyncio.run_coroutine_threadsafe(
            manager.broadcast({
                "type": "hunt_reasoning",
                "hunt_id": _known_hunt_id["id"],
                "text": text,
            }),
            loop,
        )

    # cattura in _known_hunt_id (vedi sopra) per taggare anche il reasoning.
    def _on_hunt_event(event: dict) -> None:
        if _known_hunt_id["id"] is None and event.get("hunt_id"):
            _known_hunt_id["id"] = event["hunt_id"]
        asyncio.run_coroutine_threadsafe(manager.broadcast(event), loop)

    await acquire_hunt_slot()

    async def _finalize() -> dict:
        event_token = set_event_sink(_on_hunt_event)
        operation_token = set_operation_runner(_make_operation_runner(loop))
        try:
            result = await asyncio.to_thread(fn, _on_reasoning_chunk)
        except Exception:
            logger.exception("Eccezione non gestita in %s (task di sfondo)", hunt_label)
            result = {"status": "error", "error": "Errore interno imprevisto. Controlla i log del backend."}
        finally:
            reset_event_sink(event_token)
            reset_operation_runner(operation_token)
            release_hunt_slot()
        reply = _hunt_result_to_chat_reply(result, hunt_id_fallback=hunt_id_fallback)
        store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
        await manager.broadcast({"type": "hunt_console_update"})
        await manager.broadcast({"type": "hunt_list_update"})
        return result

    finalize_task = asyncio.create_task(_finalize())

    try:
        return await asyncio.wait_for(asyncio.shield(finalize_task), timeout=settings.chat_turn_timeout_seconds)
    except asyncio.TimeoutError:
        logger.error(
            "Timeout (%ss) su %s (modello %s): continua in background, lo stato arriverà "
            "via websocket/tab Hunt automatico. Il resoconto reale (checkpoint o "
            "conclusione) verrà comunque scritto in automatico nella console Hunt non "
            "appena il segmento termina davvero (_finalize resta in esecuzione), senza "
            "bisogno di ulteriori comandi.",
            settings.chat_turn_timeout_seconds, hunt_label, settings.llm_hunt_model,
        )
        return {
            "status": "running_background",
            "hunt_id": _known_hunt_id["id"],
            "detail": (
                f"Non si è conclusa entro {settings.chat_turn_timeout_seconds}s su "
                f"{settings.llm_hunt_model}: continua in background, il resoconto del "
                "checkpoint (o della conclusione) arriverà qui automaticamente quando pronto."
            ),
        }
    except Exception:
        logger.exception("Errore non gestito in %s", hunt_label)
        return {"status": "error", "error": "Errore interno imprevisto. Controlla i log del backend."}


async def _start_hunt_from_url(url: str) -> dict:
    return await _run_hunt_task(
        lambda on_reasoning: start_hunt_from_url(url, on_reasoning),
        hunt_label=f"avvio hunt da URL '{url}'",
    )


async def _start_hunt_from_file(file_id: str) -> dict:
    uf = store.get_file(file_id)
    if uf is None:
        return {"status": "error", "error": f"file '{file_id}' non trovato."}
    if not uf.analysis_summary:
        return {
            "status": "error",
            "error": (
                f"il file '{file_id}' ({uf.filename}) non ha ancora un'analisi statica "
                f"disponibile: usa prima /analyze-dump-{file_id} o /analyze-js-{file_id}."
            ),
        }
    return await _run_hunt_task(
        lambda on_reasoning: start_hunt_from_file(file_id, on_reasoning),
        hunt_label=f"avvio hunt da file '{file_id}'",
    )


async def _start_hunt_from_all() -> dict:
    if not store.list_files() and not store.list_analyzed_captures():
        confirmed = store.list_capability_nodes(status=CapabilityStatus.CONFIRMED)
        if not confirmed:
            return {
                "status": "error",
                "error": (
                    "nessun dato utile da caricare: analizza prima almeno un file "
                    "(/analyze-dump-<id> o /analyze-js-<id>), una capture rapida, "
                    "oppure abbi almeno una capacità CONFIRMED in una hunt precedente."
                ),
            }
    return await _run_hunt_task(
        lambda on_reasoning: start_hunt_from_all(on_reasoning),
        hunt_label="avvio hunt da tutti i dati disponibili",
    )


async def _continue_hunt(hunt_id: str, checkpoint_id: str | None = None) -> dict:
    if store.get_hunt(hunt_id) is None:
        raise HTTPException(status_code=404, detail=f"hunt '{hunt_id}' non trovata")
    label = f"ripresa hunt '{hunt_id}'"
    if checkpoint_id:
        label += f" da checkpoint '{checkpoint_id}'"
    return await _run_hunt_task(
        lambda on_reasoning: resume_hunt_from_checkpoint(
            hunt_id, on_reasoning, checkpoint_id=checkpoint_id
        ),
        hunt_label=label,
        hunt_id_fallback=hunt_id,
    )


async def _stop_hunt_endpoint(hunt_id: str) -> dict:
    if store.get_hunt(hunt_id) is None:
        raise HTTPException(status_code=404, detail=f"hunt '{hunt_id}' non trovata")
    result = await asyncio.to_thread(stop_hunt, hunt_id)
    await manager.broadcast({"type": "hunt_list_update"})
    return result


def _hunt_result_to_chat_reply(result: dict, hunt_id_fallback: str | None = None) -> str:
    status = result.get("status")
    hunt_id = result.get("hunt_id") or hunt_id_fallback
    prefix = f"Hunt {hunt_id}: " if hunt_id else ""
    if status == "done":
        return f"🏁 {prefix}conclusa.\n\n{result.get('summary', '')}"
    if status == "paused":
        return (
            f"⏸️ {prefix}in pausa dopo un checkpoint. Riprendi con /hunt-continue-{hunt_id} "
            f"quando vuoi.\n\n{result.get('summary', '')}"
        )
    if status == "awaiting_operation":
        return (
            f"⏳ {prefix}in attesa dell'esito dell'operazione {result.get('operation_id')} "
            "(segui in tab Operazioni): riprenderà da sola appena questa si conclude."
        )
    if status == "stopped":
        return f"⏹️ {prefix}fermata dall'operatore."
    if status == "running_background":
        return f"⏳ {result.get('detail', 'La hunt continua in background.')}"
    if status == "error":
        return f"⚠️ {prefix}{result.get('error', 'errore sconosciuto')}"
    return f"{prefix}stato '{status}'."


async def _post_hunt_command_result(result: dict, hunt_id_fallback: str | None = None) -> str:
    reply = _hunt_result_to_chat_reply(result, hunt_id_fallback=hunt_id_fallback)
    if result.get("status") == "running_background":
        store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
        await manager.broadcast({"type": "hunt_console_update"})
    return reply


async def _react_to_finished_operation(finished: Operation) -> None:
    loop = asyncio.get_running_loop()

    def _on_reasoning_chunk(text: str) -> None:
        asyncio.run_coroutine_threadsafe(
            manager.broadcast({"type": "agent_reasoning", "text": text}), loop
        )

    def _on_subagent_event(event: dict) -> None:
        asyncio.run_coroutine_threadsafe(
            manager.broadcast({"type": "agent_event", **event}), loop
        )

    event_token = set_event_sink(_on_subagent_event)
    try:
        await asyncio.to_thread(
            run_agent_reaction_to_operation, finished, _on_reasoning_chunk
        )
    except Exception:  # noqa: BLE001
        logger.exception(
            "Errore non gestito nella reazione automatica dell'agente "
            "all'operazione %s",
            finished.id,
        )
    finally:
        reset_event_sink(event_token)
        await manager.broadcast({"type": "chat_update"})


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket) -> None:
    if not _is_valid_auth_token(ws.query_params.get("token")):
        await ws.close(code=4401)
        return
    await manager.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(ws)


async def _handle_analyze_dump_command(raw_message: str, file_id: str) -> dict:
    uf = store.get_file(file_id)
    if uf is None:
        store.add_analyze_message(ChatMessage(role="user", content=raw_message))
        reply = f"⚠️ Nessun file con id '{file_id}' trovato (controlla la tab file/upload)."
        store.add_analyze_message(ChatMessage(role="assistant", content=reply))
        await manager.broadcast({"type": "analyze_update"})
        return {"reply": reply}

    loop = asyncio.get_running_loop()

    def _on_subagent_event(event: dict) -> None:
        asyncio.run_coroutine_threadsafe(
            manager.broadcast({"type": "agent_event", **event}), loop
        )

    event_token = set_event_sink(_on_subagent_event)
    try:
        task = asyncio.create_task(
            asyncio.to_thread(run_dump_analysis_command, file_id, raw_message)
        )
    finally:
        reset_event_sink(event_token)

    async def _notify_when_done() -> None:
        try:
            await task
        except Exception:
            logger.exception("Eccezione non gestita nell'analisi dump (task di sfondo)")
        finally:
            await manager.broadcast({"type": "analyze_update"})

    asyncio.create_task(_notify_when_done())

    try:
        reply = await asyncio.wait_for(asyncio.shield(task), timeout=settings.chat_turn_timeout_seconds)
    except asyncio.TimeoutError:
        logger.error(
            "Timeout (%ss) sull'analisi del dump %s (modello %s): continua in background, "
            "la sintesi finale arriverà via websocket.",
            settings.chat_turn_timeout_seconds, file_id, settings.llm_analysis_model,
        )
        reply = (
            f"⚠️ L'analisi del file '{file_id}' non si è conclusa entro "
            f"{settings.chat_turn_timeout_seconds}s su {settings.llm_analysis_model}. Continua "
            "in background: la sintesi finale apparirà qui da sola quando pronta, senza "
            "bisogno di re-inviare il comando."
        )
    except Exception:
        logger.exception("Errore non gestito nell'analisi dump")
        reply = "⚠️ Errore interno imprevisto durante l'analisi del dump. Controlla i log del backend."
    return {"reply": reply}
    
async def _handle_hunt_url_command(raw_message: str, url: str) -> dict:
    # nel caso del bug originale, non veniva mai scritto).
    store.add_hunt_console_message(ChatMessage(role="user", content=raw_message))
    result = await _start_hunt_from_url(url)
    reply = await _post_hunt_command_result(result)
    return {"reply": reply}


async def _handle_hunt_from_command(raw_message: str, file_id: str) -> dict:
    store.add_hunt_console_message(ChatMessage(role="user", content=raw_message))
    result = await _start_hunt_from_file(file_id)
    reply = await _post_hunt_command_result(result)
    return {"reply": reply}


async def _handle_hunt_from_all_command(raw_message: str) -> dict:
    store.add_hunt_console_message(ChatMessage(role="user", content=raw_message))
    result = await _start_hunt_from_all()
    reply = await _post_hunt_command_result(result)
    return {"reply": reply}


async def _handle_hunt_continue_command(raw_message: str, hunt_id: str) -> dict:
    store.add_hunt_console_message(ChatMessage(role="user", content=raw_message))
    if store.get_hunt(hunt_id) is None:
        reply = f"⚠️ Nessuna hunt con id '{hunt_id}' trovata (controlla la tab Hunt automatico)."
        store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
        await manager.broadcast({"type": "hunt_console_update"})
    else:
        result = await _continue_hunt(hunt_id)
        reply = await _post_hunt_command_result(result, hunt_id_fallback=hunt_id)
    return {"reply": reply}


async def _handle_hunt_stop_command(raw_message: str, hunt_id: str) -> dict:
    store.add_hunt_console_message(ChatMessage(role="user", content=raw_message))
    if store.get_hunt(hunt_id) is None:
        reply = f"⚠️ Nessuna hunt con id '{hunt_id}' trovata (controlla la tab Hunt automatico)."
    else:
        result = await _stop_hunt_endpoint(hunt_id)
        reply = _hunt_result_to_chat_reply(result, hunt_id_fallback=hunt_id)
    store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
    await manager.broadcast({"type": "hunt_console_update"})
    return {"reply": reply}


async def _handle_analyze_js_command(raw_message: str, file_id: str) -> dict:
    uf = store.get_file(file_id)
    if uf is None:
        store.add_analyze_message(ChatMessage(role="user", content=raw_message))
        reply = f"⚠️ Nessun file con id '{file_id}' trovato (controlla la tab Upload)."
        store.add_analyze_message(ChatMessage(role="assistant", content=reply))
        await manager.broadcast({"type": "analyze_update"})
        return {"reply": reply}

    if uf.kind != "js_library":
        store.add_analyze_message(ChatMessage(role="user", content=raw_message))
        reply = (
            f"⚠️ Il file '{file_id}' ({uf.filename}) è classificato come '{uf.kind}', non "
            f"'js_library'. Usa /analyze-dump-{file_id} se è un dump HTTP, oppure ricaricalo "
            "dalla sezione Librerie JS della tab Upload."
        )
        store.add_analyze_message(ChatMessage(role="assistant", content=reply))
        await manager.broadcast({"type": "analyze_update"})
        return {"reply": reply}

    loop = asyncio.get_running_loop()

    def _on_subagent_event(event: dict) -> None:
        asyncio.run_coroutine_threadsafe(
            manager.broadcast({"type": "agent_event", **event}), loop
        )

    event_token = set_event_sink(_on_subagent_event)
    try:
        task = asyncio.create_task(
            asyncio.to_thread(run_js_analysis_command, file_id, raw_message)
        )
    finally:
        reset_event_sink(event_token)

    async def _notify_when_done() -> None:
        try:
            await task
        except Exception:
            logger.exception("Eccezione non gestita nell'analisi libreria JS (task di sfondo)")
        finally:
            await manager.broadcast({"type": "analyze_update"})

    asyncio.create_task(_notify_when_done())

    try:
        reply = await asyncio.wait_for(asyncio.shield(task), timeout=settings.chat_turn_timeout_seconds)
    except asyncio.TimeoutError:
        logger.error(
            "Timeout (%ss) sull'analisi della libreria JS %s (modello %s): continua in "
            "background, la sintesi finale arriverà via websocket.",
            settings.chat_turn_timeout_seconds, file_id, settings.llm_js_analysis_model,
        )
        reply = (
            f"⚠️ L'analisi della libreria '{file_id}' non si è conclusa entro "
            f"{settings.chat_turn_timeout_seconds}s su {settings.llm_js_analysis_model}. Continua "
            "in background: la sintesi finale apparirà qui da sola quando pronta, senza "
            "bisogno di re-inviare il comando."
        )
    except Exception:
        logger.exception("Errore non gestito nell'analisi libreria JS")
        reply = "⚠️ Errore interno imprevisto durante l'analisi della libreria JS. Controlla i log del backend."
    return {"reply": reply}


async def _handle_analyze_command(raw_message: str, op_id: str | None) -> dict:
    targets, error = _collect_analysis_targets(op_id)
    if error:
        store.add_analyze_message(ChatMessage(role="user", content=raw_message))
        reply = f"⚠️ {error}"
        store.add_analyze_message(ChatMessage(role="assistant", content=reply))
        await manager.broadcast({"type": "analyze_update"})
        return {"reply": reply}

    loop = asyncio.get_running_loop()

    def _on_subagent_event(event: dict) -> None:
        asyncio.run_coroutine_threadsafe(
            manager.broadcast({"type": "agent_event", **event}), loop
        )

    event_token = set_event_sink(_on_subagent_event)
    try:
        task = asyncio.create_task(
            asyncio.to_thread(run_operations_analysis_command, targets, raw_message)
        )
    finally:
        reset_event_sink(event_token)

    async def _notify_when_done() -> None:
        try:
            await task
        except Exception:
            logger.exception("Eccezione non gestita nell'analisi operazioni (task di sfondo)")
        finally:
            await manager.broadcast({"type": "analyze_update"})

    asyncio.create_task(_notify_when_done())

    try:
        reply = await asyncio.wait_for(asyncio.shield(task), timeout=settings.chat_turn_timeout_seconds)
    except asyncio.TimeoutError:
        n = len(targets)
        logger.error(
            "Timeout (%ss) sull'analisi operazioni (%d target, modello %s): continua in "
            "background, la sintesi finale arriverà via websocket.",
            settings.chat_turn_timeout_seconds, n, settings.llm_ops_analysis_model,
        )
        reply = (
            f"⚠️ L'analisi non si è conclusa entro {settings.chat_turn_timeout_seconds}s "
            f"({n} operazion{'e' if n == 1 else 'i'} da processare su "
            f"{settings.llm_ops_analysis_model}). Continua in background: la sintesi finale "
            "apparirà qui da sola quando pronta, senza bisogno di re-inviare il comando."
        )
    except Exception:
        logger.exception("Errore non gestito nell'analisi operazioni")
        reply = "⚠️ Errore interno imprevisto durante l'analisi delle operazioni. Controlla i log del backend."
    return {"reply": reply}



def _purge_dir_contents(path: str) -> int:
    if not path:
        return 0
    try:
        root = os.path.abspath(os.path.expanduser(path))
    except Exception:  # noqa: BLE001
        logger.exception("reset memoria: path artefatti non valido: %r", path)
        return 0
    if root == os.path.abspath(os.sep):
        logger.warning("reset memoria: rifiuto di svuotare la radice del filesystem (%s)", root)
        return 0
    if not os.path.isdir(root):
        return 0
    removed = 0
    for entry in os.scandir(root):
        try:
            if entry.is_dir(follow_symlinks=False):
                shutil.rmtree(entry.path)
            else:
                os.remove(entry.path)
            removed += 1
        except OSError:
            logger.exception("reset memoria: impossibile rimuovere %s", entry.path)
    return removed


def _purge_project_artifacts() -> dict:
    targets = {
        "uploads": settings.upload_dir,
        "fast_capture": settings.fast_capture_dir,
        "evidence_exports": os.path.join(
            os.path.dirname(settings.db_path), "evidence_exports"
        ),
        "tool_outputs": str(recon.OUTPUT_DIR),
    }
    return {name: _purge_dir_contents(path) for name, path in targets.items()}


def _quiesce_running_work() -> dict:
    stopped_mass: list[str] = []
    try:
        from . import mass_analysis as _ma

        for run in store.list_mass_analysis_runs(limit=10000):
            if run.status not in (MassAnalysisStatus.RUNNING, MassAnalysisStatus.PAUSED):
                continue
            try:
                _ma.MassAnalysisOrchestrator.request_stop(run.id)
                stopped_mass.append(run.id)
            except Exception:  # noqa: BLE001
                logger.exception("reset memoria: stop della mass analysis %s fallito", run.id)
        _ma.MassAnalysisOrchestrator.cancel_tasks()
        _ma.MassAnalysisOrchestrator._set_active(None)
    except Exception:  # noqa: BLE001
        logger.exception("reset memoria: quiesce mass analysis fallito")

    stopped_hunts: list[str] = []
    for hunt in store.list_hunts():
        if hunt.status not in (HuntStatus.RUNNING, HuntStatus.AWAITING_OPERATION):
            continue
        try:
            stop_hunt(hunt.id)
            stopped_hunts.append(hunt.id)
        except Exception:  # noqa: BLE001
            logger.exception("reset memoria: stop della hunt %s fallito", hunt.id)

    stopped_chains = kill_switch.request_stop_all()

    cancelled_pipelines: list[str] = []
    try:
        from .pipelines import cancel_all_pipeline_runs

        cancelled_pipelines = cancel_all_pipeline_runs()
    except Exception:  # noqa: BLE001
        logger.exception("reset memoria: cancel delle pipeline fallito")

    cancelled_operations: list[str] = []
    for op in store.list_operations():
        if op.status not in (OperationStatus.PENDING, OperationStatus.RUNNING):
            continue
        try:
            request_cancel(op.id)
            cancelled_operations.append(op.id)
        except Exception:  # noqa: BLE001
            logger.exception("reset memoria: cancel dell'operazione %s fallito", op.id)

    return {
        "hunts": stopped_hunts,
        "mass_analysis": stopped_mass,
        "chains": stopped_chains,
        "operations": cancelled_operations,
        "pipelines": cancelled_pipelines,
    }


def _memory_reset_reply(scope: str, before: dict, reset: dict, stopped: dict, artifacts: dict) -> str:
    def plural(n: int, singular: str, plural_form: str) -> str:
        return f"{n} {singular if n == 1 else plural_form}"

    if scope == "all":
        title = (
            "🗑️ Memoria COMPLETA cancellata: pentest in corso e apprendimento "
            "cross-hunt."
        )
        tail = (
            "Il prossimo progetto riparte da zero: nessuna statistica, tentativo "
            "o prior per stack è stato conservato. L'operazione è irreversibile."
        )
        preserved = ""
    else:
        title = "🧹 Memoria del pentest in corso cancellata."
        tail = (
            "La memoria cross-hunt (statistiche tecniche, tentativi e prior per "
            "stack) è stata CONSERVATA per i progetti successivi."
        )
        preserved = (
            "\nConservate: `technique_stats`, `technique_attempts`, "
            "`technique_stack_stats`."
        )

    lines = [
        title,
        "",
        f"- Rimossi: {plural(before['hunts'], 'hunt', 'hunt')}, "
        f"{plural(before['files'], 'file caricato', 'file caricati')}, "
        f"{plural(before['operations'], 'operazione', 'operazioni')}, "
        f"{plural(before['nodes'], 'nodo di capacità', 'nodi di capacità')}, "
        f"{plural(before['identities'], 'identità', 'identità')}.",
        f"- Righe SQL cancellate: {reset['rows']} su {len(reset['deleted'])} tabelle."
        + preserved,
    ]

    stopped_bits: list[str] = []
    if stopped.get("hunts"):
        stopped_bits.append(f"{len(stopped['hunts'])} hunt fermate")
    if stopped.get("mass_analysis"):
        stopped_bits.append(f"{len(stopped['mass_analysis'])} mass analysis fermate")
    if stopped.get("chains"):
        stopped_bits.append(f"{len(stopped['chains'])} catene fermate")
    if stopped.get("operations"):
        stopped_bits.append(f"{len(stopped['operations'])} operazioni annullate")
    if stopped_bits:
        lines.append("- Prima della cancellazione: " + ", ".join(stopped_bits) + ".")

    removed_artifacts = {k: v for k, v in artifacts.items() if v}
    if removed_artifacts:
        detail = ", ".join(f"{name}={count}" for name, count in removed_artifacts.items())
        lines.append(f"- Artefatti su disco rimossi: {detail}.")
    else:
        lines.append("- Nessun artefatto su disco da rimuovere.")

    lines += ["", tail]
    return "\n".join(lines)


async def _handle_refresh_command(raw_message: str, scope: str) -> dict:
    reply = "Aggiornamento richiesto: le liste e i contatori verranno ricaricati nella UI."

    if scope == "chat":
        store.add_message(ChatMessage(role="user", content=raw_message))
        store.add_message(ChatMessage(role="assistant", content=reply))
    elif scope == "analyze":
        store.add_analyze_message(ChatMessage(role="user", content=raw_message))
        store.add_analyze_message(ChatMessage(role="assistant", content=reply))
    else:
        store.add_hunt_console_message(ChatMessage(role="user", content=raw_message))
        store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))

    await manager.broadcast({"type": "refresh_all"})
    if scope == "chat":
        await manager.broadcast({"type": "chat_update"})
    elif scope == "analyze":
        await manager.broadcast({"type": "analyze_update"})
    else:
        await manager.broadcast({"type": "hunt_console_update"})

    return {"reply": reply}


async def _handle_memory_reset_command(raw_message: str, scope: str) -> dict:
    stopped = await asyncio.to_thread(_quiesce_running_work)
    before = await asyncio.to_thread(
        lambda: {
            "hunts": len(store.list_hunts()),
            "files": len(store.list_files()),
            "operations": len(store.list_operations()),
            "nodes": len(store.list_capability_nodes()),
            "identities": len(store.list_known_identities()),
        }
    )

    if scope == "all":
        reset = await asyncio.to_thread(store.reset_all_memory)
    else:
        reset = await asyncio.to_thread(store.reset_project_memory)

    artifacts = await asyncio.to_thread(_purge_project_artifacts)
    reply = _memory_reset_reply(scope, before, reset, stopped, artifacts)

    store.add_message(ChatMessage(role="user", content=raw_message))
    store.add_message(ChatMessage(role="assistant", content=reply))

    await manager.broadcast(
        {
            "type": "memory_cleared",
            "scope": scope,
            "reply": reply,
            "tables": reset["deleted"],
            "artifacts": artifacts,
        }
    )
    await manager.broadcast({"type": "chat_update"})
    return {"reply": reply}



@app.post("/chat")
async def chat(req: ChatRequest) -> dict:
    stripped = req.message.strip()
    if _CLEAR_COMMAND_RE.fullmatch(stripped):
        return await _handle_memory_reset_command(req.message, "project")
    if _DELETE_COMMAND_RE.fullmatch(stripped):
        return await _handle_memory_reset_command(req.message, "all")

    if _REFRESH_COMMAND_RE.fullmatch(stripped):
        return await _handle_refresh_command(req.message, "chat")
    pipelines_list_match = _PIPELINES_LIST_COMMAND_RE.fullmatch(stripped)
    if pipelines_list_match:
        return await _handle_pipelines_list_command(req.message)

    pipeline_create_match = _PIPELINE_CREATE_COMMAND_RE.fullmatch(stripped)
    if pipeline_create_match:
        return await _handle_pipeline_create_command(req.message)

    pipeline_run_match = _PIPELINE_RUN_COMMAND_RE.fullmatch(stripped)
    if pipeline_run_match:
        return await _handle_pipeline_run_command(
            req.message, pipeline_run_match.group("name"), pipeline_run_match.group("target")
        )

    # IMPORTANTE: run_agent_turn è sincrono e può fare diverse chiamate HTTP
    # inoltrare il reasoning del modello in tempo reale verso la UI dobbiamo
    loop = asyncio.get_running_loop()

    def _on_reasoning_chunk(text: str) -> None:
        asyncio.run_coroutine_threadsafe(
            manager.broadcast({"type": "agent_reasoning", "text": text}), loop
        )

    def _on_subagent_event(event: dict) -> None:
        asyncio.run_coroutine_threadsafe(
            manager.broadcast({"type": "agent_event", **event}), loop
        )

    event_token = set_event_sink(_on_subagent_event)
    operation_token = set_operation_runner(_make_operation_runner(loop))
    try:
        task = asyncio.create_task(
            asyncio.to_thread(run_agent_turn, req.message, on_reasoning=_on_reasoning_chunk)
        )
    finally:
        reset_event_sink(event_token)
        reset_operation_runner(operation_token)

    async def _notify_when_turn_completes() -> None:
        try:
            await task
        except Exception:
            logger.exception("Eccezione non gestita nel turno dell'agente (task di sfondo)")
        finally:
            await manager.broadcast({"type": "chat_update"})

    asyncio.create_task(_notify_when_turn_completes())

    try:
        reply = await asyncio.wait_for(asyncio.shield(task), timeout=settings.chat_turn_timeout_seconds)
    except asyncio.TimeoutError:
        logger.error(
            "Timeout (%ss) sull'INTERO turno dell'agente (non su una singola "
            "chiamata LLM): con file lunghi è normale se il modello/provider a "
            "%s è lento su più round-trip. Il turno continua in background e "
            "la risposta vera comparirà in chat da sola quando pronta (vedi "
            "broadcast websocket); se questo accade spesso, alza "
            "CHAT_TURN_TIMEOUT_SECONDS.",
            settings.chat_turn_timeout_seconds,
            settings.llm_base_url,
        )
        reply = (
            f"⚠️ Il turno non si è concluso entro {settings.chat_turn_timeout_seconds}s. "
            "Con file lunghi può servire più di una chiamata al modello: l'elaborazione "
            "continua in background e la risposta reale apparirà qui automaticamente "
            "quando pronta, senza bisogno di re-inviare il messaggio."
        )
    except Exception:
        logger.exception("Errore non gestito in /chat")
        reply = "⚠️ Errore interno imprevisto nel backend. Controlla i log del server."
    return {"reply": reply}


@app.get("/chat/history")
async def chat_history() -> dict:
    return {"messages": [m.model_dump() for m in store.list_messages() if m.role != "system"]}



_ANALYZE_UNRECOGNIZED_REPLY = (
    "⚠️ Comando non riconosciuto. La tab Analyze accetta solo questi comandi:\n"
    "- `/analyze-all`\n"
    "- `/analyze-<id_operazione>`\n"
    "- `/analyze-dump-<id_file>`\n"
    "- `/analyze-js-<id_file>`\n\n"
    "Per comunicare liberamente con l'assistente usa la tab Chat."
)


@app.post("/analyze/chat")
async def analyze_chat(req: ChatRequest) -> dict:
    stripped = req.message.strip()

    refresh_match = _REFRESH_COMMAND_RE.fullmatch(stripped)
    if refresh_match:
        return await _handle_refresh_command(req.message, "analyze")

    dump_match = _ANALYZE_DUMP_COMMAND_RE.fullmatch(stripped)
    if dump_match:
        return await _handle_analyze_dump_command(req.message, dump_match.group("file_id"))

    js_match = _ANALYZE_JS_COMMAND_RE.fullmatch(stripped)
    if js_match:
        return await _handle_analyze_js_command(req.message, js_match.group("file_id"))

    cmd_match = _ANALYZE_COMMAND_RE.fullmatch(stripped)
    if cmd_match:
        return await _handle_analyze_command(req.message, cmd_match.group("op_id"))

    store.add_analyze_message(ChatMessage(role="user", content=req.message))
    store.add_analyze_message(ChatMessage(role="assistant", content=_ANALYZE_UNRECOGNIZED_REPLY))
    await manager.broadcast({"type": "analyze_update"})
    return {"reply": _ANALYZE_UNRECOGNIZED_REPLY}


@app.get("/analyze/chat/history")
async def analyze_chat_history() -> dict:
    return {"messages": [m.model_dump() for m in store.list_analyze_messages() if m.role != "system"]}



_HUNT_UNRECOGNIZED_REPLY = (
    "⚠️ Comando non riconosciuto. La console Hunt accetta solo questi comandi:\n"
    "- `/hunt-url-<url>`\n"
    "- `/hunt-from-<id_file>`\n"
    "- `/hunt-from-all`\n"
    "- `/hunt-continue-<id_hunt>`\n"
    "- `/hunt-stop-<id_hunt>`\n"
    "- `/pipelines`\n"
    "- `/create-pipeline`\n"
    "- `/run-pipeline <nome> [target]`\n"
    "- `/set-pipeline <nome> [hunt_id]`\n"
    "- `/mcp`\n"
    "- `/set-mcp-<file>`\n\n"
    "Per comunicare liberamente con l'assistente usa la tab Chat."
)


@app.post("/hunts/chat")
async def hunts_chat(req: ChatRequest) -> dict:
    stripped = req.message.strip()

    refresh_match = _REFRESH_COMMAND_RE.fullmatch(stripped)
    if refresh_match:
        return await _handle_refresh_command(req.message, "hunt")

    hunt_from_all_match = _HUNT_FROM_ALL_COMMAND_RE.fullmatch(stripped)
    if hunt_from_all_match:
        return await _handle_hunt_from_all_command(req.message)

    hunt_url_match = _HUNT_URL_COMMAND_RE.fullmatch(stripped)
    if hunt_url_match:
        return await _handle_hunt_url_command(req.message, hunt_url_match.group("url"))

    hunt_from_match = _HUNT_FROM_COMMAND_RE.fullmatch(stripped)
    if hunt_from_match:
        return await _handle_hunt_from_command(req.message, hunt_from_match.group("file_id"))

    hunt_continue_match = _HUNT_CONTINUE_COMMAND_RE.fullmatch(stripped)
    if hunt_continue_match:
        return await _handle_hunt_continue_command(req.message, hunt_continue_match.group("hunt_id"))

    hunt_stop_match = _HUNT_STOP_COMMAND_RE.fullmatch(stripped)
    if hunt_stop_match:
        return await _handle_hunt_stop_command(req.message, hunt_stop_match.group("hunt_id"))

    mass_analyze_path_match = _MASS_ANALYZE_PATH_COMMAND_RE.fullmatch(stripped)
    if mass_analyze_path_match:
        return await _handle_mass_analyze_path_command(req.message, mass_analyze_path_match.group("path"))

    mass_stop_match = _MASS_ANALYZE_STOP_COMMAND_RE.fullmatch(stripped)
    if mass_stop_match:
        return await _handle_mass_analyze_stop_command(req.message, mass_stop_match.group("run_id"))

    mass_continue_match = _MASS_ANALYZE_CONTINUE_COMMAND_RE.fullmatch(stripped)
    if mass_continue_match:
        return await _handle_mass_analyze_continue_command(req.message, mass_continue_match.group("run_id"))

    pipelines_list_match = _PIPELINES_LIST_COMMAND_RE.fullmatch(stripped)
    if pipelines_list_match:
        return await _handle_pipelines_list_command(req.message)

    pipeline_create_match = _PIPELINE_CREATE_COMMAND_RE.fullmatch(stripped)
    if pipeline_create_match:
        return await _handle_pipeline_create_command(req.message)

    pipeline_run_match = _PIPELINE_RUN_COMMAND_RE.fullmatch(stripped)
    if pipeline_run_match:
        return await _handle_pipeline_run_command(
            req.message, pipeline_run_match.group("name"), pipeline_run_match.group("target")
        )

    pipeline_set_match = _PIPELINE_SET_COMMAND_RE.fullmatch(stripped)
    if pipeline_set_match:
        return await _handle_pipeline_set_command(
            req.message, pipeline_set_match.group("name"), pipeline_set_match.group("hunt_id")
        )

    set_mcp_match = _SET_MCP_COMMAND_RE.fullmatch(stripped)
    if set_mcp_match:
        return await _handle_set_mcp_command(req.message, set_mcp_match.group("filename"))

    mcp_list_match = _MCP_LIST_COMMAND_RE.fullmatch(stripped)
    if mcp_list_match:
        return await _handle_mcp_list_command(req.message)

    store.add_hunt_console_message(ChatMessage(role="user", content=req.message))
    store.add_hunt_console_message(ChatMessage(role="assistant", content=_HUNT_UNRECOGNIZED_REPLY))
    await manager.broadcast({"type": "hunt_console_update"})
    return {"reply": _HUNT_UNRECOGNIZED_REPLY}


@app.get("/hunts/chat/history")
async def hunts_chat_history() -> dict:
    return {"messages": [m.model_dump() for m in store.list_hunt_console_messages() if m.role != "system"]}



@app.post("/upload")
async def upload(file: UploadFile = File(...), kind: str = Form("auto")) -> dict:
    file_id = f"file_{uuid.uuid4().hex[:10]}"
    dest_path = os.path.join(settings.upload_dir, f"{file_id}_{file.filename}")
    with open(dest_path, "wb") as out:
        shutil.copyfileobj(file.file, out)

    size = os.path.getsize(dest_path)
    uf = UploadedFile(
        id=file_id,
        filename=file.filename or "unnamed",
        path=dest_path,
        size=size,
        content_type=file.content_type or "application/octet-stream",
        kind=_infer_upload_kind(kind, file.filename or ""),
    )
    store.add_file(uf)
    await manager.broadcast({"type": "file_uploaded", "file": uf.model_dump()})
    return uf.model_dump()


@app.get("/files")
async def list_files(kind: str | None = None) -> dict:
    files = store.list_files()
    if kind:
        files = [f for f in files if f.kind == kind]
    return {"files": [f.model_dump() for f in files]}


@app.get("/files/{file_id}/content")
async def file_content(file_id: str, max_chars: int = 5000) -> dict:
    uf = store.get_file(file_id)
    if uf is None:
        raise HTTPException(status_code=404, detail="file non trovato")

    try:
        with open(uf.path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read(max_chars + 1)
    except OSError as e:
        raise HTTPException(status_code=500, detail=f"impossibile leggere il file: {e}")

    truncated = len(text) > max_chars
    if truncated:
        text = text[:max_chars]

    return {
        "id": uf.id,
        "filename": uf.filename,
        "content": text,
        "truncated": truncated,
    }



@app.get("/operations")
async def list_operations() -> dict:
    ops = [o.model_dump() for o in store.list_operations()]
    with _manual_runs_lock:
        manual_ops = [_manual_run_as_operation(r) for r in _manual_runs.values()]
    combined = ops + manual_ops
    combined.sort(key=lambda o: o.get("updated_at") or 0, reverse=True)
    return {"operations": combined}


@app.post("/operations/manual")
async def start_manual_scan(req: ManualOperationRequest) -> dict:
    func = MANUAL_SCAN_TOOLS.get(req.tool)
    if func is None:
        raise HTTPException(
            status_code=400,
            detail=f"Tool sconosciuto: '{req.tool}'. Tool validi: {', '.join(sorted(MANUAL_SCAN_TOOLS))}.",
        )

    run_id = f"manual_{uuid.uuid4().hex[:10]}"
    record = {
        "id": run_id,
        "tool": req.tool,
        "params": req.params,
        "status": "running",
        "result": None,
        "started_at": time.time(),
        "finished_at": None,
    }
    with _manual_runs_lock:
        _manual_runs[run_id] = record
    await manager.broadcast({"type": "manual_run_update", "run": record})

    def _execute_manual() -> dict:
        token = recon.set_manual_run_id(run_id)
        try:
            return func(**req.params)
        finally:
            recon.reset_manual_run_id(token)

    async def _run_in_background() -> None:
        try:
            result = await asyncio.wait_for(
                asyncio.to_thread(_execute_manual),
                timeout=settings.tool_timeout_seconds,
            )
            with _manual_runs_lock:
                if record.get("status") == "cancelled":
                    return
            if isinstance(result, dict) and result.get("error") == "cancelled":
                status = "cancelled"
            else:
                status = "done"
        except asyncio.TimeoutError:
            recon.kill_manual_process(run_id)
            result = {"ok": False, "error": f"timeout dopo {settings.tool_timeout_seconds}s"}
            status = "error"
        except TypeError as e:
            logger.warning("Parametri non validi per lo scan manuale '%s': %s", req.tool, e)
            result = {"ok": False, "error": f"parametri non validi per '{req.tool}': {e}"}
            status = "error"
        except Exception as e:  # noqa: BLE001
            logger.exception("Errore nell'esecuzione dello scan manuale '%s'", req.tool)
            result = {"ok": False, "error": str(e)}
            status = "error"

        with _manual_runs_lock:
            if record.get("status") == "cancelled":
                return
            record["status"] = status
            record["result"] = result
            record["finished_at"] = time.time()
        await manager.broadcast({"type": "manual_run_update", "run": record})

    asyncio.create_task(_run_in_background())
    return record


@app.get("/operations/manual/{run_id}")
async def get_manual_scan(run_id: str) -> dict:
    with _manual_runs_lock:
        record = _manual_runs.get(run_id)
    if record is None:
        raise HTTPException(status_code=404, detail="run non trovato (o backend riavviato nel frattempo)")
    return record


@app.post("/operations/manual/{run_id}/cancel")
async def cancel_manual_scan(run_id: str) -> dict:
    with _manual_runs_lock:
        record = _manual_runs.get(run_id)
        if record is None:
            raise HTTPException(status_code=404, detail="run non trovato (o backend riavviato nel frattempo)")
        if record["status"] != "running":
            raise HTTPException(
                status_code=400,
                detail=f"run non in esecuzione (stato attuale: {record['status']})",
            )
        record["status"] = "cancelled"
        record["result"] = {"ok": False, "error": "cancelled by operator"}
        record["finished_at"] = time.time()

    killed = recon.kill_manual_process(run_id)
    logger.info(
        "Scan manuale %s (%s) cancellato dall'operatore (processo segnalato: %s)",
        run_id, record["tool"], killed,
    )
    await manager.broadcast({"type": "manual_run_update", "run": record})
    return record


@app.get("/operations/manual")
async def list_manual_scans() -> dict:
    with _manual_runs_lock:
        runs = sorted(_manual_runs.values(), key=lambda r: r["started_at"], reverse=True)
    return {"runs": runs[:50]}


@app.post("/operations/{op_id}/approve")
async def approve(op_id: str) -> dict:
    try:
        op = start_operation(op_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    inject_operation_update(op)
    await manager.broadcast({"type": "operation_update", "operation": op.model_dump()})

    asyncio.create_task(_execute_operation_and_broadcast(op))
    return op.model_dump()


@app.post("/operations/{op_id}/cancel")
async def cancel(op_id: str) -> dict:
    try:
        op = await asyncio.to_thread(request_cancel, op_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    inject_operation_update(op)
    await manager.broadcast({"type": "operation_update", "operation": op.model_dump()})
    return op.model_dump()


@app.post("/operations/{op_id}/deny")
async def deny(op_id: str, reason: str = "") -> dict:
    try:
        op = await asyncio.to_thread(deny_operation, op_id, reason)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    inject_operation_update(op)
    await manager.broadcast({"type": "operation_update", "operation": op.model_dump()})
    return op.model_dump()



@app.get("/scope")
async def list_scope() -> dict:
    return {"targets": [t.model_dump() for t in store.list_scope_targets()]}


@app.post("/scope")
async def add_scope(req: ScopeCreateRequest) -> dict:
    pattern = req.pattern.strip()
    if not pattern:
        raise HTTPException(status_code=400, detail="pattern vuoto")
    target = ScopeTarget(pattern=pattern, note=req.note.strip())
    store.add_scope_target(target)
    await manager.broadcast({"type": "scope_update"})
    return target.model_dump()


@app.post("/scope/upload")
async def upload_scope(file: UploadFile = File(...)) -> dict:
    raw = (await file.read()).decode("utf-8", errors="replace")
    existing = {t.pattern.strip().lower() for t in store.list_scope_targets()}

    added: list[dict] = []
    skipped_duplicate = 0
    skipped_empty = 0
    for line in raw.splitlines():
        pattern = line.strip()
        if not pattern or pattern.startswith("#"):
            skipped_empty += 1
            continue
        if pattern.lower() in existing:
            skipped_duplicate += 1
            continue
        target = ScopeTarget(pattern=pattern, note=f"upload: {file.filename or 'file.txt'}")
        store.add_scope_target(target)
        existing.add(pattern.lower())
        added.append(target.model_dump())

    await manager.broadcast({"type": "scope_update"})
    return {
        "added": added,
        "added_count": len(added),
        "skipped_duplicate": skipped_duplicate,
        "skipped_empty_or_comment": skipped_empty,
    }


@app.delete("/scope/{target_id}")
async def remove_scope(target_id: str) -> dict:
    existed = store.remove_scope_target(target_id)
    if not existed:
        raise HTTPException(status_code=404, detail="target di scope non trovato")
    await manager.broadcast({"type": "scope_update"})
    return {"status": "removed", "id": target_id}



@app.get("/session-cookie")
async def get_session_cookie_endpoint() -> dict:
    cookie = store.get_session_cookie()
    return {"set": bool(cookie), "cookie": cookie}


@app.post("/session-cookie")
async def set_session_cookie_endpoint(req: SessionCookieRequest) -> dict:
    cookie = req.cookie.strip()
    store.set_session_cookie(cookie)
    await manager.broadcast({"type": "session_cookie_update"})
    return {"set": bool(cookie), "cookie": cookie}


@app.delete("/session-cookie")
async def clear_session_cookie_endpoint() -> dict:
    store.set_session_cookie("")
    await manager.broadcast({"type": "session_cookie_update"})
    return {"set": False, "cookie": ""}


# Identità note (pannello Hunt): credenziali di sessioni/ruoli diversi

@app.get("/identities")
async def list_identities() -> dict:
    return {"identities": store.list_known_identities()}


@app.post("/identities")
async def add_identity(req: KnownIdentityCreateRequest) -> dict:
    name = req.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="name vuoto")
    identity = store.add_known_identity(
        name=name, headers=req.headers, cookies=req.cookies, notes=req.notes.strip(),
        domain=req.domain, default=req.default,
    )
    await manager.broadcast({"type": "identities_update"})
    return identity


@app.post("/hunts/{hunt_id}/identity-injection")
async def set_identity_injection(hunt_id: str, req: IdentityInjectionRequest) -> dict:
    store.set_identity_injection_for_hunt(hunt_id, req.enabled)
    return {
        "hunt_id": hunt_id,
        "identity_injection_enabled": store.identity_injection_allowed_for_hunt(hunt_id),
    }


@app.delete("/identities/{identity_id}")
async def remove_identity(identity_id: str) -> dict:
    existed = store.remove_known_identity(identity_id)
    if not existed:
        raise HTTPException(status_code=404, detail="identità non trovata")
    await manager.broadcast({"type": "identities_update"})
    return {"status": "removed", "id": identity_id}



@app.post("/hunts/url")
async def hunt_start_url(req: HuntUrlRequest) -> dict:
    return await _start_hunt_from_url(req.url)


@app.post("/hunts/file")
async def hunt_start_file(req: HuntFileRequest) -> dict:
    return await _start_hunt_from_file(req.file_id)


_HUNT_TERMINAL_STATUSES = {HuntStatus.DONE, HuntStatus.ERROR, HuntStatus.STOPPED}


@app.post("/hunts/{hunt_id}/files")
async def hunt_attach_file(hunt_id: str, req: HuntFileAttachRequest) -> dict:
    hunt = store.get_hunt(hunt_id)
    if hunt is None:
        raise HTTPException(status_code=404, detail=f"hunt '{hunt_id}' non trovata")
    if hunt.status in _HUNT_TERMINAL_STATUSES:
        raise HTTPException(
            status_code=409,
            detail=f"hunt '{hunt_id}' è in stato '{hunt.status.value}' (non attiva): impossibile associare file.",
        )
    uf = store.get_file(req.file_id)
    if uf is None:
        raise HTTPException(status_code=404, detail=f"file '{req.file_id}' non trovato")
    if uf.kind not in ("http_dump", "js_library"):
        raise HTTPException(
            status_code=400,
            detail=f"file '{req.file_id}' ha kind '{uf.kind}', non associabile (atteso http_dump o js_library)",
        )
    updated = store.attach_file_to_hunt(hunt_id, req.file_id)
    await manager.broadcast({"type": "hunt_list_update"})
    return {"hunt": updated.model_dump()}


@app.post("/hunts/{hunt_id}/continue")
async def hunt_continue(hunt_id: str, req: HuntContinueRequest | None = None) -> dict:
    checkpoint_id = req.checkpoint_id if req else None
    return await _continue_hunt(hunt_id, checkpoint_id)


@app.post("/hunts/{hunt_id}/stop")
async def hunt_stop(hunt_id: str) -> dict:
    return await _stop_hunt_endpoint(hunt_id)


@app.get("/hunts")
async def list_hunts(exclude_origin: str | None = None) -> dict:
    hunts = store.list_hunts(exclude_origin=exclude_origin)
    return {"hunts": [h.model_dump() for h in hunts]}


@app.get("/hunts/{hunt_id}")
async def get_hunt_detail(hunt_id: str) -> dict:
    hunt = store.get_hunt(hunt_id)
    if hunt is None:
        raise HTTPException(status_code=404, detail="hunt non trovata")
    checkpoints = [c.model_dump() for c in store.list_hunt_checkpoints(hunt_id)]
    messages = store.hunt_history_as_openai(hunt_id)
    mass_id = None
    if hunt.origin == "mass_analysis":
        try:
            run = store.get_mass_analysis_run_by_hunt(hunt_id)
            if run is not None:
                mass_id = run.id
        except Exception:  # noqa: BLE001
            pass
    return {"hunt": hunt.model_dump(), "checkpoints": checkpoints, "messages": messages, "mass_id": mass_id}




@app.get("/hunts/{hunt_id}/debrief")
async def get_hunt_debrief(hunt_id: str) -> dict:
    debrief = build_hunt_debrief(hunt_id)
    if "error" in debrief:
        raise HTTPException(status_code=404, detail=debrief["error"])
    return debrief


@app.get("/hunts/{hunt_id}/report")
async def get_hunt_report(hunt_id: str) -> dict:
    report = build_hunt_report(hunt_id, store=store)
    if "error" in report:
        raise HTTPException(status_code=404, detail=report["error"])
    return report



_MICRO_JUDGE_EVENT_PREFIX = "micro_judge_"

_MICRO_JUDGE_BRACKETS: dict[str, tuple[str, tuple[str, ...]]] = {
    "triage_recon": (
        "triage_recon_batch_start",
        ("triage_recon_batch_done", "triage_recon_fallback"),
    ),
    "segnale_dump": (
        "dump_signals_pass_start",
        ("dump_signals_pass_done", "dump_signals_fallback"),
    ),
    "sintesi_checkpoint": (
        "sintesi_checkpoint_start",
        ("sintesi_checkpoint_ready", "sintesi_checkpoint_fallback"),
    ),
    "ranking_candidati": (
        "ranking_candidati_start",
        ("ranking_candidati_fallback",),
    ),
}

_TELEMETRY_MAX_EVENTS = 200_000


def _new_role_stats() -> dict:
    return {
        "chiamate_totali": 0,
        "concluse": 0,
        "concluse_ok": 0,
        "singole_ok": 0,
        "rigetti_validatore": 0,
        "errori": 0,
        "ensemble_eseguiti": 0,
        "ensemble_concordi": 0,
        "escalations": 0,
        "arbitro_ok": 0,
        "arbitro_ko": 0,
        "_elapsed": [],
    }


def _telemetry_p95(values: list[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = max(0, -(-len(ordered) * 95 // 100) - 1)
    return round(ordered[idx], 3)


def _finalize_role_stats(stats: dict) -> dict:
    elapsed = stats.pop("_elapsed", [])
    out = dict(stats)
    out["elapsed_avg_seconds"] = (
        round(sum(elapsed) / len(elapsed), 3) if elapsed else None
    )
    out["elapsed_p95_seconds"] = _telemetry_p95(elapsed)
    return out


def _sum_role_stats(total: dict, stats: dict) -> None:
    for key, value in stats.items():
        if key == "_elapsed":
            total["_elapsed"].extend(value)
        else:
            total[key] = total.get(key, 0) + value


def _micro_judge_telemetry(hunt_id: str) -> tuple[dict, dict]:
    entries = event_log.list_events(limit=_TELEMETRY_MAX_EVENTS)
    entries.sort(key=lambda e: e.get("ts") or 0.0)

    per_role: dict[str, dict] = {}
    per_hunt: dict[str, dict[str, dict]] = {}
    open_bracket: dict[str, str] = {}
    eventi_senza_hunt = 0
    proposte_revisionate = {"totale": 0, "approvate": 0, "rigettate": 0, "template": 0}

    for entry in entries:
        try:
            event_type = str(entry.get("event_type") or "")
            payload = entry.get("payload") if isinstance(entry.get("payload"), dict) else {}

            entry_hunt = entry.get("hunt_id") or payload.get("hunt_id")
            for role, (start_t, close_ts) in _MICRO_JUDGE_BRACKETS.items():
                if event_type == start_t:
                    if entry_hunt:
                        open_bracket[role] = str(entry_hunt)
                elif event_type in close_ts:
                    if entry_hunt and open_bracket.get(role) == str(entry_hunt):
                        open_bracket.pop(role, None)

            if event_type == "proposal_reviewed":
                if entry_hunt == hunt_id:
                    proposte_revisionate["totale"] += 1
                    origine = str(payload.get("origine") or "")
                    esito = str(payload.get("esito") or "")
                    if origine == "template":
                        proposte_revisionate["template"] += 1
                    elif esito == "approva":
                        proposte_revisionate["approvate"] += 1
                    else:
                        proposte_revisionate["rigettate"] += 1
                continue

            if not event_type.startswith(_MICRO_JUDGE_EVENT_PREFIX):
                continue

            role = str(payload.get("role") or entry.get("role") or "sconosciuto")
            stats = per_role.setdefault(role, _new_role_stats())
            hunt_attr = entry_hunt or open_bracket.get(role)
            hstats = (
                per_hunt.setdefault(str(hunt_attr), {}).setdefault(role, _new_role_stats())
                if hunt_attr
                else None
            )
            if hunt_attr is None:
                eventi_senza_hunt += 1

            elapsed = payload.get("elapsed_seconds")
            elapsed_val = float(elapsed) if isinstance(elapsed, (int, float)) else None

            if event_type == "micro_judge_start":
                stats["chiamate_totali"] += 1
                if hstats:
                    hstats["chiamate_totali"] += 1
            elif event_type == "micro_judge_error":
                stats["errori"] += 1
                if elapsed_val is not None:
                    stats["_elapsed"].append(elapsed_val)
                if hstats:
                    hstats["errori"] += 1
                    if elapsed_val is not None:
                        hstats["_elapsed"].append(elapsed_val)
            elif event_type == "micro_judge_end":
                ok = bool(payload.get("ok"))
                is_ensemble_level = "ensemble_n" in payload
                escalated = bool(payload.get("escalated"))
                stats["concluse"] += 1
                if elapsed_val is not None:
                    stats["_elapsed"].append(elapsed_val)
                if ok:
                    stats["concluse_ok"] += 1
                    if not is_ensemble_level:
                        stats["singole_ok"] += 1
                else:
                    stats["rigetti_validatore"] += 1
                if is_ensemble_level:
                    stats["ensemble_eseguiti"] += 1
                    if not escalated and ok:
                        stats["ensemble_concordi"] += 1
                if hstats:
                    hstats["concluse"] += 1
                    if elapsed_val is not None:
                        hstats["_elapsed"].append(elapsed_val)
                    if ok:
                        hstats["concluse_ok"] += 1
                        if not is_ensemble_level:
                            hstats["singole_ok"] += 1
                    else:
                        hstats["rigetti_validatore"] += 1
                    if is_ensemble_level:
                        hstats["ensemble_eseguiti"] += 1
                        if not escalated and ok:
                            hstats["ensemble_concordi"] += 1
            elif event_type == "micro_judge_escalated":
                # porta arbiter_ok/arbiter_reason), mai anche dal micro_
                stats["escalations"] += 1
                if payload.get("arbiter_ok") is True:
                    stats["arbitro_ok"] += 1
                elif payload.get("arbiter_ok") is False:
                    stats["arbitro_ko"] += 1
                if hstats:
                    hstats["escalations"] += 1
                    if payload.get("arbiter_ok") is True:
                        hstats["arbitro_ok"] += 1
                    elif payload.get("arbiter_ok") is False:
                        hstats["arbitro_ko"] += 1
        except Exception:  # noqa: BLE001 - una entry malformata non abbatte l'endpoint
            logger.exception("telemetry: entry event_log malformata, saltata")
            continue

    totali = _new_role_stats()
    for stats in per_role.values():
        _sum_role_stats(totali, stats)

    globale = {
        "fonte": "event_log",
        "per_role": {role: _finalize_role_stats(s) for role, s in sorted(per_role.items())},
        "totali": _finalize_role_stats(totali),
        "eventi_senza_attribuzione_hunt": eventi_senza_hunt,
    }

    h = per_hunt.get(hunt_id, {})
    v = h.get("verdetto", {})
    confronto = {
        "verdetti_deterministici": v.get("singole_ok", 0),
        "ensemble_concordi": v.get("ensemble_concordi", 0),
        "arbitrati_20b": v.get("escalations", 0),
        "arbitrati_20b_arbitro_ok": v.get("arbitro_ok", 0),
        "proposte_revisionate": dict(proposte_revisionate),
        "nota_attribuzione": (
            "Contatori dalla sola hunt quando l'evento la dichiara "
            "(proposal_reviewed, bracket triage_recon/dump_signals/"
            "sintesi_checkpoint/ranking_candidati) o quando il bracket del "
            "ruolo è aperto per essa. Gli eventi micro_judge_* della pool "
            "NON portano hunt_id nel contratto attuale di judge_pool.py: i "
            "ruoli 'verdetto' e 'micro_judge' sono attribuiti alla hunt "
            "solo se l'evento la porta esplicitamente (oggi mai), quindi i "
            "loro contatori per-hunt possono restare 0 anche quando i "
            "giudizi hanno girato; la ripartizione globale per ruolo in "
            "'micro_giudici' è sempre completa e riconcilia con gli eventi "
            "registrati."
        ),
    }
    return globale, confronto


@app.get("/hunts/{hunt_id}/telemetry")
async def get_hunt_telemetry(hunt_id: str) -> dict:
    if store.get_hunt(hunt_id) is None:
        raise HTTPException(status_code=404, detail=f"hunt '{hunt_id}' non trovata")
    counts = hunt_llm_call_counts(hunt_id)
    micro_giudici, confronto = _micro_judge_telemetry(hunt_id)
    return {
        "hunt_id": hunt_id,
        "llm_calls_per_hunt": counts,
        "total_llm_calls": sum(counts.values()),
        "micro_giudici": micro_giudici,
        "confronto_hunt": confronto,
    }


@app.get("/hunts/{hunt_id}/chains")
async def list_hunt_chains(hunt_id: str, status: str | None = None) -> dict:
    hunt = store.get_hunt(hunt_id)
    if hunt is None:
        raise HTTPException(status_code=404, detail="hunt non trovata")
    chains = store.list_chains(
        hunt_id=hunt_id,
        status=_parse_chain_status(status) if status is not None else None,
    )
    return {"chains": [c.model_dump() for c in chains]}


@app.get("/hunts/{hunt_id}/coverage")
async def get_hunt_coverage_endpoint(hunt_id: str) -> dict:
    if store.get_hunt(hunt_id) is None:
        raise HTTPException(status_code=404, detail="hunt non trovata")

    proposals = build_coverage_proposal_for_hunt(hunt_id)
    return {
        "hunt_id": hunt_id,
        "proposals": {
            node_id: [score.model_dump() for score in scores]
            for node_id, scores in proposals.items()
        },
    }


@app.get("/hunts/{hunt_id}/coverage-status")
async def get_hunt_coverage_status_endpoint(hunt_id: str) -> dict:
    if store.get_hunt(hunt_id) is None:
        raise HTTPException(status_code=404, detail="hunt non trovata")

    nodes_status = []
    for node in store.list_capability_nodes(hunt_id=hunt_id):
        proposal = store.get_coverage_proposal(node.id)
        if proposal is not None:
            nodes_status.append(
                {
                    "node_id": node.id,
                    "capability_type": node.capability_type,
                    "status": "ready",
                    "computed_at": proposal["computed_at"],
                    "technique_count": len(proposal["scores"]),
                }
            )
        else:
            nodes_status.append(
                {
                    "node_id": node.id,
                    "capability_type": node.capability_type,
                    "status": "not_computed",
                    "computed_at": None,
                    "technique_count": None,
                }
            )

    return {"hunt_id": hunt_id, "nodes": nodes_status}



def _require_pending_access_matrix(hunt_id: str, matrix_id: str):
    hunt = store.get_hunt(hunt_id)
    if hunt is None:
        raise HTTPException(status_code=404, detail="hunt non trovata")
    if hunt.pending_access_matrix is None or hunt.pending_access_matrix["matrix_id"] != matrix_id:
        raise HTTPException(
            status_code=404,
            detail="nessuna access-matrix pendente con questo id per questa hunt",
        )
    return hunt


@app.get("/hunts/{hunt_id}/access-matrix")
async def get_hunt_access_matrix(hunt_id: str) -> dict:
    if store.get_hunt(hunt_id) is None:
        raise HTTPException(status_code=404, detail="hunt non trovata")
    return {"matrix": store.get_access_matrix_for_hunt(hunt_id)}


@app.patch("/hunts/{hunt_id}/access-matrix/{matrix_id}/cells/{cell_id}")
async def toggle_access_matrix_cell_endpoint(
    hunt_id: str, matrix_id: str, cell_id: str, req: AccessMatrixCellToggleRequest
) -> dict:
    
    _require_pending_access_matrix(hunt_id, matrix_id)
    try:
        matrix = await asyncio.to_thread(
            toggle_access_matrix_cell, hunt_id, cell_id, req.selected
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await manager.broadcast({"type": "hunt_access_matrix_update", "hunt_id": hunt_id})
    return {"matrix": matrix}


@app.post("/hunts/{hunt_id}/access-matrix/{matrix_id}/approve")
async def approve_access_matrix_endpoint(hunt_id: str, matrix_id: str) -> dict:
    _require_pending_access_matrix(hunt_id, matrix_id)
    try:
        return await _run_access_matrix_action_and_broadcast(
            hunt_id, lambda on_reasoning: approve_access_matrix(hunt_id, on_reasoning=on_reasoning)
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/hunts/{hunt_id}/access-matrix/{matrix_id}/deny")
async def deny_access_matrix_endpoint(
    hunt_id: str, matrix_id: str, req: AccessMatrixDenyRequest
) -> dict:
    
    _require_pending_access_matrix(hunt_id, matrix_id)
    try:
        return await _run_access_matrix_action_and_broadcast(
            hunt_id,
            lambda on_reasoning: deny_access_matrix(
                hunt_id, req.reason, on_reasoning=on_reasoning
            ),
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))



@app.get("/hunts/{hunt_id}/test-batch")
async def get_test_batch(hunt_id: str) -> dict:
    hunt = store.get_hunt(hunt_id)
    if hunt is None:
        raise HTTPException(status_code=404, detail="hunt non trovata")
    if hunt.pending_test_batch is None:
        return {"candidates": [], "origin": None, "coverage_context": None}
    ids = hunt.pending_test_batch["candidate_ids"]
    candidates = [c for c in store.list_test_batch_candidates(hunt_id) if c.id in ids]
    return {
        "candidates": [c.model_dump() for c in candidates],
        "origin": hunt.pending_test_batch.get("origin"),
        "coverage_context": hunt.pending_test_batch.get("coverage_context"),
    }


@app.patch("/hunts/{hunt_id}/test-batch/{candidate_id}")
async def edit_test_batch_item(hunt_id: str, candidate_id: str, req: TestBatchEditRequest) -> dict:
    try:
        cand = await asyncio.to_thread(
            edit_test_batch_candidate,
            hunt_id,
            candidate_id,
            target=req.target,
            tool_name=req.tool_name,
            args=req.args,
            rationale=req.rationale,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await manager.broadcast(
        {"type": "hunt_test_batch_item_update", "hunt_id": hunt_id, "candidate": cand.model_dump()}
    )
    return cand.model_dump()


@app.delete("/hunts/{hunt_id}/test-batch/{candidate_id}")
async def remove_test_batch_item(hunt_id: str, candidate_id: str) -> dict:
    try:
        return await _run_hunt_batch_action_and_broadcast(
            hunt_id,
            lambda on_reasoning: remove_test_batch_candidate(hunt_id, candidate_id, on_reasoning=on_reasoning),
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/hunts/{hunt_id}/test-batch/{candidate_id}/approve")
async def approve_test_batch_item(hunt_id: str, candidate_id: str) -> dict:
    try:
        return await _run_hunt_batch_action_and_broadcast(
            hunt_id,
            lambda on_reasoning: approve_test_batch_candidate(hunt_id, candidate_id, on_reasoning=on_reasoning),
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/hunts/{hunt_id}/test-batch/{candidate_id}/deny")
async def deny_test_batch_item(hunt_id: str, candidate_id: str, reason: str = "") -> dict:
    try:
        return await _run_hunt_batch_action_and_broadcast(
            hunt_id,
            lambda on_reasoning: deny_test_batch_candidate(
                hunt_id, candidate_id, reason, on_reasoning=on_reasoning
            ),
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


def _pending_test_batch_candidate_ids(hunt_id: str) -> list[str]:
    hunt = store.get_hunt(hunt_id)
    if hunt is None or hunt.pending_test_batch is None:
        raise HTTPException(status_code=400, detail="nessun batch pendente per questa hunt")
    ids = set(hunt.pending_test_batch["candidate_ids"])
    return [
        c.id
        for c in store.list_test_batch_candidates(hunt_id)
        if c.id in ids and c.status == TestBatchCandidateStatus.PROPOSED
    ]


@app.post("/hunts/{hunt_id}/test-batch/approve-all")
async def approve_all_test_batch(hunt_id: str) -> dict:
    pending_ids = _pending_test_batch_candidate_ids(hunt_id)
    approved = []
    for cid in pending_ids:
        try:
            approved.append(
                await _run_hunt_batch_action_and_broadcast(
                    hunt_id,
                    lambda on_reasoning, cid=cid: approve_test_batch_candidate(
                        hunt_id, cid, on_reasoning=on_reasoning
                    ),
                )
            )
        except ValueError:
            continue
    return {"approved": approved}


@app.post("/hunts/{hunt_id}/test-batch/deny-all")
async def deny_all_test_batch(hunt_id: str, reason: str = "") -> dict:
    pending_ids = _pending_test_batch_candidate_ids(hunt_id)
    denied = []
    for cid in pending_ids:
        try:
            denied.append(
                await _run_hunt_batch_action_and_broadcast(
                    hunt_id,
                    lambda on_reasoning, cid=cid: deny_test_batch_candidate(
                        hunt_id, cid, reason, on_reasoning=on_reasoning
                    ),
                )
            )
        except ValueError:
            continue
    return {"denied": denied}



@app.get("/capability-nodes")
async def list_capability_nodes_endpoint(
    hunt_id: str | None = None,
    capability_type: str | None = None,
    status: str | None = None,
) -> dict:
    
    cap_type = _parse_capability_type(capability_type) if capability_type is not None else None
    cap_status = _parse_capability_status(status) if status is not None else None
    nodes = store.list_capability_nodes(
        hunt_id=hunt_id, capability_type=cap_type, status=cap_status
    )
    return {"capability_nodes": [n.model_dump() for n in nodes]}


@app.get("/capability-nodes/{node_id}")
async def get_capability_node_endpoint(node_id: str) -> dict:
    node = store.get_capability_node(node_id)
    if node is None:
        raise HTTPException(status_code=404, detail=f"CapabilityNode '{node_id}' non trovato")
    return node.model_dump()

@app.get("/nodes/{node_id}/applicability")
async def get_node_applicability_endpoint(node_id: str) -> dict:
    node = store.get_capability_node(node_id)
    if node is None:
        raise HTTPException(status_code=404, detail=f"CapabilityNode '{node_id}' non trovato")

    cached = store.get_node_applicability(node_id)
    if cached is not None:
        results = cached
    else:
        results = check_applicability(node, technique_library.list_techniques())
        store.set_node_applicability(node_id, results)

    return {
        "node_id": node_id,
        "results": [asdict(r) for r in results],
    }

@app.get("/nodes/{node_id}/coverage")
async def get_node_coverage_endpoint(node_id: str) -> dict:
    node = store.get_capability_node(node_id)
    if node is None:
        raise HTTPException(status_code=404, detail=f"CapabilityNode '{node_id}' non trovato")

    proposal = build_coverage_proposal(node.hunt_id, node_id)
    return {
        "hunt_id": node.hunt_id,
        "node_id": node_id,
        "proposal": [score.model_dump() for score in proposal],
    }

@app.patch("/capability-nodes/{node_id}")
async def update_capability_node_endpoint(node_id: str, req: CapabilityNodeUpdateRequest) -> dict:
    kwargs: dict = {}
    if req.status is not None:
        status = _parse_capability_status(req.status)
        if status in (CapabilityStatus.CONFIRMED, CapabilityStatus.DEAD_END):
            node = store.override_capability_node_status_operator(
                node_id, status, reason=req.evidence or ""
            )
            if node is None:
                raise HTTPException(status_code=404, detail=f"CapabilityNode '{node_id}' non trovato")
            await manager.broadcast({"type": "capability_node_updated", "capability_node": node.model_dump()})
            return node.model_dump()
        kwargs["status"] = status
    if req.evidence is not None:
        kwargs["evidence"] = req.evidence
    if req.confidence is not None:
        kwargs["confidence"] = req.confidence
    if req.observed_at is not None:
        kwargs["observed_at"] = req.observed_at

    try:
        node = store.update_capability_node(node_id, **kwargs)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if node is None:
        raise HTTPException(status_code=404, detail=f"CapabilityNode '{node_id}' non trovato")
    await manager.broadcast({"type": "capability_node_updated", "capability_node": node.model_dump()})
    return node.model_dump()


@app.post("/capability-nodes")
async def add_capability_node_manual(req: CapabilityNodeCreateRequest) -> dict:
    hunt_id = req.hunt_id.strip()
    if not hunt_id:
        raise HTTPException(status_code=400, detail="hunt_id vuoto")
    target = req.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="target vuoto")
    try:
        node = store.add_manual_capability_node(
            hunt_id=hunt_id,
            capability_type=req.capability_type,
            target=target,
            params=req.params,
            evidence=req.evidence,
            confidence=req.confidence,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await manager.broadcast({"type": "capability_node_added", "capability_node": node.model_dump()})
    return node.model_dump()



def _make_chain_event_broadcaster(loop: "asyncio.AbstractEventLoop") -> Callable[[dict], None]:
    def _on_event(event: dict) -> None:
        asyncio.run_coroutine_threadsafe(manager.broadcast(event), loop)

    return _on_event


def _make_chain_proposed_broadcaster(loop: "asyncio.AbstractEventLoop") -> Callable[[Chain], None]:
    def _on_chain_proposed(chain: Chain) -> None:
        asyncio.run_coroutine_threadsafe(
            manager.broadcast({"type": "chain_proposed", "chain": chain.model_dump()}), loop
        )

    return _on_chain_proposed




@app.post("/chains/{chain_id}/approve")
async def approve_chain_endpoint(chain_id: str, req: ChainApproveRequest) -> dict:
    budget = (
        ChainBudget(max_requests=req.max_requests, max_duration_seconds=req.max_duration_seconds)
        if req.budget_explicit
        else None
    )
    try:
        chain = approve_chain(chain_id, budget, store)
    except ChainApprovalError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    await manager.broadcast(
        {"type": "chain_status", "chain_id": chain.id, "status": chain.status.value}
    )
    return chain.model_dump()


@app.post("/chains/{chain_id}/deny")
async def deny_chain_endpoint(chain_id: str, req: ChainDenyRequest) -> dict:
    try:
        chain = deny_chain(chain_id, req.reason, store)
    except ChainApprovalError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    await manager.broadcast(
        {"type": "chain_status", "chain_id": chain.id, "status": chain.status.value}
    )
    return chain.model_dump()


@app.post("/chains/{chain_id}/stop")
async def stop_chain_endpoint(chain_id: str) -> dict:
    stopped = await asyncio.to_thread(kill_switch.request_stop, chain_id)
    return {"chain_id": chain_id, "stopped": stopped}


@app.get("/chains/{chain_id}/replay-log")
async def get_chain_replay_log_endpoint(chain_id: str) -> dict:
    entries = store.list_replay_log_for_chain(chain_id)
    return {"chain_id": chain_id, "entries": [e.model_dump() for e in entries]}


@app.get("/chains/{chain_id}/browser-session")
async def get_chain_browser_sessions_endpoint(chain_id: str, hop_index: int | None = None) -> dict:
    entries = store.list_replay_log_for_chain(chain_id)
    sessions: list[dict] = []
    for entry in entries:
        response = entry.response or {}
        if not response.get("browser_session"):
            continue
        if hop_index is not None and entry.hop_index != hop_index:
            continue

        screenshots: list[dict] = []
        raw_dir = response.get("screenshot_dir")
        if raw_dir:
            screenshot_dir = Path(raw_dir)
            if screenshot_dir.is_dir():
                for path in sorted(screenshot_dir.iterdir()):
                    if path.is_file() and path.suffix == ".png":
                        screenshots.append(
                            {
                                "filename": path.name,
                                "url": (
                                    f"/chains/{chain_id}/browser-session/"
                                    f"{entry.hop_index}/screenshots/{path.name}"
                                ),
                            }
                        )

        verification_outcome = entry.verification_outcome
        sessions.append(
            {
                "hop_index": entry.hop_index,
                "technique_id": response.get("technique_id"),
                "run_id": response.get("run_id"),
                "ok": response.get("ok"),
                "status": response.get("status"),
                "failure_reason": response.get("failure_reason"),
                "verification_outcome": getattr(verification_outcome, "value", verification_outcome),
                "timestamp": entry.timestamp,
                "events": response.get("events", []),
                "screenshots": screenshots,
            }
        )

    sessions.sort(key=lambda s: s["hop_index"])
    return {"chain_id": chain_id, "sessions": sessions}


@app.get("/chains/{chain_id}/browser-session/{hop_index}/screenshots/{filename}")
async def get_chain_browser_screenshot_endpoint(chain_id: str, hop_index: int, filename: str):
    entries = store.list_replay_log_for_chain(chain_id)
    target_entry = next(
        (
            e
            for e in entries
            if e.hop_index == hop_index and (e.response or {}).get("browser_session")
        ),
        None,
    )
    if target_entry is None:
        raise HTTPException(status_code=404, detail="sessione browser non trovata per questo chain_id/hop_index")

    raw_dir = (target_entry.response or {}).get("screenshot_dir")
    if not raw_dir:
        raise HTTPException(status_code=404, detail="screenshot non trovato")

    screenshot_dir = Path(raw_dir).resolve()
    safe_name = os.path.basename(filename)
    if not safe_name or safe_name != filename:
        raise HTTPException(status_code=404, detail="filename non valido")

    candidate = (screenshot_dir / safe_name).resolve()
    if not str(candidate).startswith(str(screenshot_dir) + os.sep):
        raise HTTPException(status_code=404, detail="screenshot non trovato")
    if not candidate.is_file():
        raise HTTPException(status_code=404, detail="screenshot non trovato")

    return FileResponse(str(candidate), media_type="image/png")


@app.get("/chains/{chain_id}/evidence-bundle")
async def get_chain_evidence_bundle_endpoint(chain_id: str) -> dict:
    chain = store.get_chain(chain_id)
    if chain is None:
        raise HTTPException(status_code=404, detail=f"Chain {chain_id!r} non trovata")

    bundle = store.get_evidence_bundle_for_chain(chain_id)
    if bundle is None:
        try:
            bundle = evidence_bundle.build_evidence_bundle(chain_id, store=store)
        except EvidenceBundleError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        bundle = store.add_evidence_bundle(bundle)

    return {
        "id": bundle.id,
        "chain_id": bundle.chain_id,
        "hunt_id": bundle.hunt_id,
        "chain_status": bundle.chain_status.value,
        "chain_score": bundle.chain_score,
        "hop_count": len(bundle.hops),
        "reroute_count": len(bundle.reroutes),
        "technique_ids": bundle.technique_ids,
        "bundle_sha256": bundle.bundle_sha256,
        "generated_at": bundle.generated_at,
        "export_url": f"/evidence-bundles/{bundle.id}/export",
    }


@app.get("/evidence-bundles/{bundle_id}/export")
async def export_evidence_bundle_endpoint(bundle_id: str):
    bundle = store.get_evidence_bundle(bundle_id)
    if bundle is None:
        raise HTTPException(status_code=404, detail=f"Evidence bundle {bundle_id!r} non trovato")

    zip_path = export_bundle(bundle)
    return FileResponse(
        str(zip_path),
        media_type="application/zip",
        filename=f"evidence-{bundle.chain_id}-{bundle.id}.zip",
    )


@app.get("/chains")
async def list_chains_endpoint(
    hunt_id: str | None = None,
    status: str | None = None,
) -> dict:
    
    chain_status = _parse_chain_status(status) if status is not None else None
    chains = store.list_chains(hunt_id=hunt_id, status=chain_status)
    return {"chains": [c.model_dump() for c in chains]}


def _batch_status_counts(member_chains: dict[str, "Chain | None"]) -> dict[str, int]:
    counts: dict[str, int] = {status.value: 0 for status in ChainStatus}
    unresolved = 0
    for chain in member_chains.values():
        if chain is None:
            unresolved += 1
            continue
        counts[chain.status.value] += 1
    if unresolved:
        counts["unresolved"] = unresolved
    return counts


def _batch_summary_dump(batch: ChainBatch) -> dict:
    member_chains = _resolve_batch_member_chains(batch)
    aggregate_status = _compute_batch_aggregate_status(member_chains)
    return {
        **batch.model_dump(),
        "aggregate_status": aggregate_status.value,
        "chain_statuses": {
            chain_id: (chain.status.value if chain is not None else None)
            for chain_id, chain in member_chains.items()
        },
        "status_counts": _batch_status_counts(member_chains),
    }


@app.post("/batches")
@app.post("/batches/propose")
async def propose_batch_endpoint(req: ChainBatchProposeRequest) -> dict:
    aggregate_budget = ChainBudget(
        max_requests=req.max_requests, max_duration_seconds=req.max_duration_seconds
    )
    try:
        batch = propose_batch(req.chain_ids, aggregate_budget, store)
    except BatchApprovalError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return _batch_summary_dump(batch)


@app.post("/batches/{batch_id}/approve")
async def approve_proposed_batch_endpoint(batch_id: str) -> dict:
    try:
        batch = approve_proposed_batch(batch_id, store)
    except BatchApprovalError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    for chain_id in batch.chain_ids:
        chain = store.get_chain(chain_id)
        if chain is not None:
            await manager.broadcast(
                {"type": "chain_status", "chain_id": chain.id, "status": chain.status.value}
            )

    return _batch_summary_dump(batch)


@app.post("/batches/{batch_id}/deny")
async def deny_proposed_batch_endpoint(batch_id: str, req: ChainDenyRequest) -> dict:
    try:
        batch = deny_proposed_batch(batch_id, req.reason, store)
    except BatchApprovalError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    for chain_id in batch.chain_ids:
        chain = store.get_chain(chain_id)
        if chain is not None:
            await manager.broadcast(
                {"type": "chain_status", "chain_id": chain.id, "status": chain.status.value}
            )

    return _batch_summary_dump(batch)


@app.get("/batches/{batch_id}")
async def get_batch_endpoint(batch_id: str) -> dict:
    batch = store.get_chain_batch(batch_id)
    if batch is None:
        raise HTTPException(status_code=404, detail=f"ChainBatch non trovato: {batch_id!r}")

    return _batch_summary_dump(batch)


@app.get("/batches")
async def list_batches_endpoint() -> dict:
    batches = store.list_chain_batches()
    return {"batches": [_batch_summary_dump(batch) for batch in batches]}


@app.post("/batches/{batch_id}/stop")
async def stop_batch_endpoint(batch_id: str) -> dict:
    batch = store.get_chain_batch(batch_id)
    if batch is None:
        raise HTTPException(status_code=404, detail=f"ChainBatch non trovato: {batch_id!r}")

    stopped: dict[str, bool] = {}
    for chain_id in batch.chain_ids:
        stopped[chain_id] = await asyncio.to_thread(kill_switch.request_stop, chain_id)

    return {
        "batch_id": batch_id,
        "stopped": stopped,
        "any_stopped": any(stopped.values()),
    }


@app.get("/fast-captures")
async def list_fast_captures_endpoint(analyzed_limit: int = 50) -> dict:
    analyzed_limit = max(1, min(analyzed_limit, 200))

    currently = fast_capture_agent.get_currently_analyzing()
    analyzing_id = currently["capture_id"] if currently else None

    pending = [c for c in store.list_pending_captures() if c.id != analyzing_id]
    analyzed = store.list_analyzed_captures(limit=analyzed_limit)

    return {
        "pending": [c.model_dump() for c in pending],
        "analyzing": currently,
        "analyzed": [c.model_dump() for c in analyzed],
    }


@app.get("/techniques")
async def list_techniques_endpoint(
    capability_type: str | None = None,
    include_inactive: bool = False,
) -> dict:
    cap_type = _parse_capability_type(capability_type) if capability_type is not None else None
    techniques = technique_library.list_techniques(
        cap_type, include_inactive=include_inactive
    )
    return {
        "techniques": [t.model_dump() for t in sorted(techniques, key=lambda t: t.id)],
        "count": len(techniques),
        "include_inactive": include_inactive,
    }


@app.get("/techniques/coverage-audit")
async def technique_coverage_audit_endpoint() -> dict:
    return json.loads(technique_coverage_audit.run_audit_as_json())


@app.get("/techniques/health")
async def technique_health_endpoint() -> dict:

    from . import technique_health

    return technique_health.health_report()


def _technique_stats_payload(technique_id: str) -> dict:
    stats = store.get_technique_stats(technique_id)
    if stats is None:
        return {"technique_id": technique_id, "successes": 0, "failures": 0, "total": 0, "success_rate": None}
    return {
        "technique_id": stats.technique_id,
        "successes": stats.successes,
        "failures": stats.failures,
        "total": stats.total,
        "success_rate": stats.success_rate,
    }


@app.get("/techniques/{technique_id}")
async def get_technique_endpoint(technique_id: str) -> dict:
    technique = technique_library.get_technique(technique_id)
    if technique is None:
        raise HTTPException(status_code=404, detail=f"Technique '{technique_id}' non trovata")
    return {
        "technique": technique.model_dump(),
        "yaml_source": technique_library.technique_to_yaml_source(technique),
        "stats": _technique_stats_payload(technique_id),
    }


@app.get("/techniques/{technique_id}/stats")
async def get_technique_stats_endpoint(technique_id: str) -> dict:
    technique = technique_library.get_technique(technique_id)
    if technique is None:
        raise HTTPException(status_code=404, detail=f"Technique '{technique_id}' non trovata")
    return {"stats": _technique_stats_payload(technique_id)}



@app.get("/technique-drafts")
async def list_technique_drafts_endpoint(status: str | None = None) -> dict:
    if status is None:
        drafts = list_proposed_drafts()
    else:
        try:
            parsed_status = TechniqueDraftStatus(status)
        except ValueError:
            allowed = ", ".join(s.value for s in TechniqueDraftStatus)
            raise HTTPException(
                status_code=400,
                detail=f"status non valido: '{status}'. Valori ammessi: {allowed}",
            )
        drafts = store.list_technique_drafts(status=parsed_status)
    return {"technique_drafts": [d.model_dump() for d in drafts]}


@app.get("/technique-drafts/{draft_id}")
async def get_technique_draft_endpoint(draft_id: str) -> dict:
    draft = store.get_technique_draft(draft_id)
    if draft is None:
        raise HTTPException(status_code=404, detail=f"TechniqueDraft '{draft_id}' non trovato")
    return draft.model_dump()


@app.post("/technique-drafts/{draft_id}/accept")
async def accept_technique_draft_endpoint(draft_id: str) -> dict:
    try:
        draft = await asyncio.to_thread(accept_technique_draft, draft_id)
    except TechniqueDraftReviewError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await manager.broadcast(
        {"type": "technique_draft_updated", "technique_draft": draft.model_dump()}
    )
    return draft.model_dump()


@app.post("/technique-drafts/{draft_id}/reject")
async def reject_technique_draft_endpoint(
    draft_id: str, req: TechniqueDraftRejectRequest | None = None
) -> dict:
    
    reason = req.reason if req else ""
    try:
        draft = await asyncio.to_thread(reject_technique_draft, draft_id, reason)
    except TechniqueDraftReviewError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await manager.broadcast(
        {"type": "technique_draft_updated", "technique_draft": draft.model_dump()}
    )
    return draft.model_dump()





@app.get("/sitemap")
async def get_sitemap() -> dict:
    return {"hosts": store.sitemap_tree()}



class DigestRunRequest(BaseModel):
    window_start: float | None = None
    window_end: float | None = None


@app.get("/digest/latest")
async def get_latest_digest_endpoint() -> dict:
    result = await asyncio.to_thread(get_latest_digest)
    if result is None:
        raise HTTPException(status_code=404, detail="nessun digest ancora generato")
    return result


@app.get("/digest/history")
async def list_digest_history_endpoint(limit: int = 30) -> dict:
    history = await asyncio.to_thread(list_digest_history, None, limit)
    return {"history": history}


@app.get("/digest/history/{digest_id}")
async def get_digest_history_item_endpoint(digest_id: str) -> dict:
    result = await asyncio.to_thread(get_digest_by_id, digest_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"digest '{digest_id}' non trovato")
    return result


@app.get("/events")
async def list_events_endpoint(
    hunt_id: str | None = None,
    chain_id: str | None = None,
    type_prefix: str | None = None,
    role: str | None = None,
    since_ts: float | None = None,
    until_ts: float | None = None,
    limit: int = 500,
    offset: int = 0,
) -> dict:
    
    limit = max(1, min(limit, 2000))
    offset = max(0, offset)
    entries = await asyncio.to_thread(
        event_log.list_events,
        hunt_id=hunt_id, chain_id=chain_id, type_prefix=type_prefix,
        role=role, since_ts=since_ts, until_ts=until_ts, limit=limit,
        offset=offset,
    )
    return {"events": entries, "limit": limit, "offset": offset}


@app.get("/hunts/{hunt_id}/events")
async def list_hunt_events_endpoint(
    hunt_id: str,
    type_prefix: str | None = None,
    since_ts: float | None = None,
    until_ts: float | None = None,
    limit: int = 500,
    offset: int = 0,
) -> dict:
    
    limit = max(1, min(limit, 2000))
    offset = max(0, offset)
    entries = await asyncio.to_thread(
        event_log.list_events,
        hunt_id=hunt_id, type_prefix=type_prefix, since_ts=since_ts, until_ts=until_ts,
        limit=limit, offset=offset,
    )
    return {"hunt_id": hunt_id, "events": entries, "limit": limit, "offset": offset}


@app.post("/digest/run")
async def run_digest_now(req: DigestRunRequest | None = None) -> dict:
    body = req or DigestRunRequest()
    try:
        result = await asyncio.to_thread(run_digest_job, body.window_start, body.window_end)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await manager.broadcast(
        {
            "type": "digest_ready",
            "digest_id": result.get("digest_id"),
            "json_path": result.get("json_path"),
            "md_path": result.get("md_path"),
        }
    )
    return result


_HEALTH_CHECK_PROFILE_FIELDS: tuple[tuple[str, str], ...] = (
    ("tools", "llm_tools_model"),
    ("analysis", "llm_analysis_model"),
    ("js_analysis", "llm_js_analysis_model"),
    ("ops_analysis", "llm_ops_analysis_model"),
    ("hunt", "llm_hunt_model"),
    ("payload", "llm_payload_model"),
    ("micro_judge", "llm_micro_judge_model"),
)


async def _fetch_ollama_models(client: httpx.AsyncClient, base_url: str) -> tuple[set[str] | None, str | None]:
    url = base_url.rstrip("/") + "/models"
    try:
        resp = await client.get(url, timeout=settings.health_check_timeout_seconds)
    except httpx.ConnectError as e:
        return None, f"connection refused: impossibile raggiungere {base_url} ({e})"
    except httpx.TimeoutException:
        return None, (
            f"timeout dopo {settings.health_check_timeout_seconds}s: {base_url} non ha "
            "risposto (provider lento, bloccato, o non in ascolto su quella porta)"
        )
    except httpx.RequestError as e:
        return None, f"errore di connessione verso {base_url}: {e}"

    if resp.status_code != 200:
        return None, f"{base_url} ha risposto con status HTTP {resp.status_code}"
    try:
        data = resp.json()
    except ValueError:
        return None, f"risposta non valida (JSON malformato) da {base_url}"

    model_ids: set[str] = set()
    for container_key in ("data", "models"):
        for m in data.get(container_key, []) if isinstance(data.get(container_key), list) else []:
            if isinstance(m, dict):
                mid = m.get("id") or m.get("name") or m.get("model")
                if mid:
                    model_ids.add(str(mid))
    # Alcuni provider (es. llama.cpp) espongono la lista direttamente.
    if isinstance(data, list):
        for m in data:
            if isinstance(m, dict):
                mid = m.get("id") or m.get("name") or m.get("model")
                if mid:
                    model_ids.add(str(mid))
            elif isinstance(m, str):
                model_ids.add(m)
    return model_ids, None


async def _check_llm_profiles() -> dict[str, dict]:
    profiles = {
        name: (settings.llm_base_url, getattr(settings, field))
        for name, field in _HEALTH_CHECK_PROFILE_FIELDS
    }

    unique_base_urls = sorted({base_url for base_url, _ in profiles.values()})
    async with httpx.AsyncClient() as client:
        fetched = await asyncio.gather(
            *[_fetch_ollama_models(client, base_url) for base_url in unique_base_urls]
        )
    by_base_url = dict(zip(unique_base_urls, fetched))

    result: dict[str, dict] = {}
    for name, (base_url, model) in profiles.items():
        model_ids, fetch_error = by_base_url[base_url]
        if fetch_error is not None:
            result[name] = {
                "model": model,
                "base_url": base_url,
                "reachable": False,
                "error": fetch_error,
            }
            continue
        if model not in model_ids:
            result[name] = {
                "model": model,
                "base_url": base_url,
                "reachable": False,
                "error": (
                    f"model not found: '{model}' non risulta disponibile sul provider "
                    f"configurato (LLM_PROVIDER={settings.llm_provider}) all'indirizzo "
                    f"{base_url} (controlla modello/provider)"
                ),
            }
            continue
        result[name] = {"model": model, "base_url": base_url, "reachable": True, "error": None}

    return result


async def _validate_llm_startup() -> None:
    '''Validazione fail-fast all'avvio: provider valido e modelli presenti.'''
    from .config import settings

    provider = str(getattr(settings, "llm_provider", "ollama")).strip().lower()
    if provider in ("llama", "llamacpp", "llama.cpp", "llama-cpp"):
        provider = "llamacpp"

    # Profili da validare (ruolo -> (modello, base_url, api_key))
    profiles: list[tuple[str, str, str, str]] = []
    base = settings.llm_base_url
    key = settings.llm_api_key
    for role, field in (
        ("tools", "llm_tools_model"),
        ("analysis", "llm_analysis_model"),
        ("js_analysis", "llm_js_analysis_model"),
        ("ops_analysis", "llm_ops_analysis_model"),
        ("hunt", "llm_hunt_model"),
        ("payload", "llm_payload_model"),
        ("curation", "llm_curation_model"),
        ("fast_capture", "llm_fast_capture_model"),
        ("verdict", "llm_verdict_model"),
        ("micro_judge", "llm_micro_judge_model"),
    ):
        profiles.append((role, getattr(settings, field), base, key))

    try:
        from .escalation import is_enabled as _esc_enabled
    except Exception:
        _esc_enabled = lambda: False
    if _esc_enabled():
        profiles.append((
            "escalation",
            settings.escalation_model,
            settings.escalation_base_url or settings.llm_base_url,
            settings.escalation_api_key or settings.llm_api_key,
        ))

    # Raggruppa per base_url per non ripetere le chiamate.
    by_url: dict[str, list[tuple[str, str]]] = {}
    for role, model, url, _ in profiles:
        by_url.setdefault(url, []).append((role, model))

    errors: list[str] = []
    url_to_key: dict[str, str] = {}
    for _role, _model, url, k in profiles:
        url_to_key[url] = k
    async with httpx.AsyncClient() as client:
        for url, items in by_url.items():
            k = url_to_key.get(url, settings.llm_api_key)
            try:
                resp = await client.get(
                    url.rstrip("/") + "/models",
                    headers={"Authorization": f"Bearer {k}"},
                    timeout=settings.health_check_timeout_seconds,
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{url}: irraggiungibile ({exc})")
                continue
            if resp.status_code != 200:
                errors.append(f"{url}: HTTP {resp.status_code}")
                continue
            try:
                data = resp.json()
            except ValueError:
                errors.append(f"{url}: risposta non JSON")
                continue
            ids: set[str] = set()
            for container_key in ("data", "models"):
                for m in (data.get(container_key) if isinstance(data.get(container_key), list) else []):
                    if isinstance(m, dict):
                        mid = m.get("id") or m.get("name") or m.get("model")
                        if mid:
                            ids.add(str(mid))
                    elif isinstance(m, str):
                        ids.add(m)
            if isinstance(data, list):
                for m in data:
                    if isinstance(m, dict):
                        mid = m.get("id") or m.get("name") or m.get("model")
                        if mid:
                            ids.add(str(mid))
                    elif isinstance(m, str):
                        ids.add(m)
            for role, model in items:
                if model not in ids:
                    errors.append(
                        f"ruolo '{role}': modello '{model}' non presente su {url} "
                        f"(provider={provider}). Modelli disponibili: "
                        f"{sorted(x for x in ids if x)}"
                    )

    if errors:
        raise RuntimeError(
            "Avvio fallito: provider LLM non pronto o modelli mancanti.\n"
            + "\n".join(f"  - {e}" for e in errors)
            + "\nImposta LLM_PROVIDER / LLM_BASE_URL / LLM_API_KEY e i modelli "
            "(LLM_*_MODEL, HUNT_MODEL, CURATION_MODEL, FAST_CAPTURE_MODEL) "
            "coerenti con il provider selezionato."
        )


@app.get("/health")
async def health() -> dict:
    profiles = await _check_llm_profiles()
    failing_profiles = [name for name, p in profiles.items() if not p["reachable"]]
    return {
        "status": "ok" if not failing_profiles else "degraded",
        "profiles": profiles,
        "failing_profiles": failing_profiles,
        "model": settings.llm_tools_model,
        "tools_model": settings.llm_tools_model,
        "analysis_model": settings.llm_analysis_model,
        "js_analysis_model": settings.llm_js_analysis_model,
        "hunt_model": settings.llm_hunt_model,
        "base_url": settings.llm_base_url,
    }


class TechniquesPathRequest(BaseModel):
    path: str


@app.get("/techniques/path")
async def get_techniques_path() -> dict:
    from .technique_library import current_techniques_path, last_load_report

    p = current_techniques_path()
    report = last_load_report()
    return {
        "path": str(p),
        "exists": p.is_file(),
        "report": report.model_dump() if hasattr(report, "model_dump") else report.__dict__,
    }


@app.post("/techniques/path")
async def set_techniques_path(req: TechniquesPathRequest) -> dict:
    from .technique_library import (
        set_techniques_path as _set_path,
        current_techniques_path,
    )

    try:
        report = await asyncio.to_thread(_set_path, req.path)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(exc))
    return {
        "path": str(current_techniques_path()),
        "report": report.model_dump() if hasattr(report, "model_dump") else report.__dict__,
    }


@app.post("/techniques/reload")
async def reload_techniques_endpoint() -> dict:
    from .technique_library import reload_techniques, current_techniques_path

    report = await asyncio.to_thread(reload_techniques, None)
    return {
        "path": str(current_techniques_path()),
        "report": report.model_dump() if hasattr(report, "model_dump") else report.__dict__,
    }


class PipelineRunRequest(BaseModel):
    name: str
    target: Optional[str] = None
    hunt_id: Optional[str] = None
    dry_run: bool = False
    wait: bool = False


class PipelineSaveRequest(BaseModel):
    yaml_text: str


_PIPELINE_TASKS: set[asyncio.Task] = set()


def _pipeline_event_broadcaster(loop: asyncio.AbstractEventLoop):
    """Callback thread-safe: gli eventi pipeline possono arrivare da worker."""

    def _on_event(ev: dict) -> None:
        try:
            asyncio.run_coroutine_threadsafe(manager.broadcast(ev), loop)
        except Exception:  # noqa: BLE001
            pass

    return _on_event


def _track_pipeline_task(task: asyncio.Task) -> None:
    _PIPELINE_TASKS.add(task)

    def _done(t: asyncio.Task) -> None:
        _PIPELINE_TASKS.discard(t)
        try:
            t.result()
        except asyncio.CancelledError:
            pass
        except Exception:  # noqa: BLE001
            logger.exception("pipeline: task in background fallito")

    task.add_done_callback(_done)


@app.get("/pipelines")
async def list_pipelines_endpoint() -> dict:
    from .pipelines import list_pipelines

    return {"pipelines": await asyncio.to_thread(list_pipelines)}


@app.get("/pipelines/{name}")
async def get_pipeline_endpoint(name: str) -> dict:
    from .pipelines import get_pipeline

    p = await asyncio.to_thread(get_pipeline, name)
    if p is None:
        raise HTTPException(status_code=404, detail=f"pipeline '{name}' non trovata")
    return p.model_dump(by_alias=True)


@app.get("/pipelines/{name}/raw")
async def get_pipeline_raw_endpoint(name: str) -> dict:
    from .pipelines import get_pipeline_path

    p = await asyncio.to_thread(get_pipeline_path, name)
    if p is None:
        raise HTTPException(status_code=404, detail=f"pipeline '{name}' non trovata")
    return {
        "name": name,
        "text": await asyncio.to_thread(p.read_text, encoding="utf-8"),
        "path": str(p),
    }


@app.post("/pipelines")
async def save_pipeline_endpoint(req: PipelineSaveRequest) -> dict:
    from .pipelines import Pipeline, save_pipeline

    try:
        raw = yaml.safe_load(req.yaml_text) or {}
        pipeline = Pipeline(**raw)
        path = await asyncio.to_thread(save_pipeline, pipeline)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"YAML non valido: {exc}")
    return {"name": pipeline.name, "path": str(path)}


@app.delete("/pipelines/{name}")
async def delete_pipeline_endpoint(name: str) -> dict:
    from .pipelines import delete_pipeline

    if not await asyncio.to_thread(delete_pipeline, name):
        raise HTTPException(status_code=404, detail=f"pipeline '{name}' non trovata")
    return {"deleted": name}


@app.post("/pipelines/approve/{run_id}/{step_id}")
async def approve_pipeline_step_endpoint(run_id: str, step_id: str) -> dict:
    from .pipelines import approve_pipeline_step

    ok = await asyncio.to_thread(approve_pipeline_step, run_id, step_id)
    if not ok:
        raise HTTPException(status_code=404, detail="nessuna approvazione in attesa per questo step")
    return {"approved": True, "run_id": run_id, "step_id": step_id}


@app.post("/pipelines/run")
async def run_pipeline_endpoint(req: PipelineRunRequest) -> dict:
    from .pipelines import PipelineBusyError, PipelineRunner, get_pipeline

    pipeline = await asyncio.to_thread(get_pipeline, req.name)
    if pipeline is None:
        raise HTTPException(status_code=404, detail=f"pipeline non trovata: {req.name}")

    loop = asyncio.get_running_loop()
    runner = PipelineRunner(
        pipeline,
        target=req.target or "",
        hunt_id=req.hunt_id,
        dry_run=req.dry_run,
        on_event=_pipeline_event_broadcaster(loop),
        run_id=uuid.uuid4().hex[:12],
    )
    acquired = await asyncio.to_thread(
        runner.try_acquire_slot,
        float(getattr(settings, "pipeline_run_queue_timeout_seconds", 0.0) or 0.0),
    )
    if not acquired:
        runner.fail_pending("troppe pipeline in esecuzione, riprova più tardi")
        raise HTTPException(
            status_code=429,
            detail="troppe pipeline in esecuzione, riprova più tardi",
        )

    if req.wait:
        try:
            ctx = await runner.run()
        except PipelineBusyError as exc:
            raise HTTPException(status_code=429, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=500, detail=str(exc))
        return ctx.to_dict()

    _track_pipeline_task(asyncio.create_task(runner.run()))
    return {
        "run_id": runner.ctx.run_id,
        "name": pipeline.name,
        "status": "running",
    }


@app.get("/pipeline-runs")
async def list_pipeline_runs_endpoint(limit: int = 50) -> dict:
    from .pipelines import list_pipeline_runs

    return {"runs": await asyncio.to_thread(list_pipeline_runs, limit)}


@app.get("/pipeline-runs/{run_id}")
async def get_pipeline_run_endpoint(run_id: str) -> dict:
    from .pipelines import get_pipeline_run

    run = await asyncio.to_thread(get_pipeline_run, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail=f"run '{run_id}' non trovata")
    return run


@app.post("/pipeline-runs/{run_id}/cancel")
async def cancel_pipeline_run_endpoint(run_id: str) -> dict:
    from .pipelines import request_cancel_pipeline_run

    cancelled = await asyncio.to_thread(request_cancel_pipeline_run, run_id)
    if not cancelled:
        raise HTTPException(status_code=409, detail="run non attiva o già conclusa")
    return {"cancelled": True, "run_id": run_id}


@app.get("/pipeline-approvals")
async def list_pipeline_approvals_endpoint() -> dict:
    from .pipelines import list_pipeline_approvals

    return {"approvals": await asyncio.to_thread(list_pipeline_approvals)}


@app.post("/pipeline-approvals/{run_id}/{step_id}/approve")
async def approve_pipeline_approval_endpoint(run_id: str, step_id: str) -> dict:
    from .pipelines import approve_pipeline_step

    ok = await asyncio.to_thread(approve_pipeline_step, run_id, step_id)
    if not ok:
        raise HTTPException(status_code=404, detail="nessuna approvazione in attesa per questo step")
    return {"approved": True, "run_id": run_id, "step_id": step_id}


@app.post("/pipeline-approvals/{run_id}/{step_id}/deny")
async def deny_pipeline_approval_endpoint(run_id: str, step_id: str) -> dict:
    from .pipelines import deny_pipeline_step

    ok = await asyncio.to_thread(deny_pipeline_step, run_id, step_id)
    if not ok:
        raise HTTPException(status_code=404, detail="nessuna approvazione in attesa per questo step")
    return {"denied": True, "run_id": run_id, "step_id": step_id}


async def _handle_pipelines_list_command(message: str) -> dict:
    store.add_hunt_console_message(ChatMessage(role="user", content=message))
    try:
        from .pipelines import list_pipelines

        pls = list_pipelines()
        if not pls:
            reply = "Nessuna pipeline in /pipelines. Creane una con /create-pipeline o aggiungi un file YAML."
        else:
            lines = [f"- {p['name']} ({p.get('trigger','on_demand')}, {p.get('steps',0)} step): {p.get('description','')}" for p in pls]
            reply = "Pipeline disponibili:\n" + "\n".join(lines)
    except Exception as e:  # noqa: BLE001
        reply = f"Errore: {e}"
    store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
    await manager.broadcast({"type": "hunt_console_update"})
    return {"reply": reply}


async def _handle_pipeline_create_command(message: str) -> dict:
    store.add_hunt_console_message(ChatMessage(role="user", content=message))
    reply = (
        "Apri la tab 'Pipeline' nella TUI per creare una nuova pipeline.\n"
        "Puoi anche creare un file YAML manualmente in /pipelines/ — verrà "
        "rilevato al refresh. Schema: docs/PIPELINES.md."
    )
    store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
    await manager.broadcast({"type": "hunt_console_update"})
    return {"reply": reply}


async def _handle_pipeline_run_command(message: str, name: str, target: str | None) -> dict:
    store.add_hunt_console_message(ChatMessage(role="user", content=message))
    try:
        from .pipelines import run_pipeline

        loop = asyncio.get_running_loop()
        ctx = await run_pipeline(
            name,
            target=(target or "").strip(),
            dry_run=False,
            on_event=_pipeline_event_broadcaster(loop),
        )
        status = ctx.step_status
        done = sum(1 for v in status.values() if v == "done")
        errors = sum(1 for v in status.values() if v == "error")
        reply = (
            f"Pipeline '{name}' {ctx.status} (run {ctx.run_id}): "
            f"{done}/{len(status)} step done, {errors} errori.\n"
            f"Stati: {status}"
        )
    except Exception as e:  # noqa: BLE001
        reply = f"Errore esecuzione pipeline '{name}': {e}"
    store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
    await manager.broadcast({"type": "hunt_console_update"})
    return {"reply": reply}


async def _handle_pipeline_set_command(message: str, name: str, hunt_id: str | None) -> dict:
    store.add_hunt_console_message(ChatMessage(role="user", content=message))
    try:
        from .pipelines import get_pipeline

        pl = get_pipeline(name)
        if pl is None:
            raise FileNotFoundError(f"pipeline '{name}' non trovata")
        if hunt_id:
            hunt = store.get_hunt(hunt_id)
            if hunt is None:
                raise ValueError(f"hunt '{hunt_id}' non trovata")
            store.set_kv(f"hunt.{hunt_id}.pipeline", name)
            reply = f"Pipeline '{name}' associata alla hunt {hunt_id}."
        else:
            reply = (
                f"Pipeline '{name}' trovata. Per associarla a una hunt usa "
                f"/set-pipeline {name} <hunt_id>."
            )
    except Exception as e:  # noqa: BLE001
        reply = f"Errore: {e}"
    store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
    await manager.broadcast({"type": "hunt_console_update"})
    return {"reply": reply}


async def _handle_set_mcp_command(message: str, filename: str) -> dict:
    store.add_hunt_console_message(ChatMessage(role="user", content=message))
    try:
        from .mcp_loader import load_mcp, _mcp_dir

        path = _mcp_dir() / filename
        report = load_mcp(path)
        reply = f"MCP caricato: '{report['name']}' ({report['tools']} tool) da {report['path']}."
    except Exception as e:  # noqa: BLE001
        reply = f"Errore caricamento MCP '{filename}': {e}"
    store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
    await manager.broadcast({"type": "hunt_console_update"})
    return {"reply": reply}


async def _handle_mcp_list_command(message: str) -> dict:
    store.add_hunt_console_message(ChatMessage(role="user", content=message))
    try:
        from .mcp_loader import list_mcp_files, current_mcp

        files = list_mcp_files()
        cur = current_mcp()
        lines = [f"- {f}" + ("  <-- attivo" if cur["path"] and f in cur["path"] else "") for f in files]
        reply = "File MCP in /mcp:\n" + ("\n".join(lines) if lines else "(nessuno)")
        if cur["name"]:
            reply += f"\n\nAttivo: {cur['name']} ({len(cur['tools'])} tool)"
    except Exception as e:  # noqa: BLE001
        reply = f"Errore: {e}"
    store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
    await manager.broadcast({"type": "hunt_console_update"})
    return {"reply": reply}


@app.get("/mcp")
async def list_mcp_endpoint() -> dict:
    from .mcp_loader import list_mcp_files, current_mcp
    return {"files": list_mcp_files(), "current": current_mcp()}


@app.post("/mcp/set")
async def set_mcp_endpoint(req: dict) -> dict:
    from .mcp_loader import load_mcp, _mcp_dir
    filename = req.get("filename")
    if not filename:
        raise HTTPException(status_code=400, detail="filename mancante")
    try:
        report = await asyncio.to_thread(load_mcp, _mcp_dir() / filename)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(exc))
    return report


@app.post("/mass-analyze", status_code=201)
async def mass_analyze_start(req: dict) -> dict:
    directory = req.get("directory")
    if not directory:
        raise HTTPException(status_code=400, detail="directory mancante")
    recursive = bool(req.get("recursive", False))
    file_types = req.get("file_types")
    hunt_id = req.get("hunt_id")
    try:
        run = await mass_analysis.MassAnalysisOrchestrator.start(
            directory=directory, recursive=recursive, file_types=file_types, hunt_id=hunt_id
        )
    except RuntimeError as e:
        msg = str(e)
        if "nessun file" in msg or "directory inesistente" in msg:
            raise HTTPException(status_code=400, detail=msg)
        if "già in esecuzione" in msg or "un'altra" in msg:
            raise HTTPException(status_code=409, detail=msg)
        raise HTTPException(status_code=409, detail=msg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    return run.model_dump()


@app.get("/mass-analysis/{run_id}")
async def mass_analyze_status(run_id: str) -> dict:
    try:
        run = await mass_analysis.MassAnalysisOrchestrator.get_status(run_id)
    except mass_analysis.MassAnalysisNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return run.model_dump()


@app.post("/mass-analysis/{run_id}/stop")
async def mass_analyze_stop(run_id: str) -> dict:
    try:
        run = await mass_analysis.MassAnalysisOrchestrator.stop(run_id)
    except mass_analysis.MassAnalysisNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return run.model_dump()


@app.post("/mass-analysis/{run_id}/continue")
async def mass_analyze_continue(run_id: str) -> dict:
    try:
        run = await mass_analysis.MassAnalysisOrchestrator.continue_run(run_id)
    except mass_analysis.MassAnalysisNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except mass_analysis.MassAnalysisStateError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except RuntimeError as e:
        msg = str(e)
        if "non ripristinabile" in msg or "esecuzione" in msg or "un'alterra" in msg:
            raise HTTPException(status_code=409, detail=msg)
        raise HTTPException(status_code=400, detail=msg)
    return run.model_dump()


@app.get("/mass-analysis/{run_id}/report")
async def mass_analyze_report(run_id: str) -> dict:
    try:
        run = await mass_analysis.MassAnalysisOrchestrator.get_status(run_id)
    except mass_analysis.MassAnalysisNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return {"run_id": run.id, "report": run.final_report, "partial": run.final_report_partial, "generated_at": run.final_report_generated_at}


@app.post("/mass-analysis/{run_id}/report")
async def mass_analyze_report_generate(run_id: str, partial: bool | None = None) -> dict:
    try:
        report = await mass_analysis.MassAnalysisOrchestrator.generate_final_report(run_id, partial)
        run = await mass_analysis.MassAnalysisOrchestrator.get_status(run_id)
    except mass_analysis.MassAnalysisNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=str(e))
    return {"run_id": run.id, "report": report, "partial": run.final_report_partial, "generated_at": run.final_report_generated_at}


@app.get("/mass-analysis")
async def mass_analyze_list(status: str | None = None, limit: int = 50) -> dict:
    st = None
    if status:
        try:
            from .models import MassAnalysisStatus
            st = MassAnalysisStatus(status)
        except Exception:
            st = status
    runs = store.list_mass_analysis_runs(status=st, limit=limit)
    return {"runs": [r.model_dump() for r in runs]}


async def _handle_mass_analyze_path_command(message: str, path: str) -> dict:
    store.add_hunt_console_message(ChatMessage(role="user", content=message))
    raw = path.strip()
    recursive = False
    for flag in ("--recursive", "-r", "--recursive=true"):
        if raw.endswith(flag):
            raw = raw[: -len(flag)].strip()
            recursive = True
    if "--recursive" in raw:
        parts = raw.split()
        if "--recursive" in parts:
            parts = [p for p in parts if p != "--recursive"]
            raw = " ".join(parts)
            recursive = True
    try:
        run = await mass_analysis.MassAnalysisOrchestrator.start(directory=raw, recursive=recursive)
        try:
            from .events import emit_event as _emit

            _emit(
                {
                    "type": "mass_analysis_started",
                    "run_id": run.id,
                    "total_files": run.total_files,
                    "recursive": recursive,
                }
            )
        except Exception:  # noqa: BLE001
            pass
        logger.info("mass analysis avviata: %s total_files=%s recursive=%s", run.id, run.total_files, recursive)
        reply = f"Mass analysis avviata: {run.id} ({run.total_files} file, recursive={recursive})."
    except Exception as e:
        reply = f"Errore mass analysis: {e}"
    store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
    await manager.broadcast({"type": "hunt_console_update"})
    return {"reply": reply}


async def _handle_mass_analyze_stop_command(message: str, run_id: str) -> dict:
    store.add_hunt_console_message(ChatMessage(role="user", content=message))
    try:
        run = await mass_analysis.MassAnalysisOrchestrator.stop(run_id)
        reply = f"Mass analysis {run.id} fermata."
    except Exception as e:
        reply = f"Errore: {e}"
    store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
    await manager.broadcast({"type": "hunt_console_update"})
    return {"reply": reply}


async def _handle_mass_analyze_continue_command(message: str, run_id: str) -> dict:
    store.add_hunt_console_message(ChatMessage(role="user", content=message))
    try:
        run = await mass_analysis.MassAnalysisOrchestrator.continue_run(run_id)
        reply = f"Mass analysis {run.id} ripresa."
    except Exception as e:
        reply = f"Errore: {e}"
    store.add_hunt_console_message(ChatMessage(role="assistant", content=reply))
    await manager.broadcast({"type": "hunt_console_update"})
    return {"reply": reply}
