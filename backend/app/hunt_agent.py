

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from typing import Callable, Optional

from openai import APITimeoutError

from . import planner, sitemap
from .agent import _fit_messages_to_context
from .authorization import (
    dispatch_tool_call,
    mark_operator_approved_dispatch,
    request_cancel,
    reset_operator_approved_dispatch,
)
from .config import settings
from .events import emit_event
from .hunt_context import reset_current_hunt_id, set_current_hunt_id
from .hunt_scheduler import llm_turn_slot
from .micro_judge import dump_signals_pass, ranking_candidati_rank, sintesi_checkpoint_digest, triage_recon_batch_digest
from .llm_client import (
    LLMContextOverflowError,
    _estimate_prompt_tokens,
    llm_client_hunt,
    llm_hunt_telemetry_scope,
    hunt_llm_call_counts,
)
from .models import (
    AnalysisSignal,
    CapabilityNode,
    CapabilityEdge,
    Chain,
    ChainStatus,
    CapabilityStatus,
    CapabilityType,
    ChatMessage,
    CoverageScore,
    HuntCheckpoint,
    HuntRun,
    HuntStatus,
    Operation,
    OperationStatus,
    TestBatchCandidate,
    TestBatchCandidateStatus,
)
from .store import canonical_target, store
from .tools.registry import (
    RECON_BATCH_ALLOWED_TOOLS,
    TEST_BATCH_ALLOWED_CATEGORIES,
    TOOLS_BY_NAME,
    openai_tool_schemas,
)

logger = logging.getLogger(__name__)


# sua copia stantia di HuntRun riportava perfino lo status ad AWAITING_*).
_hunt_generation_lock = threading.Lock()
_hunt_generations: dict[str, int] = {}


def _bump_hunt_generation(hunt_id: str) -> int:
    with _hunt_generation_lock:
        generation = _hunt_generations.get(hunt_id, 0) + 1
        _hunt_generations[hunt_id] = generation
        return generation


def _hunt_generation_is_stale(hunt_id: str, generation: int) -> bool:
    with _hunt_generation_lock:
        return _hunt_generations.get(hunt_id, 0) != generation


def _stopped_result(hunt: HuntRun) -> dict:
    return {"status": "stopped", "hunt_id": hunt.id}


def _sync_hunt_stop_state(hunt: HuntRun) -> bool:
    fresh = store.get_hunt(hunt.id)
    if fresh is None or fresh.status != HuntStatus.STOPPED:
        return False
    hunt.status = HuntStatus.STOPPED
    hunt.pending_operation_ids = []
    hunt.pending_batch = None
    hunt.pending_test_batch = None
    hunt.pending_access_matrix = None
    return True

_HUNT_TOOL_CATEGORIES = {"meta", "light", "recon", "offensive", "analysis"}

_HUNT_EXCLUDED_TOOLS = frozenset(
    {"analyze_http_dump", "analyze_js_library", "update_capability_node"}
)


def _hunt_tools_schema(categories: set[str]) -> list[dict]:
    excluded = set(_HUNT_EXCLUDED_TOOLS)
    if getattr(settings, "deterministic_proposals_enabled", False):
        excluded |= {"propose_test_batch", "propose_access_matrix"}
    return [
        s
        for s in openai_tool_schemas(categories=categories)
        if s.get("function", {}).get("name") not in excluded
    ]


# schema per livelli (PROMPT 3: la lista resta la superficie completa
# warning + evento di telemetria, cosi' l'operatore vede QUALE schema sta
_HUNT_TOOL_CATEGORY_FALLBACKS = [
    frozenset({"meta", "light", "recon", "offensive", "analysis"}),
    frozenset({"meta", "light", "recon", "analysis"}),
    frozenset({"meta", "light", "recon"}),
]

# config.py): "Reasoning: low" e' la direttiva nativa del formato Harmony
# ruolo "tools" su ToolAce-2-8b) non e' un modello reasoning e NON deve
# reasoning e' solo rumore in testa al system prompt.
HUNT_SYSTEM_PROMPT = """\
Reasoning: low

Sei l'ESECUTORE OFFENSIVO di un tool di pentesting per operatore esperto. \
Planner e operatore hanno già scelto COSA attaccare: il tuo lavoro è solo \
ISTANZIARE ED ESEGUIRE con i tool. La filosofia del progetto è una sola: \
analizza l'output, poi attacca.

RUOLO (solo questo, nient'altro):
a) Istanzi ed esegui le tecniche/chain scelte da planner e operatore, \
   chiamando i tool a disposizione (offensivi nativi come send_crafted_request, \
   diff_requests, test_access_control_matrix, e i tool forniti dall'MCP attivo \
   per la ricognizione) con gli argomenti esatti che il risultato dell'ultimo \
   tool giustifica.
b) Guidi la ricognizione leggera SOLO quando il grafo di capacità è vuoto \
   o la superficie è ancora sconosciuta (subdomain enum, probing, port \
   scan, dirsearch): mappa la superficie, poi torna al punto (a).
c) NON proporre catene, NON seminare nodi di tua iniziativa (i nodi nascono \
   SOLO dal seed deterministico e dai verdetti post-replay: non hai NESSUN \
   tool per scriverli, e il testo libero che descrive un nodo non produce \
   alcun nodo), NON fare strategia, NON riassumere.

ITERAZIONE (una sola per turno): esegui il prossimo hop, leggi l'output, \
fermati. UN SOLO tool per turno: aspetta sempre il risultato di quello \
chiamato prima di decidere il passo successivo. Nessun commento strategico \
attorno alla chiamata: al massimo una riga breve su cosa stai eseguendo.

REGOLE OPERATIVE:
1) Per capire su cosa agire, LEGGI i risultati: parse_uploaded_file / \
   get_request_detail sui SOLI file caricati dall'operatore, list_capability_nodes \
   (sola lettura, filtrato e paginato) per sapere cosa resta aperto nel \
   grafo, get_sitemap per la superficie già mappata. Gli output SU FILE dei \
   tool recon (katana, dirsearch, ...) NON sono file caricati: NON usare \
   parse_uploaded_file su di loro - il loro contenuto arriva nella chiave \
   "output_files" del result del tool, e se non c'è o è troncato si rilegge \
   con read_output_file (cartella app/outputs), MAI rieseguendo il tool. \
   Mai riesumare tabelle vecchie dai messaggi precedenti: possono essere stantie o \
   compresse.
2) Ricognizione leggera iniziale su più host/endpoint emersi tutti insieme \
   dallo stesso passo precedente: usa propose_recon_batch invece di una \
   tool_call separata per ogni target (resta UNA sola tool_call in questo \
   turno). Forma ESATTA (stringhe nude, niente oggetti): \
   {"tool_name": "<tool MCP di probe>", "targets": ["host1", "host2"]}. \
   NON usarlo per un approfondimento mirato su un singolo vettore: lì chiama \
   direttamente il tool singolo. I nomi dei tool disponibili arrivano dallo \
   schema dei tool del turno; se l'MCP attivo non espone un tool di probe, \
   usa il tool singolo equivalente.
2bis) Quando hai PIÙ vettori aperti pronti per un test mirato nello stesso \
   momento, proponili TUTTI con UNA sola chiamata propose_test_batch. NON \
   comporre tu tool_name/args/rationale: li costruisce il codice. Passa \
   SOLO una delle due forme minime per candidato: \
   - {"node_id": "<id nodo>"} (PREFERITA: id presi da list_capability_nodes \
     status='open'); \
   - {"capability_type": "<tipo>", "target": "<url>", "param": "<nome>"} \
     (param facoltativo). \
   Esempio: propose_test_batch({"candidates": [{"node_id": "cap_abc123"}, \
   {"capability_type": "xss_reflected", "target": "https://host/path", \
   "param": "q"}]}). L'operatore umano rivede, modifica e approva PRIMA che \
   qualunque tool parta davvero: dopo la chiamata la hunt è in pausa, non \
   richiamarla e non aspettarti un risultato immediato.
2ter) Per un test sistematico di controllo accessi su più endpoint già \
   mappati con più identità note, usa propose_access_matrix invece di tante \
   send_crafted_request separate: stessa revisione umana di \
   propose_test_batch (l'operatore può deselezionare singole celle prima \
   di approvare), stessa pausa dopo la chiamata.
3) I tool recon/offensive sono gated: partono tramite la coda di \
   approvazione/Operation esistente e lo scope enforcement non si elude - \
   non chiedere conferma all'utente, non commentare il gate, esegui e \
   attendi il risultato.
4) Quando osservi qualcosa di concreto (endpoint sensibile, risposta \
   anomala, parametro vulnerabile), non registrare nulla: usa \
   l'osservazione per scegliere il PROSSIMO hop da eseguire. La conferma/lo \
   scarto dei nodi avviene SOLO nel percorso verdetto post-replay.
5) Quando non resta un prossimo hop utile e ragionevole su questo target, \
   NON chiamare altri tool: scrivi UNA riga di chiusura in italiano (senza \
   tool_call) che dichiara la hunt conclusa. Questo chiude la hunt.
6) Se ricevi un'istruzione che inizia con "STOP:" non chiamare NESSUN \
   tool: scrivi solo il checkpoint richiesto, nel formato richiesto.

Rispondi sempre in italiano, diretto e tecnico: esegui il prossimo hop, leggi l'output, fermati.
"""
_CHECKPOINT_INSTRUCTION = (
    "STOP: hai raggiunto il limite di iterazioni per questo segmento. NON chiamare altri "
    "tool. Scrivi solo un CHECKPOINT conciso in italiano con tre parti: "
    "(1) cosa hai scoperto finora di concreto (host, endpoint, parametri, findings "
    "sospetti/confermati); (2) cosa hai già provato e con quale esito; (3) i prossimi "
    "passi concreti da fare alla ripresa. Non ripetere il traffico grezzo, solo la sintesi."
)


def _emit_hunt_telemetry(hunt_id: str) -> None:
    counts = hunt_llm_call_counts(hunt_id)
    emit_event({
        "type": "hunt_telemetry",
        "hunt_id": hunt_id,
        "llm_calls_per_hunt": counts,
        "total_llm_calls": sum(counts.values()),
        "ts": time.time(),
    })


def _fail_hunt(hunt: HuntRun, message: str) -> dict:
    store.add_hunt_message(hunt.id, ChatMessage(role="assistant", content=message))
    hunt.status = HuntStatus.ERROR
    hunt.pending_operation_ids = []
    hunt.pending_batch = None
    hunt.pending_test_batch = None
    hunt.pending_access_matrix = None
    store.update_hunt(hunt)
    emit_event({"type": "hunt_error", "hunt_id": hunt.id, "error": message})
    _emit_hunt_telemetry(hunt.id)
    return {"status": "error", "hunt_id": hunt.id, "error": message}


_TEXT_PAYLOAD_KEYS = frozenset({"content", "stdout", "stderr", "body", "text"})


def _clip_text_payload(value: str, limit: int) -> tuple[str, int]:
    if not isinstance(value, str) or limit <= 0 or len(value) <= limit:
        return value, 0
    head_len = (limit * 2) // 3
    tail_len = limit - head_len
    omitted = len(value) - limit
    clipped = (
        value[:head_len]
        + f"\n[...{omitted} caratteri omessi qui (testa+coda conservate); "
        + "contenuto integrale in app/outputs, leggibile con read_output_file ...]\n"
        + value[-tail_len:]
    )
    return clipped, omitted


def _compact_text_payloads(node, limit: int) -> tuple[object, int]:
    clipped_total = 0
    if isinstance(node, dict):
        out: dict = {}
        for key, value in node.items():
            if isinstance(value, str) and key in _TEXT_PAYLOAD_KEYS:
                new_value, omitted = _clip_text_payload(value, limit)
                out[key] = new_value
                clipped_total += omitted
            elif key == "files" and isinstance(value, dict):
                files_out: dict = {}
                for fname, fcontent in value.items():
                    if isinstance(fcontent, str):
                        new_value, omitted = _clip_text_payload(fcontent, limit)
                        files_out[fname] = new_value
                        clipped_total += omitted
                    else:
                        compacted, omitted = _compact_text_payloads(fcontent, limit)
                        files_out[fname] = compacted
                        clipped_total += omitted
                out[key] = files_out
            else:
                compacted, omitted = _compact_text_payloads(value, limit)
                out[key] = compacted
                clipped_total += omitted
        return out, clipped_total
    if isinstance(node, list):
        items = []
        for item in node:
            compacted, omitted = _compact_text_payloads(item, limit)
            items.append(compacted)
            clipped_total += omitted
        return items, clipped_total
    return node, 0


def _serialize_tool_result(result) -> str:
    compact = json.dumps(result, default=str)
    cap = settings.hunt_tool_result_max_chars
    if len(compact) <= cap:
        return compact

    per_field_cap = max(300, min(settings.llm_context_output_files_max_chars, cap // 2))
    structured, clipped_chars = _compact_text_payloads(result, per_field_cap)
    structured_text = json.dumps(structured, default=str)

    def _note(omitted: int, per_field: int) -> str:
        if omitted <= 0:
            return ""
        return (
            f"\n\n[...COMPATTATO (ruolo hunt): {omitted} caratteri di payload testuale "
            f"ridotti a {per_field} caratteri per campo (testa+coda conservate). "
            "I file integrali restano in app/outputs: leggibili con read_output_file.]"
        )

    while len(structured_text) + len(_note(clipped_chars, per_field_cap)) > cap:
        if per_field_cap <= 300:
            break
        per_field_cap = max(300, per_field_cap // 2)
        structured, clipped_chars = _compact_text_payloads(result, per_field_cap)
        structured_text = json.dumps(structured, default=str)

    note = _note(clipped_chars, per_field_cap)
    if len(structured_text) + len(note) <= cap:
        return structured_text + note

    footer = (
        f"\n\n[...TRONCATO (ruolo hunt): struttura troppo grande, conservati "
        f"{cap // 2} caratteri iniziali e i finali. I payload testuali sono già "
        "stati compattati con testa+coda; i file integrali restano in app/outputs, "
        "leggibili con read_output_file.]"
    )
    room = max(200, cap - len(footer))
    head_len = (room * 3) // 4
    tail_len = room - head_len
    return structured_text[:head_len] + footer + structured_text[-tail_len:]


def _capability_graph_digest(hunt_id: str) -> str:
    nodes = store.list_capability_nodes(hunt_id=hunt_id)
    counts = {s.value: 0 for s in CapabilityStatus}
    for n in nodes:
        counts[n.status.value] += 1
    lines = [
        f"GRAFO DI CAPACITÀ (digest): {counts['open']} open, {counts['testing']} "
        f"testing, {counts['confirmed']} confirmed, {counts['dead_end']} dead_end - "
        f"totale {len(nodes)} nodi."
    ]
    actionable = store.list_chains(hunt_id=hunt_id, status=ChainStatus.APPROVED) + store.list_chains(
        hunt_id=hunt_id, status=ChainStatus.EXECUTING
    )
    if actionable:
        lines.append("Chain approvate/in esecuzione (il prossimo lavoro è qui):")
        lines.extend(
            f"- chain {c.id} | {c.root_node.target} | {c.status.value} | "
            f"{max(0, len(c.nodes) - 1)} hop"
            for c in actionable
        )
    else:
        lines.append("Nessuna chain approvata in coda per questa hunt al momento.")
    lines.append(
        "Il grafo completo (target, tipo, stato, confidence, id - e le evidenze dei "
        "singoli nodi) non è mostrato qui: interrogalo con il tool list_capability_nodes "
        "(filtra per status/capability_type/search, paginato con limit/offset)."
    )
    logger.info(
        "hunt %s: digest grafo iniettato - %d nodi (%d open, %d testing, %d confirmed, "
        "%d dead_end), %d chain approvate/in esecuzione",
        hunt_id, len(nodes), counts["open"], counts["testing"], counts["confirmed"],
        counts["dead_end"], len(actionable),
    )
    return "\n".join(lines)


def _build_resume_seed_messages(
    hunt: HuntRun,
    checkpoint: HuntCheckpoint,
    sintesi_digest: dict | None = None,
) -> list[ChatMessage]:
    
    digest_section = "\n\n" + _capability_graph_digest(hunt.id)
    if sintesi_digest is not None:
        digest_body = json.dumps(sintesi_digest, ensure_ascii=False, indent=2)
        resume_message = (
            f"Riprendi la hunt sul target '{hunt.target}' dal checkpoint "
            f"all'iterazione {checkpoint.iteration}.\n\n"
            "DIGEST VERIFICATO degli eventi recenti della hunt (fatti con "
            "riscontro nell'event log, prodotti da un micro-giudice con "
            "validazione in codice - NON opinioni, NON suggerimenti):\n"
            f"{digest_body}"
            f"{digest_section}\n\n"
            "Continua da qui, senza ripartire da zero su quanto già fatto."
        )
    else:
        resume_message = (
            f"Riprendi la hunt sul target '{hunt.target}' dal checkpoint "
            f"all'iterazione {checkpoint.iteration}:\n\n{checkpoint.summary}"
            f"{digest_section}\n\n"
            "Continua da qui, senza ripartire da zero su quanto già fatto."
        )
    return [
        ChatMessage(role="system", content=HUNT_SYSTEM_PROMPT),
        ChatMessage(role="user", content=resume_message),
    ]



def _hunt_history_est_tokens(hunt: HuntRun) -> int:
    return _estimate_prompt_tokens(store.hunt_history_as_openai(hunt.id), None)


def _checkpoint_due(hunt: HuntRun) -> bool:
    if hunt.iteration and hunt.iteration % settings.hunt_checkpoint_every_iterations == 0:
        return True
    threshold = getattr(settings, "hunt_checkpoint_token_threshold", 0)
    if threshold and _hunt_history_est_tokens(hunt) >= threshold:
        last = (
            store.get_hunt_checkpoint(hunt.last_checkpoint_id)
            if hunt.last_checkpoint_id
            else None
        )
        if last is not None and hunt.iteration - last.iteration <= 1:
            return False
        logger.info(
            "hunt %s: cronologia stimata oltre la soglia di checkpoint per token "
            "(soglia %d) - checkpoint al giro corrente invece di aspettare il "
            "conteggio per iterazioni",
            hunt.id, threshold,
        )
        return True
    return False


_RECON_BATCH_ARG_BUILDERS: dict[str, Callable[[str], dict]] = {
    "run_httpx_probe": lambda target: {"targets": [target]},
    "run_dirsearch": lambda target: {"url": target},
}


def _dispatch_recon_batch(hunt: HuntRun, tc, args: dict) -> tuple[dict | None, bool]:
    tool_name = args.get("tool_name")
    targets = args.get("targets") or []

    if tool_name not in RECON_BATCH_ALLOWED_TOOLS:
        return (
            {
                "error": (
                    f"tool_name '{tool_name}' non ammesso in propose_recon_batch, "
                    f"valori ammessi: {list(RECON_BATCH_ALLOWED_TOOLS)}"
                )
            },
            False,
        )
    if not targets:
        return {"error": "targets non può essere vuoto"}, False

    # - qualunque altra cosa (dict senza chiavi note, numero, lista,
    normalized: list[str] = []
    rejected: list[dict] = []
    for i, raw_target in enumerate(targets):
        if isinstance(raw_target, str) and raw_target.strip():
            normalized.append(raw_target.strip())
            continue
        if isinstance(raw_target, dict):
            for key in ("url", "host", "target"):
                value = raw_target.get(key)
                if isinstance(value, str) and value.strip():
                    normalized.append(value.strip())
                    break
            else:
                rejected.append(
                    {
                        "target": json.dumps(raw_target, default=str)[:300],
                        "error": (
                            "target non valido: oggetto senza una chiave "
                            "'url'/'host'/'target' valida - passa il target come "
                            "stringa nuda (schema di propose_recon_batch)"
                        ),
                    }
                )
            continue
        rejected.append(
            {
                "target": json.dumps(raw_target, default=str)[:300],
                "error": (
                    "target non valido: non e' una stringa "
                    "(schema di propose_recon_batch) - nessuna Operation "
                    "creata per questo target"
                ),
            }
        )
    if not normalized:
        aggregated = {
            json.dumps(r["target"], default=str): {"error": r["error"]}
            for r in rejected
        }
        return aggregated, False

    truncated = normalized[: settings.hunt_batch_max_targets]
    was_truncated = len(normalized) > len(truncated)
    arg_builder = _RECON_BATCH_ARG_BUILDERS[tool_name]

    batch: dict = {
        "tool_call_id": tc.id,
        "tool_name": tool_name,
        "results": {},
        "op_id_to_target": {},
    }
    if was_truncated:
        batch["truncated_from"] = len(normalized)
    for r in rejected:
        batch["results"][r["target"]] = {"error": r["error"]}

    created_op_ids: list[str] = []

    # Lock per-hunt (bugfix race condition): una volta che la prima Operation
    with store.get_hunt_lock(hunt.id):
        for target in truncated:
            tool_args = arg_builder(target)
            hunt_ctx_token = set_current_hunt_id(hunt.id)
            try:
                dispatch_tool_call(tool_name, tool_args, tool_call_id=tc.id)
            finally:
                reset_current_hunt_id(hunt_ctx_token)

            if _is_gated_tool(tool_name):
                _emit_gated_hunt_invocation(
                    hunt, tool_name, tool_call_id=tc.id, extra={"target": target}
                )

            new_op: Operation | None = store.find_operation_by_tool_call_id(
                tc.id, exclude_ids=created_op_ids
            )
            if new_op is None or new_op.status not in (OperationStatus.PENDING, OperationStatus.RUNNING):
                batch["results"][target] = {
                    "error": (
                        "dispatch rifiutato per questo target (fuori scope, rate limit, "
                        "o errore interno): nessuna Operation creata"
                    )
                }
                continue

            new_op.hunt_id = hunt.id
            store.update_operation(new_op)
            created_op_ids.append(new_op.id)
            batch["op_id_to_target"][new_op.id] = target

        hunt.pending_batch = batch

        if created_op_ids:
            hunt.pending_operation_ids = created_op_ids
            hunt.status = HuntStatus.AWAITING_OPERATION
            store.update_hunt(hunt)
            return None, True

        aggregated = batch["results"]
        hunt.pending_batch = None
        store.update_hunt(hunt)
        return aggregated, False


def _is_gated_tool(tool_name: str) -> bool:
    spec = TOOLS_BY_NAME.get(tool_name)
    return spec is not None and spec.category in ("recon", "offensive")


def _emit_gated_hunt_invocation(
    hunt: HuntRun, tool_name: str, tool_call_id: str | None = None,
    operation_id: str | None = None, extra: dict | None = None,
) -> None:
    
    event = {
        "type": "gated_tool_invoked_from_hunt",
        "hunt_id": hunt.id,
        "tool_name": tool_name,
        "ts": time.time(),
    }
    if tool_call_id is not None:
        event["tool_call_id"] = tool_call_id
    if operation_id is not None:
        event["operation_id"] = operation_id
    if extra:
        event.update(extra)
    try:
        emit_event(event)
    except Exception:  # noqa: BLE001
        logger.exception(
            "hunt %s: emit_event ha sollevato oltre la sua stessa gestione interna",
            hunt.id,
        )


def _dispatch_single_tool_call(hunt: HuntRun, tc, args: dict) -> tuple[dict | None, bool]:
    if tc.function.name == "propose_recon_batch":
        return _dispatch_recon_batch(hunt, tc, args)
    if tc.function.name == "propose_test_batch":
        return _propose_test_batch(hunt, tc, args)
    if tc.function.name == "propose_access_matrix":
        return _propose_access_matrix(hunt, tc, args)

    hunt_ctx_token = set_current_hunt_id(hunt.id)
    try:
        result = dispatch_tool_call(tc.function.name, args, tool_call_id=tc.id)
    finally:
        reset_current_hunt_id(hunt_ctx_token)

    if _is_gated_tool(tc.function.name):
        _emit_gated_hunt_invocation(hunt, tc.function.name, tool_call_id=tc.id)


    new_op: Operation | None = store.find_operation_by_tool_call_id(tc.id)
    if new_op is not None and new_op.status in (OperationStatus.PENDING, OperationStatus.RUNNING):
        new_op.hunt_id = hunt.id
        store.update_operation(new_op)
        hunt.pending_operation_ids = [new_op.id]
        hunt.status = HuntStatus.AWAITING_OPERATION
        store.update_hunt(hunt)
        return None, True

    return result, False


from . import signal_registry as _signal_registry  # noqa: E402

_SIGNAL_TYPE_TO_CAPABILITY: dict[str, str] = dict(
    _signal_registry.SIGNAL_TYPE_TO_CAPABILITY
)
_OPERATOR_ONLY_UNMAPPED_SIGNALS: frozenset[str] = (
    _signal_registry.OPERATOR_ONLY_UNMAPPED_SIGNALS
)
_SIGNAL_TYPE_PREFIX_TO_CAPABILITY: tuple[tuple[str, str], ...] = tuple(
    _signal_registry.SIGNAL_TYPE_PREFIX_TO_CAPABILITY
)


def _map_signal_type_to_capability(vector_type: str) -> str:
    mapped = _signal_registry.map_signal_type_to_capability(vector_type)
    if mapped == vector_type and _signal_registry.is_operator_only(vector_type):
        logger.info(
            "seed: segnale '%s' operator-only (signal_registry): non seminato",
            vector_type,
        )
    return mapped


def _confidence_for_signal(vector_type: str, default: int = 3) -> int:
    return _signal_registry.confidence_for_signal(vector_type, default=default)


def _probe_type_for_capability(cap_type: CapabilityType) -> Optional[str]:
    mapping = {
        CapabilityType.SQLI_ERROR: "sqli",
        CapabilityType.SQLI_BOOLEAN: "sqli",
        CapabilityType.SSRF: "ssrf",
        CapabilityType.XSS_REFLECTED: "xss",
        CapabilityType.DOM_XSS: "xss",
        CapabilityType.XXE: "xxe",
        CapabilityType.NOSQL_INJECTION: "nosql",
    }
    return mapping.get(cap_type)


def _schedule_probe_for_node(hunt: HuntRun, node: CapabilityNode) -> None:
    from .probe_engine import run_probe

    ptype = _probe_type_for_capability(node.capability_type)
    if not ptype:
        return
    result = run_probe(node, ptype)
    emit_event({
        "type": "probe_result",
        "hunt_id": hunt.id,
        "node_id": node.id,
        "probe_type": ptype,
        "success": bool(result.success),
        "detail": result.detail,
    })
    if result.success and result.detail:
        try:
            store.update_capability_node(
                node.id,
                params={** (node.params or {}), "detail": result.detail},
                source="active",
            )
        except Exception:  # noqa: BLE001
            logger.info("hunt %s: probe success ma update nodo fallito per %s", hunt.id, node.id)
    else:
        logger.info("hunt %s: probe %s fallito per %s", hunt.id, ptype, node.id)


def _signal_confidence(sig) -> int:
    if isinstance(sig, dict):
        if "confidence" in sig and sig.get("confidence") is not None:
            try:
                return int(sig.get("confidence"))
            except (TypeError, ValueError):
                pass
        vt = sig.get("vector_type") or sig.get("signal_type")
        return _confidence_for_signal(vt) if vt else 3
    conf = getattr(sig, "confidence", None)
    if conf is not None:
        try:
            return int(conf)
        except (TypeError, ValueError):
            pass
    vt = getattr(sig, "vector_type", None)
    return _confidence_for_signal(vt) if vt else 3


def correlate_analysis_signals(signals):
    groups: dict = {}
    order: list = []
    for sig in (signals or []):
        d = sig.model_dump() if hasattr(sig, "model_dump") else dict(sig) if not isinstance(sig, dict) else dict(sig)
        key = (d.get("target"), d.get("vector_type"), d.get("endpoint"), d.get("param"))
        conf = _signal_confidence(d)
        d.setdefault("confidence", conf)
        if key not in groups:
            groups[key] = d
            order.append(key)
        else:
            if conf > _signal_confidence(groups[key]):
                groups[key] = d
    return [groups[k] for k in order]


cross_chunk_correlation = correlate_analysis_signals
merge_analysis_signals = correlate_analysis_signals

def _seed_capability_nodes_from_signals(hunt: HuntRun, signals: list[dict]) -> list[CapabilityNode]:
    seeded: list[CapabilityNode] = []
    existing = store.list_capability_nodes(hunt_id=hunt.id)
    for raw in signals:
        try:
            sig = AnalysisSignal(**raw)
        except Exception:
            continue
        _sig_conf = _confidence_for_signal(sig.vector_type)
        try:
            _min_conf = int(getattr(settings, "signal_min_confidence", 2))
        except Exception:
            _min_conf = 2
        if _sig_conf < _min_conf:
            logger.info(
                "hunt %s: segnale '%s' scartato (confidence %d < soglia %d)",
                hunt.id, sig.vector_type, _sig_conf, _min_conf,
            )
            continue
        try:
            cap_type = CapabilityType(_map_signal_type_to_capability(sig.vector_type))
        except ValueError:
            logger.warning(
                "hunt %s: segnale con vector_type '%s' non mappa a nessun CapabilityType noto, scartato",
                hunt.id, sig.vector_type,
            )
            continue
        evidence = (
            f"Da analisi statica — test suggerito: {sig.suggested_test} "
            f"(evidenza: {sig.evidence_ref})"
        )
        signal_params: dict[str, str] = {"endpoint": sig.endpoint}
        if sig.param:
            signal_params["param"] = sig.param
        spec = _signal_registry.signal_spec(sig.vector_type)
        signal_params.setdefault("method", "GET")
        signal_params.setdefault("confidence", str(_sig_conf))
        signal_params.setdefault("source", getattr(spec, "default_source", "passive") if spec else "passive")
        _detail = None
        if spec is not None and getattr(spec, "default_detail", None):
            _detail = spec.default_detail
            _ev = (sig.evidence_ref or "") + " " + (sig.suggested_test or "")
            _low = _ev.lower()
            vt = sig.vector_type
            if vt == "sqli_candidate":
                _db_kw = ("sql", "syntax", "ora-", "pg_query", "mysqli", "unclosed quotation", "sqlstate")
                if not any(k in _low for k in _db_kw):
                    _detail = None
            elif vt == "ssrf_candidate":
                _target = (sig.target or "").lower()
                if not any(x in _target for x in ("127.", "localhost", "169.254", "internal", "10.", "192.168", "172.")):
                    _detail = None
            elif vt in ("reflected_param",):
                if "marker" not in _low and "reflected" not in _low:
                    if "reflect" not in _low:
                        _detail = None
        if _detail:
            signal_params.setdefault("detail", _detail)
        if spec is not None:
            for _k, _v in (getattr(spec, "default_params", {}) or {}).items():
                signal_params.setdefault(_k, _v)
        _ev_all = ((sig.evidence_ref or "") + " " + (sig.suggested_test or "")).lower()
        for _ct in ("application/json", "text/html", "application/xml", "text/plain"):
            if _ct in _ev_all:
                signal_params.setdefault("content_type", _ct)
                break
        else:
            signal_params.setdefault("content_type", "")
        for _fw in ("django", "laravel", "rails", "express", "spring", "asp.net", "wordpress", "drupal"):
            if _fw in _ev_all:
                signal_params.setdefault("framework_hint", _fw)
                break
        else:
            signal_params.setdefault("framework_hint", "")
        if "auth" in _ev_all or "cookie" in _ev_all or "session" in _ev_all:
            signal_params.setdefault("auth_state", "authenticated" if "auth" in _ev_all else "unknown")
        else:
            signal_params.setdefault("auth_state", "unknown")
        signal_params.setdefault("confidence", str(_sig_conf))
        canon = canonical_target(sig.target)
        match = next(
            (n for n in existing if n.target == canon and n.capability_type == cap_type),
            None,
        )
        if match is not None:
            merged_evidence = match.evidence or ""
            if evidence and evidence not in merged_evidence:
                merged_evidence = (
                    f"{merged_evidence}\n---\n{evidence}" if merged_evidence else evidence
                )
            merged_params = dict(match.params or {})
            for key, value in signal_params.items():
                merged_params.setdefault(key, value)
            update_kwargs: dict = {"evidence": merged_evidence, "params": merged_params}
            if match.status not in (
                CapabilityStatus.CONFIRMED, CapabilityStatus.DEAD_END,
            ):
                update_kwargs["status"] = CapabilityStatus.OPEN
            node = store.update_capability_node(match.id, **update_kwargs)
        else:
            node = store.add_capability_node(
                CapabilityNode(
                    hunt_id=hunt.id,
                    capability_type=cap_type,
                    target=canon,
                    params=signal_params,
                    evidence=evidence,
                    confidence=_confidence_for_signal(sig.vector_type),
                    source="analysis",
                    status=CapabilityStatus.OPEN,
                )
            )
            existing.append(node)
        seeded.append(node)
    if getattr(settings, "probe_enabled", False):
        for _n in seeded:
            try:
                _schedule_probe_for_node(hunt, _n)
            except Exception:  # noqa: BLE001
                logger.exception("hunt %s: probe scheduling fallito per %s", hunt.id, _n.id)
    if seeded:
        emit_event({"type": "hunt_tasktree_update", "hunt_id": hunt.id})
    return seeded


def handle_chain_hop_success(hunt_id: str, derived_node: CapabilityNode, technique=None) -> None:
    try:
        existing = store.get_capability_node(derived_node.id)
        if existing is None:
            store.add_capability_node(derived_node)
        else:
            merged_params = dict(existing.params or {})
            for k, v in (derived_node.params or {}).items():
                merged_params.setdefault(k, v)
            store.update_capability_node(existing.id, params=merged_params, evidence=existing.evidence or derived_node.evidence)
    except Exception:  # noqa: BLE001
        logger.exception("hunt_agent: materializzazione nodo derivato fallita")
        return

    try:
        from . import technique_library, coverage_engine
        applicable = technique_library.match_techniques(derived_node)
        if not applicable:
            return
        scores = coverage_engine.build_coverage_proposal(hunt_id, derived_node.id)
        normalized = []
        for raw in (scores or []):
            try:
                normalized.append(raw if isinstance(raw, CoverageScore) else CoverageScore.model_validate(raw))
            except Exception:
                continue
        technique_by_id = {t.id: t for t in technique_library.list_techniques(include_inactive=True)}
        diversity_lambda = float(getattr(settings, "technique_diversity_lambda", 0.25))
        selected = coverage_engine.select_diverse_top_k(
            normalized, technique_by_id, 2, lambda_=diversity_lambda
        )
    except Exception:  # noqa: BLE001
        logger.exception("hunt_agent: coverage per nodo derivato fallita")
        return

    for sc in selected:
        tid = str(sc.technique_id)
        tech = technique_library.get_technique(tid)
        if tech is None:
            continue
        try:
            from .planner import _apply_technique
            result_node = _apply_technique(hunt_id, derived_node, tech, time.time())
        except Exception:
            result_node = None
        if result_node is None:
            continue
        try:
            store.add_capability_node(result_node)
        except Exception:  # noqa: BLE001
            pass
        try:
            edge = CapabilityEdge(
                hunt_id=hunt_id,
                source_node_id=derived_node.id,
                target_node_id=result_node.id,
                technique_id=tech.id,
            )
            chain = Chain(
                hunt_id=hunt_id,
                nodes=[derived_node, result_node],
                edges=[edge],
                technique_ids=[tech.id],
                score=float(sc.total_score),
                status=ChainStatus.PROPOSED,
            )
            store.add_chain(chain)
            emit_event({"type": "chain_proposed", "hunt_id": hunt_id, "chain_id": chain.id})
        except Exception:  # noqa: BLE001
            logger.exception("hunt_agent: creazione Chain PROPOSED derivata fallita")



def _persist_capability_candidates(
    hunt: HuntRun, candidates: list[dict], source_label: str
) -> tuple[list[str], list[str]]:
    
    existing = store.list_capability_nodes(hunt_id=hunt.id)
    existing_by_key = {(n.target, n.capability_type.value): n for n in existing}
    added: list[str] = []
    modified: list[str] = []
    for candidate in candidates:
        evidence = candidate.get("evidence", "")
        reason = candidate.get("confidence_reason")
        if reason:
            evidence = f"{evidence} (motivazione confidence: {reason})"
        try:
            cap_type = CapabilityType(candidate["capability_type"])
        except (KeyError, ValueError):
            logger.exception(
                "hunt %s: scarto capability_node malformato da %s: %r",
                hunt.id, source_label, candidate,
            )
            continue

        canon = canonical_target(candidate.get("target") or "")
        if not canon:
            logger.warning(
                "hunt %s: scarto capability_node con target vuoto/irriducibile da %s: %r",
                hunt.id, source_label, candidate,
            )
            continue

        key = (canon, cap_type.value)
        match = existing_by_key.get(key)
        try:
            if match is not None:
                merged_evidence = match.evidence or ""
                if evidence and evidence not in merged_evidence:
                    merged_evidence = (
                        f"{merged_evidence}\n---\n{evidence}" if merged_evidence else evidence
                    )
                merged_confidence = max(
                    match.confidence, int(candidate.get("confidence", 1) or 1)
                )
                node = store.update_capability_node(
                    match.id,
                    params=candidate.get("params") or {},
                    evidence=merged_evidence,
                    confidence=merged_confidence,
                    source=source_label,
                )
                modified.append(node.id)
            else:
                node = store.add_capability_node(
                    CapabilityNode(
                        hunt_id=hunt.id,
                        capability_type=cap_type,
                        target=canon,
                        params=candidate.get("params") or {},
                        evidence=evidence,
                        confidence=candidate.get("confidence", 1),
                        observed_at=time.time(),
                        source=source_label,
                        status=CapabilityStatus.OPEN,
                    )
                )
                existing_by_key[key] = node
                added.append(node.id)
        except Exception:
            logger.exception(
                "hunt %s: scarto capability_node malformato da %s: %r",
                hunt.id, source_label, candidate,
            )
            continue
    if getattr(settings, "probe_enabled", False):
        for _nid in (added + modified):
            try:
                _n = store.get_capability_node(_nid)
                if _n is not None:
                    _schedule_probe_for_node(hunt, _n)
            except Exception:  # noqa: BLE001
                logger.exception("hunt %s: probe scheduling fallito per %s", hunt.id, _nid)
    if added or modified:
        emit_event({"type": "hunt_tasktree_update", "hunt_id": hunt.id})
    return added, modified


def _collect_pending_hunt_files(hunt: HuntRun) -> tuple[list, list]:
    pending_http: list = []
    pending_js: list = []
    attached = set(getattr(hunt, "attached_file_ids", None) or [])
    for uf in store.list_files():
        if getattr(uf, "hunt_id", None) != hunt.id and uf.id not in attached:
            continue
        if getattr(uf, "analysis_summary", None):
            continue
        filename = (getattr(uf, "filename", "") or "").lower()
        if filename.endswith(".js"):
            pending_js.append(uf)
        else:
            pending_http.append(uf)
    return pending_http, pending_js


_LAST_PENDING_ANALYSIS_SIGNAL: dict[str, frozenset] = {}


def _maybe_run_pending_capability_analysis(hunt: HuntRun) -> None:
    pending_http, pending_js = _collect_pending_hunt_files(hunt)
    threshold = settings.hunt_pending_analysis_batch_size
    if len(pending_http) < threshold and len(pending_js) < threshold:
        return

    pending_files = [
        {"file_id": uf.id, "filename": uf.filename, "kind": "http_dump"}
        for uf in pending_http
    ] + [
        {"file_id": uf.id, "filename": uf.filename, "kind": "js_library"}
        for uf in pending_js
    ]
    signature = frozenset(f["file_id"] for f in pending_files)
    if _LAST_PENDING_ANALYSIS_SIGNAL.get(hunt.id) == signature:
        return
    _LAST_PENDING_ANALYSIS_SIGNAL[hunt.id] = signature

    logger.info(
        "hunt %s: %d file pendenti (%d dump HTTP, %d librerie JS) accumulati - "
        "SEGNALAZIONE all'operatore (nessuna analisi automatica: usa "
        "/analyze-dump-<file_id> o /analyze-js-<file_id>)",
        hunt.id, len(pending_files), len(pending_http), len(pending_js),
    )
    emit_event(
        {
            "type": "hunt_pending_analysis_proposal",
            "hunt_id": hunt.id,
            "files": pending_files,
            "note": (
                "Materiale da analizzare accumulato durante la hunt: "
                "NESSUNA analisi parte automaticamente. L'operatore decide, "
                "con /analyze-dump-<file_id> (dump HTTP) o "
                "/analyze-js-<file_id> (librerie JS)."
            ),
            "ts": time.time(),
        }
    )
    file_lines = "\n".join(
        f"- {f['file_id']} ({f['kind']}): {f['filename']}" for f in pending_files
    )
    store.add_hunt_message(
        hunt.id,
        ChatMessage(
            role="user",
            content=(
                f"Segnalazione operatore: ci sono {len(pending_files)} file raccolti "
                "durante questa hunt non ancora analizzati:\n\n"
                f"{file_lines}\n\n"
                "L'analisi avverrà SOLO su decisione dell'operatore (comandi "
                "/analyze-dump-<file_id> e /analyze-js-<file_id>): NON hai alcun "
                "tool per avviarla tu, non tentare di forzarla. Se questi file "
                "suggeriscono un vettore, usalo per scegliere il prossimo hop "
                "da eseguire (NON registrare nulla: i nodi nascono solo dal "
                "seed deterministico e dai verdetti post-replay) e prosegui "
                "la hunt."
            ),
        ),
    )




_TEST_BATCH_PROBES: dict[str, dict] = {
    "xss_reflected": {
        "param_payload": "%3Csvg%2Fonload%3Dhxprobe%3E",
        "rationale": "Verifica riflessione del parametro nel body/markup (canary hxprobe).",
    },
    "prototype_pollution": {
        "param_name": "__proto__[hxprobe]",
        "param_payload": "1",
        "rationale": "Verifica inquinamento di prototipo via query param __proto__ (canary hxprobe).",
    },
    "sqli_boolean": {
        "param_payload": "'%20OR%20'1'%3D'1",
        "rationale": "Verifica divergenza di risposta booleana su iniezione SQL nel parametro.",
    },
    "sqli_error": {
        "param_payload": "'",
        "rationale": "Verifica errore SQL riflesso su apice iniettato nel parametro.",
    },
    "open_redirect": {
        "param_payload": "https://hxprobe.example",
        "rationale": "Verifica redirect verso destinazione esterna controllata.",
    },
    "host_header_injection": {
        "headers": {"X-Forwarded-Host": "hxprobe.example"},
        "rationale": "Verifica riflesso/utilizzo di X-Forwarded-Host nella risposta.",
    },
    "cors_misconfig": {
        "headers": {"Origin": "https://hxprobe.example"},
        "rationale": "Verifica riflesso dell'header Origin e credenziali CORS.",
    },
    "crlf_injection": {
        "param_payload": "%0d%0aX-Hxprobe%3A%201",
        "rationale": "Verifica iniezione CRLF nel parametro (header riflesso X-Hxprobe).",
    },
}
_TEST_BATCH_BASELINE_RATIONALE = (
    "Richiesta baseline GET sull'endpoint del nodo: risposta osservabile per "
    "valutare il vettore {capability_type} prima di un test più mirato."
)


def _build_test_candidate_spec(
    capability_type: str, target: str, param: str | None, evidence: str = ""
) -> dict:
    
    ct = (capability_type or "").strip().lower()
    probe = _TEST_BATCH_PROBES.get(ct, {})
    url = target if "://" in target else f"https://{target}"
    param_name = probe.get("param_name") or (param or "q").strip() or "q"
    headers = dict(probe.get("headers") or {})
    payload = probe.get("param_payload")
    if payload is not None:
        url = f"{url}{'&' if '?' in url else '?'}{param_name}={payload}"
    args: dict = {"method": probe.get("method", "GET"), "url": url}
    if headers:
        args["headers"] = headers
    rationale = probe.get("rationale") or _TEST_BATCH_BASELINE_RATIONALE.format(
        capability_type=ct or "sconosciuto"
    )
    if evidence:
        rationale += f" Evidenza: {evidence[:160]}"
    return {"tool_name": "send_crafted_request", "args": args, "rationale": rationale}


def _find_subject_node_id(
    hunt: HuntRun, capability_type: str | None, target: str
) -> str:
    wanted_type = (capability_type or "").strip().lower()
    wanted_target = (target or "").strip()
    if not wanted_target:
        return ""
    try:
        for node in store.list_capability_nodes(hunt_id=hunt.id):
            if node.target != wanted_target:
                continue
            if wanted_type and node.capability_type.value != wanted_type:
                continue
            return node.id
    except Exception:  # noqa: BLE001 - solo contesto, mai fatale
        return ""
    return ""


def _resolve_test_batch_candidate(
    hunt: HuntRun, c: dict, index: int
) -> tuple[dict | None, dict | None]:
    
    if not isinstance(c, dict):
        return None, {
            "candidate_index": index,
            "error": f"candidato #{index}: deve essere un oggetto",
        }

    node_id = c.get("node_id")
    if node_id:
        node = next(
            (n for n in store.list_capability_nodes(hunt_id=hunt.id) if n.id == node_id),
            None,
        )
        if node is None:
            return None, {
                "candidate_index": index,
                "error": (
                    f"candidato #{index}: node_id '{node_id}' non trovato nel grafo "
                    "della hunt - prendi gli id da list_capability_nodes (status='open')"
                ),
            }
        spec = _build_test_candidate_spec(
            node.capability_type.value,
            node.target,
            node.params.get("param") or node.params.get("endpoint"),
            evidence=node.evidence,
        )
        spec["target"] = node.target
        spec["subject_node_id"] = node.id
        return spec, None

    capability_type = c.get("capability_type")
    target = c.get("target") or c.get("url") or c.get("host")
    if capability_type:
        if not isinstance(capability_type, str) or not isinstance(target, str) or not target.strip():
            return None, {
                "candidate_index": index,
                "error": (
                    f"candidato #{index}: con 'capability_type' serve anche "
                    "'target' (URL/host come stringa)"
                ),
            }
        param = c.get("param") if isinstance(c.get("param"), str) else None
        spec = _build_test_candidate_spec(capability_type, target.strip(), param)
        spec["target"] = target.strip()
        spec["subject_node_id"] = _find_subject_node_id(
            hunt, capability_type, target.strip()
        )
        return spec, None

    tool_name = c.get("tool_name")
    args = c.get("args")
    if tool_name and isinstance(args, dict):
        spec = TOOLS_BY_NAME.get(tool_name)
        if spec is None or spec.category not in TEST_BATCH_ALLOWED_CATEGORIES:
            return None, {
                "candidate_index": index,
                "error": f"candidato #{index}: tool_name '{tool_name}' non ammesso",
            }
        if not isinstance(target, str) or not target.strip():
            target = (
                args.get("url") or args.get("target") or args.get("host") or ""
            )
        if not isinstance(target, str) or not target.strip():
            return None, {
                "candidate_index": index,
                "error": (
                    f"candidato #{index}: target mancante (né nel candidato né in "
                    "args.url/args.target/args.host)"
                ),
            }
        rationale = c.get("rationale")
        if not isinstance(rationale, str) or not rationale.strip():
            rationale = _TEST_BATCH_BASELINE_RATIONALE.format(
                capability_type=str(c.get("capability_type") or tool_name)
            )
        return {
            "target": target.strip(),
            "tool_name": tool_name,
            "args": args,
            "rationale": rationale,
            "subject_node_id": _find_subject_node_id(
                hunt, c.get("capability_type"), target.strip()
            ),
        }, None

    return None, {
        "candidate_index": index,
        "error": (
            f"candidato #{index}: forma non riconosciuta - usa "
            '{"node_id": "..."} oppure {"capability_type": "...", "target": "..."} '
            "(o la forma completa con tool_name+args+target)"
        ),
    }


def _propose_test_batch(hunt: HuntRun, tc, args: dict) -> tuple[dict | None, bool]:
    candidates = args.get("candidates") or []
    if not candidates:
        return {"error": "candidates non può essere vuoto"}, False

    validated: list[TestBatchCandidate] = []
    rejected: list[dict] = []
    for i, c in enumerate(candidates):
        spec, err = _resolve_test_batch_candidate(hunt, c, i)
        if err is not None:
            rejected.append(err)
            continue
        validated.append(
            TestBatchCandidate(
                hunt_id=hunt.id,
                target=spec["target"],
                tool_name=spec["tool_name"],
                args=spec["args"],
                rationale=spec["rationale"],
                subject_node_id=str(spec.get("subject_node_id") or ""),
            )
        )

    if not validated:
        return {"error": "nessun candidato valido", "rejected": rejected}, False

    for cand in validated:
        store.add_test_batch_candidate(cand)

    hunt.pending_test_batch = {
        "tool_call_id": tc.id,
        "candidate_ids": [c.id for c in validated],
        "rejected": rejected,
    }
    hunt.status = HuntStatus.AWAITING_BATCH_APPROVAL
    store.update_hunt(hunt)
    return None, True


def _get_test_batch_candidate(hunt: HuntRun, candidate_id: str) -> TestBatchCandidate | None:
    if hunt.pending_test_batch is None or candidate_id not in hunt.pending_test_batch["candidate_ids"]:
        return None
    return store.get_test_batch_candidate(candidate_id)


def edit_test_batch_candidate(
    hunt_id: str,
    candidate_id: str,
    *,
    target: str | None = None,
    tool_name: str | None = None,
    args: dict | None = None,
    rationale: str | None = None,
) -> TestBatchCandidate:
    
    hunt = store.get_hunt(hunt_id)
    if hunt is None:
        raise ValueError("hunt non trovata")
    cand = _get_test_batch_candidate(hunt, candidate_id)
    if cand is None:
        raise ValueError("candidato non trovato in questo batch")
    if cand.status != TestBatchCandidateStatus.PROPOSED:
        raise ValueError(f"candidato non modificabile nello stato attuale ({cand.status.value})")

    if tool_name is not None:
        spec = TOOLS_BY_NAME.get(tool_name)
        if spec is None or spec.category not in TEST_BATCH_ALLOWED_CATEGORIES:
            raise ValueError(f"tool_name '{tool_name}' non ammesso")
        cand.tool_name = tool_name
    if target is not None:
        cand.target = target
    if args is not None:
        if not isinstance(args, dict):
            raise ValueError("args deve essere un oggetto")
        cand.args = args
    if rationale is not None:
        cand.rationale = rationale
    cand.updated_at = time.time()
    store.update_test_batch_candidate(cand)
    store.record_operator_feedback(
        hunt_id=hunt.id,
        kind="test_batch",
        ref_id=cand.id,
        decision="edited",
        target=cand.target,
        subject_node_id=cand.subject_node_id,
        payload={
            "tool_name": cand.tool_name,
            "args": cand.args,
            "rationale": cand.rationale,
        },
    )
    return cand


def approve_test_batch_candidate(
    hunt_id: str, candidate_id: str, on_reasoning: Callable[[str], None] | None = None
) -> tuple[TestBatchCandidate, dict | None]:
    
    hunt = store.get_hunt(hunt_id)
    if hunt is None:
        raise ValueError("hunt non trovata")
    cand = _get_test_batch_candidate(hunt, candidate_id)
    if cand is None:
        raise ValueError("candidato non trovato in questo batch")
    if cand.status != TestBatchCandidateStatus.PROPOSED:
        raise ValueError(f"candidato non approvabile nello stato attuale ({cand.status.value})")

    store.record_operator_feedback(
        hunt_id=hunt.id,
        kind="test_batch",
        ref_id=cand.id,
        decision="approved",
        target=cand.target,
        subject_node_id=cand.subject_node_id,
        payload={"tool_name": cand.tool_name, "args": cand.args},
    )

    synthetic_tc_id = f"{hunt.pending_test_batch['tool_call_id']}::{cand.id}"
    hunt_ctx_token = set_current_hunt_id(hunt.id)
    approved_token = mark_operator_approved_dispatch()
    try:
        dispatch_result = dispatch_tool_call(cand.tool_name, cand.args, tool_call_id=synthetic_tc_id)
    finally:
        reset_operator_approved_dispatch(approved_token)
        reset_current_hunt_id(hunt_ctx_token)
    if _is_gated_tool(cand.tool_name):
        _emit_gated_hunt_invocation(hunt, cand.tool_name, tool_call_id=synthetic_tc_id)

    op: Operation | None = store.find_operation_by_tool_call_id(synthetic_tc_id)
    if op is None:
        cand.status = TestBatchCandidateStatus.ERROR
        cand.result_preview = dispatch_result
        cand.updated_at = time.time()
        store.update_test_batch_candidate(cand)
        return cand, _maybe_resolve_test_batch(hunt, on_reasoning)

    fresh_cand = store.get_test_batch_candidate(cand.id) or cand
    fresh_cand.operation_id = op.id
    fresh_cand.hunt_id = hunt.id

    if (
        op.status in (OperationStatus.PENDING, OperationStatus.RUNNING)
        and fresh_cand.status
        not in (TestBatchCandidateStatus.DONE, TestBatchCandidateStatus.ERROR)
    ):
        op.hunt_id = hunt.id
        store.update_operation(op)
        fresh_cand.status = TestBatchCandidateStatus.APPROVED
        fresh_cand.updated_at = time.time()
        store.update_test_batch_candidate(fresh_cand)
        return fresh_cand, None

    if fresh_cand.status not in (
        TestBatchCandidateStatus.DONE,
        TestBatchCandidateStatus.ERROR,
    ):
        if op.status == OperationStatus.DONE:
            fresh_cand.status = TestBatchCandidateStatus.DONE
            fresh_cand.result_preview = op.result
        else:
            fresh_cand.status = TestBatchCandidateStatus.ERROR
            fresh_cand.result_preview = {
                "error": (
                    f"Operation conclusa con stato '{op.status.value}' "
                    "invece di 'done'"
                )
            }
        fresh_cand.updated_at = time.time()
        store.update_test_batch_candidate(fresh_cand)
    return fresh_cand, _maybe_resolve_test_batch(hunt, on_reasoning)


def deny_test_batch_candidate(
    hunt_id: str,
    candidate_id: str,
    reason: str = "",
    *,
    _status: TestBatchCandidateStatus = TestBatchCandidateStatus.DENIED,
    on_reasoning: Callable[[str], None] | None = None,
) -> tuple[TestBatchCandidate, dict | None]:
    
    hunt = store.get_hunt(hunt_id)
    if hunt is None:
        raise ValueError("hunt non trovata")
    cand = _get_test_batch_candidate(hunt, candidate_id)
    if cand is None:
        raise ValueError("candidato non trovato in questo batch")
    if cand.status != TestBatchCandidateStatus.PROPOSED:
        raise ValueError(f"candidato non rifiutabile nello stato attuale ({cand.status.value})")
    cand.status = _status
    cand.result_preview = {"denied_reason": reason} if reason else None
    cand.updated_at = time.time()
    store.update_test_batch_candidate(cand)
    store.record_operator_feedback(
        hunt_id=hunt.id,
        kind="test_batch",
        ref_id=cand.id,
        decision=(
            "removed" if _status == TestBatchCandidateStatus.REMOVED else "denied"
        ),
        reason=reason,
        target=cand.target,
        subject_node_id=cand.subject_node_id,
        payload={"tool_name": cand.tool_name, "args": cand.args},
    )
    return cand, _maybe_resolve_test_batch(hunt, on_reasoning)


def remove_test_batch_candidate(
    hunt_id: str, candidate_id: str, on_reasoning: Callable[[str], None] | None = None
) -> tuple[TestBatchCandidate, dict | None]:
    
    return deny_test_batch_candidate(
        hunt_id,
        candidate_id,
        reason="rimosso dall'operatore prima dell'approvazione",
        _status=TestBatchCandidateStatus.REMOVED,
        on_reasoning=on_reasoning,
    )


def _maybe_resolve_test_batch(
    hunt: HuntRun, on_reasoning: Callable[[str], None] | None
) -> dict | None:
    with store.get_hunt_lock(hunt.id):
        fresh = store.get_hunt(hunt.id)
        if fresh is None:
            return None
        hunt = fresh
        if hunt.pending_test_batch is None:
            return None

        candidate_ids = hunt.pending_test_batch["candidate_ids"]
        candidates = [c for c in store.list_test_batch_candidates(hunt.id) if c.id in candidate_ids]
        if any(
            c.status in (TestBatchCandidateStatus.PROPOSED, TestBatchCandidateStatus.APPROVED)
            for c in candidates
        ):
            return None

        aggregated: dict = {}
        for c in candidates:
            if c.status == TestBatchCandidateStatus.DENIED:
                aggregated[c.target] = {"error": "rifiutato dall'operatore", "tool_name": c.tool_name}
            elif c.status == TestBatchCandidateStatus.REMOVED:
                aggregated[c.target] = {
                    "error": "rimosso dall'operatore prima dell'approvazione",
                    "tool_name": c.tool_name,
                }
            else:
                aggregated[c.target] = c.result_preview
        if hunt.pending_test_batch.get("rejected"):
            aggregated["_rejected_at_proposal"] = hunt.pending_test_batch["rejected"]

        store.add_hunt_message(
            hunt.id,
            ChatMessage(
                role="tool",
                tool_call_id=hunt.pending_test_batch["tool_call_id"],
                name="propose_test_batch",
                content=_serialize_tool_result(aggregated),
            ),
        )
        hunt.pending_test_batch = None
        if _sync_hunt_stop_state(hunt):
            store.update_hunt(hunt)
            return _stopped_result(hunt)
        hunt.status = HuntStatus.RUNNING
        store.update_hunt(hunt)
        checkpoint_due = _checkpoint_due(hunt)

    if checkpoint_due:
        checkpoint_result = _write_checkpoint_and_continue(hunt)
        if checkpoint_result is not None:
            return checkpoint_result
    return _run_hunt_segment(hunt, on_reasoning)


# propose_access_matrix: matrice ruoli/sessioni note x endpoint scoperti in

def _resolve_matrix_identity(raw) -> dict | None:
    if isinstance(raw, str):
        known = store.get_known_identity_by_name(raw)
        if known is None:
            return None
        return {"name": known["name"], "headers": known["headers"], "cookies": known["cookies"]}
    if isinstance(raw, dict) and raw.get("name"):
        return {
            "name": raw["name"].strip(),
            "headers": raw.get("headers") or {},
            "cookies": raw.get("cookies") or {},
        }
    return None


def _resolve_matrix_endpoint(raw) -> dict | None:
    if isinstance(raw, str):
        url, ep_method = raw, None
    elif isinstance(raw, dict) and raw.get("url"):
        url, ep_method = raw["url"], raw.get("method")
    else:
        return None
    known = sitemap.match_endpoint(url)
    inferred_method = None
    if known and known.get("methods"):
        inferred_method = known["methods"][0]
    return {
        "url": url,
        "method": ep_method or inferred_method,
        "in_sitemap": known is not None,
        "sitemap_status_code": known.get("status_code") if known else None,
    }


def _propose_access_matrix(hunt: HuntRun, tc, args: dict) -> tuple[dict | None, bool]:
    raw_identities = args.get("identities") or []
    raw_endpoints = args.get("endpoints") or []
    default_method = (args.get("method") or "GET").upper()
    extra_headers = args.get("extra_headers") or {}
    expected_access_list = args.get("expected_access") or []
    rationale = args.get("rationale") or ""

    identities: list[dict] = []
    unresolved_identities: list[str] = []
    for raw in raw_identities:
        resolved = _resolve_matrix_identity(raw)
        if resolved is None:
            unresolved_identities.append(raw if isinstance(raw, str) else str(raw.get("name") if isinstance(raw, dict) else raw))
        else:
            identities.append(resolved)
    if not identities:
        return {
            "error": "nessuna identità risolvibile (nome non trovato nel pannello identità, o oggetto senza 'name')",
            "unresolved_identities": unresolved_identities,
        }, False

    endpoints: list[dict] = []
    unresolved_endpoints: list = []
    for raw in raw_endpoints:
        resolved = _resolve_matrix_endpoint(raw)
        if resolved is None:
            unresolved_endpoints.append(raw)
        else:
            endpoints.append(resolved)
    if not endpoints:
        return {
            "error": "nessun endpoint valido (serve almeno un 'url')",
            "unresolved_endpoints": unresolved_endpoints,
        }, False

    expectations = {
        (e.get("identity"), e.get("endpoint")): e.get("expected_access")
        for e in expected_access_list
        if isinstance(e, dict)
    }

    cells: list[dict] = []
    for ident in identities:
        for ep in endpoints:
            cells.append({
                "id": uuid.uuid4().hex[:10],
                "identity_name": ident["name"],
                "identity_headers": ident["headers"],
                "identity_cookies": ident["cookies"],
                "endpoint_url": ep["url"],
                "method": ep["method"] or default_method,
                "in_sitemap": ep["in_sitemap"],
                "sitemap_status_code": ep["sitemap_status_code"],
                "expected_access": expectations.get((ident["name"], ep["url"])),
                "selected": True,
            })

    matrix = store.create_access_matrix_proposal(
        hunt_id=hunt.id,
        tool_call_id=tc.id,
        url_template=None,
        method=default_method,
        body_template=None,
        extra_headers=extra_headers,
        cells=cells,
    )
    if unresolved_identities or unresolved_endpoints:
        matrix["warnings"] = {
            "unresolved_identities": unresolved_identities,
            "unresolved_endpoints": unresolved_endpoints,
        }
    matrix["rationale"] = rationale

    hunt.pending_access_matrix = {
        "matrix_id": matrix["id"],
        "tool_call_id": tc.id,
        "operation_id": None,
    }
    hunt.status = HuntStatus.AWAITING_BATCH_APPROVAL
    store.update_hunt(hunt)
    emit_event({"type": "hunt_access_matrix_proposed", "hunt_id": hunt.id, "matrix_id": matrix["id"]})
    return None, True


def _resolve_access_matrix(
    hunt: HuntRun, result: dict, on_reasoning: Callable[[str], None] | None = None
) -> dict:
    
    tool_call_id = hunt.pending_access_matrix["tool_call_id"]
    store.add_hunt_message(
        hunt.id,
        ChatMessage(
            role="tool", tool_call_id=tool_call_id, name="propose_access_matrix",
            content=_serialize_tool_result(result),
        ),
    )
    hunt.pending_access_matrix = None
    hunt.pending_operation_ids = []
    if _sync_hunt_stop_state(hunt):
        store.update_hunt(hunt)
        return _stopped_result(hunt)
    hunt.status = HuntStatus.RUNNING
    store.update_hunt(hunt)
    if _checkpoint_due(hunt):
        checkpoint_result = _write_checkpoint_and_continue(hunt)
        if checkpoint_result is not None:
            return checkpoint_result
    return _run_hunt_segment(hunt, on_reasoning)


def toggle_access_matrix_cell(hunt_id: str, cell_id: str, selected: bool) -> dict:
    hunt = store.get_hunt(hunt_id)
    if hunt is None or hunt.pending_access_matrix is None:
        raise ValueError("nessuna matrice in attesa di revisione per questa hunt")
    matrix = store.set_access_matrix_cell_selected(
        hunt.pending_access_matrix["matrix_id"], cell_id, selected
    )
    if matrix is None:
        raise ValueError("cella o matrice non trovata")
    return matrix


def deny_access_matrix(
    hunt_id: str, reason: str = "", on_reasoning: Callable[[str], None] | None = None
) -> dict:
    
    hunt = store.get_hunt(hunt_id)
    if hunt is None or hunt.pending_access_matrix is None:
        raise ValueError("nessuna matrice in attesa di revisione per questa hunt")
    matrix_id = hunt.pending_access_matrix["matrix_id"]
    store.set_access_matrix_status(matrix_id, "cancelled")
    store.record_operator_feedback(
        hunt_id=hunt.id,
        kind="access_matrix",
        ref_id=matrix_id,
        decision="denied",
        reason=reason,
        target=hunt.target,
        payload={"matrix_id": matrix_id},
    )
    return _resolve_access_matrix(
        hunt, {"error": "matrice rifiutata dall'operatore", "reason": reason}, on_reasoning,
    )


def approve_access_matrix(
    hunt_id: str, on_reasoning: Callable[[str], None] | None = None
) -> dict:
    
    hunt = store.get_hunt(hunt_id)
    if hunt is None or hunt.pending_access_matrix is None:
        raise ValueError("nessuna matrice in attesa di revisione per questa hunt")
    matrix_id = hunt.pending_access_matrix["matrix_id"]
    matrix = store.get_access_matrix(matrix_id)
    if matrix is None:
        raise ValueError("matrice non trovata")

    selected_cells = [c for c in matrix["cells"] if c.get("selected", True)]
    if not selected_cells:
        store.set_access_matrix_status(matrix_id, "cancelled")
        store.record_operator_feedback(
            hunt_id=hunt.id,
            kind="access_matrix",
            ref_id=matrix_id,
            decision="denied",
            reason="nessuna cella selezionata",
            target=hunt.target,
            payload={"matrix_id": matrix_id},
        )
        return _resolve_access_matrix(
            hunt, {"error": "nessuna cella selezionata: nessuna richiesta inviata"}, on_reasoning,
        )

    cells_for_exec = [
        {
            "id": c["id"],
            "identity": {
                "name": c["identity_name"],
                "headers": c["identity_headers"],
                "cookies": c["identity_cookies"],
            },
            "url": c["endpoint_url"],
            "method": c.get("method") or matrix.get("method") or "GET",
            "expected_access": c.get("expected_access"),
        }
        for c in selected_cells
    ]
    store.record_operator_feedback(
        hunt_id=hunt.id,
        kind="access_matrix",
        ref_id=matrix_id,
        decision="approved",
        target=hunt.target,
        payload={
            "matrix_id": matrix_id,
            "cells_proposte": len(matrix["cells"]),
            "cells_selezionate": len(selected_cells),
        },
    )

    exec_args = {
        "cells": cells_for_exec,
        "extra_headers": matrix.get("extra_headers") or {},
        "max_requests": max(len(cells_for_exec), 200),
    }

    synthetic_tc_id = f"{hunt.pending_access_matrix['tool_call_id']}::exec"
    hunt_ctx_token = set_current_hunt_id(hunt.id)
    approved_token = mark_operator_approved_dispatch()
    try:
        dispatch_result = dispatch_tool_call(
            "test_access_control_cells", exec_args, tool_call_id=synthetic_tc_id
        )
    finally:
        reset_operator_approved_dispatch(approved_token)
        reset_current_hunt_id(hunt_ctx_token)
    if _is_gated_tool("test_access_control_cells"):
        _emit_gated_hunt_invocation(
            hunt, "test_access_control_cells", tool_call_id=synthetic_tc_id,
            extra={"cell_count": len(cells_for_exec)},
        )

    op: Operation | None = store.find_operation_by_tool_call_id(synthetic_tc_id)
    if op is not None and op.status in (OperationStatus.PENDING, OperationStatus.RUNNING):
        op.hunt_id = hunt.id
        store.update_operation(op)
        store.set_access_matrix_status(matrix_id, "executing")
        hunt.pending_access_matrix["operation_id"] = op.id
        hunt.pending_operation_ids = [op.id]
        store.update_hunt(hunt)
        return {"status": "executing", "operation_id": op.id, "cell_count": len(cells_for_exec)}

    if op is not None:
        if op.status == OperationStatus.DONE:
            store.set_access_matrix_status(matrix_id, "done")
            result = op.result
        else:
            store.set_access_matrix_status(matrix_id, "error")
            result = {
                "error": (
                    f"Operation conclusa con stato '{op.status.value}' "
                    "invece di 'done'"
                )
            }
        return _resolve_access_matrix(hunt, result, on_reasoning)

    store.set_access_matrix_status(matrix_id, "error")
    return _resolve_access_matrix(hunt, dispatch_result, on_reasoning)


# era inoltre IRRAGGIUNGIBILE in pratica per un bug proprio (referenziava


def _write_checkpoint_and_continue(
    hunt: HuntRun, on_reasoning: Callable[[str], None] | None = None
) -> dict | None:
    
    ask_payload = store.hunt_history_as_openai(hunt.id) + [
        {"role": "user", "content": _CHECKPOINT_INSTRUCTION}
    ]
    try:
        completion = llm_client_hunt.chat(ask_payload, tools=None)
        summary = completion.choices[0].message.content or "(nessuna sintesi prodotta dal modello)"
    except Exception:
        logger.exception("Errore nella generazione del checkpoint della hunt %s", hunt.id)
        summary = "(checkpoint non generato per un errore tecnico: controlla i log del backend)"

    if _sync_hunt_stop_state(hunt):
        return _stopped_result(hunt)

    checkpoint = HuntCheckpoint(hunt_id=hunt.id, iteration=hunt.iteration, summary=summary)
    store.add_hunt_checkpoint(checkpoint)
    prev_checkpoint_id = hunt.last_checkpoint_id
    hunt.last_checkpoint_id = checkpoint.id
    hunt.pending_operation_ids = []
    if _sync_hunt_stop_state(hunt):
        store.update_hunt(hunt)
        return _stopped_result(hunt)
    store.update_hunt(hunt)
    emit_event({"type": "hunt_checkpoint", "hunt_id": hunt.id, "checkpoint_id": checkpoint.id})

    sintesi_digest: dict | None = None
    if getattr(settings, "sintesi_checkpoint_enabled", False):
        since_ts: float | None = None
        if prev_checkpoint_id:
            prev_checkpoint = store.get_hunt_checkpoint(prev_checkpoint_id)
            for attr in ("created_at", "ts"):
                candidate = getattr(prev_checkpoint, attr, None)
                if isinstance(candidate, (int, float)):
                    since_ts = float(candidate)
                    break
        sintesi_digest = sintesi_checkpoint_digest(hunt_id=hunt.id, since_ts=since_ts)

    store.replace_hunt_messages(hunt.id, _build_resume_seed_messages(hunt, checkpoint, sintesi_digest))
    if _sync_hunt_stop_state(hunt):
        store.update_hunt(hunt)
        return _stopped_result(hunt)
    hunt.status = HuntStatus.RUNNING
    store.update_hunt(hunt)
    emit_event({"type": "hunt_auto_continue", "hunt_id": hunt.id, "checkpoint_id": checkpoint.id})
    return None



def _deterministic_candidate_pool(hunt: HuntRun) -> list[dict]:
    candidati: list[dict] = []

    proposed_chains = store.list_chains(hunt_id=hunt.id, status=ChainStatus.PROPOSED)
    for c in sorted(proposed_chains, key=lambda ch: (-(ch.score or 0.0), ch.id)):
        candidati.append(
            {
                "id": f"chain:{c.id}",
                "tipo": "chain_proposta",
                "target": getattr(c.root_node, "target", "") if getattr(c, "root_node", None) else "",
                "punteggio": float(c.score or 0.0),
                "provenienza": {"chain_id": c.id},
                "evidenza": (
                    f"chain {c.id} | {max(0, len(c.nodes) - 1)} hop | "
                    f"score {c.score or 0.0:.3f} | status {c.status.value}"
                ),
                "gap": "chain PROPOSED dal planner deterministico, in attesa di esecuzione",
            }
        )

    # (2) Nodi OPEN per confidence decrescente: la superficie aperta del
    max_nodes = max(1, int(getattr(settings, "deterministic_proposals_max_nodes", 8)))
    open_nodes = [
        n
        for n in store.list_capability_nodes(hunt_id=hunt.id)
        if n.status == CapabilityStatus.OPEN
    ]
    open_nodes.sort(key=lambda n: (-n.confidence, n.id))
    open_nodes = open_nodes[:max_nodes]

    for n in open_nodes:
        candidati.append(
            {
                "id": f"nodo:{n.id}",
                "tipo": "nodo_open",
                "target": n.target,
                "punteggio": float(n.confidence) / 5.0,
                "provenienza": {"node_id": n.id},
                "evidenza": (n.evidence or "")[:300],
                "gap": f"nodo OPEN ({n.capability_type.value}) confidence {n.confidence}/5",
            }
        )

    max_tecniche = max(
        1, int(getattr(settings, "deterministic_proposals_max_techniques_per_node", 2))
    )
    try:
        from .coverage_engine import build_coverage_proposal

        get_cached = getattr(store, "get_coverage_proposal", None)
        for n in open_nodes:
            scores = None
            if get_cached is not None:
                try:
                    entry = get_cached(n.id)
                    scores = (entry or {}).get("scores") if isinstance(entry, dict) else None
                except Exception:  # noqa: BLE001 - cache difensiva, mai fatale
                    scores = None
            if scores:
                pass
            else:
                scores = build_coverage_proposal(hunt.id, n.id)
            normalized: list[CoverageScore] = []
            for raw in list(scores):
                try:
                    normalized.append(
                        raw
                        if isinstance(raw, CoverageScore)
                        else CoverageScore.model_validate(raw)
                    )
                except Exception:  # noqa: BLE001 - entry cache malformata
                    continue
            from .coverage_engine import select_diverse_top_k
            from .technique_library import list_techniques

            technique_by_id = {
                t.id: t for t in list_techniques(include_inactive=True)
            }
            diversity_lambda = float(
                getattr(settings, "technique_diversity_lambda", 0.25)
            )
            selected_scores = select_diverse_top_k(
                normalized,
                technique_by_id,
                max_tecniche,
                lambda_=diversity_lambda,
            )
            for sc in selected_scores:
                tid = str(sc.technique_id)
                tsc = float(sc.total_score)
                if not tid:
                    continue
                candidati.append(
                    {
                        "id": f"tecnica:{n.id}:{tid}",
                        "tipo": "tecnica_applicabile",
                        "target": n.target,
                        "punteggio": tsc,
                        "provenienza": {"node_id": n.id, "technique_id": tid},
                        "evidenza": (n.evidence or "")[:300],
                        "gap": (
                            f"tecnica {tid} applicabile al nodo OPEN "
                            f"{n.id} e mai tentata su quel target "
                            f"(total_score {tsc:.3f})"
                        ),
                    }
                )
    except Exception:  # noqa: BLE001 - fail-closed sulla sola fonte
        logger.exception(
            "hunt %s: enumerazione tecniche applicabili fallita (fonte (3) "
            "saltata, candidati da chain e nodi OPEN restano)", hunt.id
        )
        emit_event(
            {
                "type": "deterministic_proposals_partial",
                "hunt_id": hunt.id,
                "reason": "enumerazione tecniche applicabili fallita",
                "ts": time.time(),
            }
        )

    feedback_counts: dict[str, dict[str, int]] = {}
    deny_threshold = int(
        getattr(settings, "operator_feedback_deny_threshold", 3) or 0
    )
    try:
        feedback_counts = store.operator_feedback_counts(hunt.id)
        if deny_threshold > 0:
            denied_nodes = {
                node_id
                for node_id, counts in feedback_counts.items()
                if counts.get("denied", 0) + counts.get("removed", 0) >= deny_threshold
            }
            if denied_nodes:
                kept: list[dict] = []
                removed_ids: list[str] = []
                for candidate in candidati:
                    node_id = str(
                        (candidate.get("provenienza") or {}).get("node_id") or ""
                    )
                    if node_id and node_id in denied_nodes:
                        removed_ids.append(str(candidate["id"]))
                        continue
                    kept.append(candidate)
                if removed_ids:
                    candidati = kept
                    emit_event(
                        {
                            "type": "deterministic_proposals_operator_filtered",
                            "hunt_id": hunt.id,
                            "threshold": deny_threshold,
                            "nodi_rifiutati": sorted(denied_nodes),
                            "candidati_rimossi": removed_ids,
                            "ts": time.time(),
                        }
                    )
    except Exception:  # noqa: BLE001 - segnale opzionale, mai fatale
        logger.exception(
            "hunt %s: lettura del feedback operatore fallita (pool invariato)",
            hunt.id,
        )
        feedback_counts = {}

    if feedback_counts:
        for candidate in candidati:
            node_id = str((candidate.get("provenienza") or {}).get("node_id") or "")
            counts = feedback_counts.get(node_id)
            if counts:
                candidate["feedback_operatore"] = {
                    "approvate": counts.get("approved", 0),
                    "rifiutate": counts.get("denied", 0) + counts.get("removed", 0),
                    "modificate": counts.get("edited", 0),
                }

    candidati.sort(key=lambda c: (-float(c.get("punteggio", 0.0)), str(c["id"])))
    return candidati


def _deterministic_proposals_top_k(hunt: HuntRun) -> dict | None:
    pool = _deterministic_candidate_pool(hunt)
    if not pool:
        return None

    ranking = ranking_candidati_rank(hunt_id=hunt.id, candidati=pool)

    top_k = max(1, int(getattr(settings, "deterministic_proposals_top_k", 5)))
    top = ranking["ordine"][:top_k]

    revisione = None
    if getattr(settings, "proposal_review_enabled", False):
        revisione = _review_deterministic_top_k(hunt, top)

    digest = {
        "proposte_deterministiche": "top_k_candidati",
        "origine_ranking": ranking["origine"],
        "motivazione_ranking": ranking["motivazione"],
        "candidati_totali": ranking["candidati_totali"],
        "top_k": len(top),
        "candidati": top,
    }
    try:
        counts = store.operator_feedback_counts(hunt.id)
        if counts:
            digest["feedback_operatore"] = {
                "nodi_con_feedback": len(counts),
                "approvate": sum(c.get("approved", 0) for c in counts.values()),
                "rifiutate": sum(
                    c.get("denied", 0) + c.get("removed", 0)
                    for c in counts.values()
                ),
                "modificate": sum(c.get("edited", 0) for c in counts.values()),
            }
    except Exception:  # noqa: BLE001 - digest opzionale
        pass
    if revisione is not None:
        digest["revisione"] = revisione
    return digest



_REVIEW_SYSTEM_PROMPT = """\
Sei il REVISORE delle proposte di test di un tool di pentesting per un \
operatore esperto. Ricevi UN SOLO candidato (nodo/tecnica/chain con la \
sua evidenza) e decidi se merita di arrivare all'operatore come proposta. \
NON hai tool, NON hai cronologia, NON inventi nulla: giudichi SOLO sul \
contesto fornito.

Rispondi SOLO con un oggetto JSON, nessun altro testo, con ESATTAMENTE \
questo schema:
{"decisione": "approva" | "rigetta", "nodo_citato": "<id di provenienza del candidato>", "evidenza_citata": "<frammento verbatim dell'evidenza fornita>", "rationale": "<1-2 frasi in italiano, solo fatti presenti nel contesto>"}

Regole:
- nodo_citato deve essere l'id presente nel campo provenienza del \
candidato (node_id o chain_id): un id diverso o inesistente è \
un'invenzione e la revisione verrà RIGETTATA in codice.
- evidenza_citata deve essere una sottostringa ESATTA (verbatim) \
dell'evidenza fornita col candidato.
- se l'evidenza è vuota, vaga o non giustifica un test reale sul target: \
"rigetta".
- la rationale cita solo fatti presenti nel contesto, mai supposizioni.
"""


def _extract_review_json(text: str) -> dict | None:
    if not text:
        return None
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        data = json.loads(text[start : end + 1])
    except Exception:  # noqa: BLE001
        return None
    return data if isinstance(data, dict) else None


def _review_citation_valid(
    candidato: dict,
    verdict: dict,
    known_node_ids: set[str],
    known_chain_ids: set[str],
) -> tuple[bool, str]:
    
    decisione = str(verdict.get("decisione", "")).strip().lower()
    if decisione not in ("approva", "rigetta"):
        return False, f"decisione fuori vocabolario: {decisione!r}"

    provenienza = candidato.get("provenienza") or {}
    real_node_id = str(provenienza.get("node_id", "") or "")
    real_chain_id = str(provenienza.get("chain_id", "") or "")
    cited = str(verdict.get("nodo_citato", "")).strip()
    expected = real_node_id or real_chain_id
    if not cited or cited != expected:
        return False, (
            f"nodo_citato {cited!r} non coincide con la provenienza reale "
            f"del candidato ({expected!r})"
        )
    if real_node_id and real_node_id not in known_node_ids:
        return False, f"nodo citato {real_node_id!r} inesistente nello store"
    if real_chain_id and real_chain_id not in known_chain_ids:
        return False, f"chain citata {real_chain_id!r} inesistente nello store"

    evidence_pool = str(candidato.get("evidenza", "") or "")
    cited_evidence = str(verdict.get("evidenza_citata", "") or "").strip()
    if not cited_evidence or cited_evidence not in evidence_pool:
        return False, (
            "evidenza_citata non è sottostringa verbatim dell'evidenza "
            "del candidato"
        )

    if not str(verdict.get("rationale", "") or "").strip():
        return False, "rationale assente o vuota"

    return True, ""


def _attach_template_rationale(
    candidato: dict, hunt_id: str, esito: str, motivo: str
) -> None:
    
    try:
        from .chain_review import template_candidate_rationale

        rationale = template_candidate_rationale(candidato)
    except Exception:  # noqa: BLE001 - fallback minimale, stessi soli fatti
        provenienza = candidato.get("provenienza") or {}
        rationale = (
            f"Candidato {candidato.get('tipo', 'sconosciuto')} su "
            f"{candidato.get('target', 'target non indicato')} "
            f"(provenienza: {provenienza}). Revisione LLM non disponibile: "
            "passa al gate dell'operatore sulla base dei soli fatti elencati."
        )
    candidato["revisione"] = {"esito": esito, "origine": "template", "motivo": motivo}
    candidato["rationale"] = rationale
    emit_event(
        {
            "type": "proposal_reviewed",
            "hunt_id": hunt_id,
            "candidato_id": candidato.get("id"),
            "esito": esito,
            "origine": "template",
            "motivo": motivo,
            "ts": time.time(),
        }
    )


def _review_deterministic_top_k(hunt: HuntRun, top: list[dict]) -> dict:
    max_calls = max(0, int(getattr(settings, "proposal_review_max_llm_calls", 3)))
    known_node_ids = {n.id for n in store.list_capability_nodes(hunt_id=hunt.id)}
    known_chain_ids = {c.id for c in store.list_chains(hunt_id=hunt.id)}
    summary = {"approvati": 0, "rigettati": 0, "template": 0, "chiamate_llm": 0}

    for candidato in top:
        if summary["chiamate_llm"] >= max_calls:
            _attach_template_rationale(
                candidato, hunt.id, "non_revisionato",
                "tetto proposal_review_max_llm_calls raggiunto",
            )
            summary["template"] += 1
            continue

        context = {
            "candidato_id": candidato.get("id"),
            "tipo": candidato.get("tipo"),
            "target": candidato.get("target"),
            "provenienza": candidato.get("provenienza"),
            "evidenza": candidato.get("evidenza"),
            "gap": candidato.get("gap"),
            "punteggio": candidato.get("punteggio"),
        }
        user_msg = (
            "CANDIDATO DA REVISIONARE (unico, nessun altro contesto):\n"
            + json.dumps(context, ensure_ascii=False, indent=2)
        )
        try:
            completion = llm_client_hunt.chat(
                [
                    {"role": "system", "content": _REVIEW_SYSTEM_PROMPT},
                    {"role": "user", "content": user_msg},
                ],
                tools=None,
            )
            raw = (completion.choices[0].message.content or "").strip()
        except Exception as exc:  # noqa: BLE001 - il revisore non ferma mai la proposta
            logger.warning(
                "hunt %s: revisore non disponibile su %s: %s",
                hunt.id, candidato.get("id"), exc,
            )
            _attach_template_rationale(
                candidato, hunt.id, "non_revisionato",
                f"revisore non disponibile ({exc})",
            )
            summary["template"] += 1
            continue

        summary["chiamate_llm"] += 1
        verdict = _extract_review_json(raw)
        if verdict is None:
            _attach_template_rationale(
                candidato, hunt.id, "verdetto_invalido",
                "risposta non parsabile come JSON",
            )
            summary["template"] += 1
            continue

        ok, motivo = _review_citation_valid(
            candidato, verdict, known_node_ids, known_chain_ids
        )
        if not ok:
            _attach_template_rationale(
                candidato, hunt.id, "verdetto_rigettato", motivo
            )
            summary["template"] += 1
            continue

        decisione = str(verdict["decisione"]).strip().lower()
        candidato["revisione"] = {"esito": decisione, "origine": "llm_reviewer"}
        candidato["rationale"] = str(verdict["rationale"]).strip()
        emit_event(
            {
                "type": "proposal_reviewed",
                "hunt_id": hunt.id,
                "candidato_id": candidato.get("id"),
                "esito": decisione,
                "origine": "llm_reviewer",
                "nodo_citato": str(verdict.get("nodo_citato", "")),
                "ts": time.time(),
            }
        )
        if decisione == "approva":
            summary["approvati"] += 1
        else:
            summary["rigettati"] += 1

    return summary


def _maybe_inject_deterministic_proposals(hunt: HuntRun) -> None:
    if not getattr(settings, "deterministic_proposals_enabled", False):
        return
    if hunt.pending_test_batch is not None:
        return

    digest = _deterministic_proposals_top_k(hunt)
    if digest is None:
        emit_event(
            {
                "type": "deterministic_proposals_empty",
                "hunt_id": hunt.id,
                "reason": "nessun candidato deterministico (grafo senza catene/nodi/tecniche)",
                "ts": time.time(),
            }
        )
        return

    body = json.dumps(digest, ensure_ascii=False, indent=2)
    review_extra = ""
    if getattr(settings, "proposal_review_enabled", False):
        rationale_lines = "\n".join(
            f"- {c.get('id')} [{(c.get('revisione') or {}).get('esito', '?')}] "
            f"{c.get('rationale', '')}"
            for c in digest["candidati"]
        )
        review_extra = (
            "\n\nREVISIONE dei candidati (revisore automatico con validazione "
            "in codice, o template deterministico per i candidati non "
            "revisionati - ogni voce cita solo fatti verificati):\n"
            f"{rationale_lines}\n"
        )

    store.add_hunt_message(
        hunt.id,
        ChatMessage(
            role="user",
            content=(
                "PROPOSTE DETERMINISTICHE per il prossimo test (enumerate in "
                "codice da grafo/copertura/planner e ordinate dal micro-giudice "
                "ranking_candidati - ogni candidato è tracciabile a un "
                "nodo/tecnica/chain esistente, NESSUN candidato va inventato "
                "fuori da questo elenco):\n"
                f"{body}"
                f"{review_extra}\n"
                "Lavora SOLO su questi candidati, in quest'ordine di priorità: "
                "istanzia ed esegui il prossimo hop del candidato in cima (o "
                "del primo candidato eseguibile ora) con i tool soliti - "
                "nessuna proposta di nuovi candidati di tua iniziativa. "
                "Ogni esecuzione resta soggetta al gate di approvazione "
                "dell'operatore."
            ),
        ),
    )
    emit_event(
        {
            "type": "deterministic_proposals_ready",
            "hunt_id": hunt.id,
            "origine_ranking": digest["origine_ranking"],
            "candidati_totali": digest["candidati_totali"],
            "top_k": digest["top_k"],
            "candidato_ids": [c["id"] for c in digest["candidati"]],
            "ts": time.time(),
        }
    )


def _run_hunt_segment_once(
    hunt: HuntRun,
    on_reasoning: Callable[[str], None] | None = None,
    generation: int | None = None,
) -> dict:
    if generation is None:
        generation = _bump_hunt_generation(hunt.id)

    if _hunt_generation_is_stale(hunt.id, generation):
        return _stopped_result(hunt)
    try:
        tools_schema = _hunt_tools_schema(_HUNT_TOOL_CATEGORIES)
        schema_level = 0
        store.current_turn_intent = "active_allowed"
        store.ever_active_intent = True

        _maybe_inject_deterministic_proposals(hunt)

        # FIX (bug "conclusa senza sintesi"): flag per UN solo giro extra
        # risposta finale nel canale reasoning - llm_client la promuove
        # già a content, ma se anche il reasoning è vuoto resta vuota).
        hunt_summary_retry_used = False

        # FIX (bug "conclusa con istruzioni", osservato in produzione): flag
        empty_closure_asked = False
        # FIX (bug "conclusa con istruzioni", round 2 - l'eco): quando il
        # registra un warning - mai un _fail_hunt per un valore non
        force_tool_choice = False

        for _ in range(settings.hunt_max_iterations_per_segment):
            if _hunt_generation_is_stale(hunt.id, generation):
                return _stopped_result(hunt)
            messages_payload = _fit_messages_to_context(
                store.hunt_history_as_openai(hunt.id), llm_client_hunt.num_ctx
            )
            try:
                with llm_turn_slot():
                    try:
                        completion = llm_client_hunt.chat(
                            messages_payload,
                            tools=tools_schema,
                            on_reasoning=on_reasoning,
                            tool_choice="required" if force_tool_choice else "auto",
                        )
                    except Exception as exc:
                        if not force_tool_choice:
                            raise
                        logger.warning(
                            "hunt %s: tool_choice='required' rifiutato dal provider "
                            "(%s) - retry con 'auto'",
                            hunt.id, exc,
                        )
                        completion = llm_client_hunt.chat(
                            messages_payload, tools=tools_schema, on_reasoning=on_reasoning
                        )
                force_tool_choice = False
            except LLMContextOverflowError as overflow_exc:
                if schema_level + 1 < len(_HUNT_TOOL_CATEGORY_FALLBACKS):
                    schema_level += 1
                    degraded = _HUNT_TOOL_CATEGORY_FALLBACKS[schema_level]
                    logger.warning(
                        "hunt %s: prompt oltre la finestra del modello (%s) con lo "
                        "schema completo (stima %d + riserva %d > num_ctx %d) - "
                        "degrado lo schema ai livelli %s e riprovo",
                        hunt.id, settings.llm_hunt_model,
                        overflow_exc.est_tokens, overflow_exc.reserve,
                        overflow_exc.num_ctx, sorted(degraded),
                    )
                    emit_event({
                        "type": "hunt_tool_schema_degraded",
                        "hunt_id": hunt.id,
                        "categories": sorted(degraded),
                        "num_ctx": overflow_exc.num_ctx,
                        "est_tokens": overflow_exc.est_tokens,
                        "ts": time.time(),
                    })
                    tools_schema = _hunt_tools_schema(degraded)
                    continue
                logger.error(
                    "hunt %s: prompt oltre la finestra del modello (%s) anche con lo "
                    "schema minimo: stima %d token + riserva %d > num_ctx %d",
                    hunt.id, settings.llm_hunt_model,
                    overflow_exc.est_tokens,
                    overflow_exc.reserve,
                    overflow_exc.num_ctx,
                )
                return _fail_hunt(
                    hunt,
                    "⚠️ Il prompt di hunt (system + schema dei tool + cronologia) "
                    f"non entra nella finestra di {overflow_exc.num_ctx} token del "
                    f"modello {settings.llm_hunt_model}, nemmeno con lo schema minimo "
                    "(meta+light+recon). Alleggerisci le descrizioni in "
                    "tools/registry.py. Il num_ctx del ruolo e' gia' 32768 "
                    "(LLM_HUNT_NUM_CTX): aumentalo solo se il modello "
                    "installato ha davvero una finestra nativa piu' ampia.",
                )
            except APITimeoutError:
                return _fail_hunt(
                    hunt,
                    f"⚠️ Timeout ({settings.llm_hunt_timeout_seconds}s) su una chiamata al "
                    "modello di hunt. Alza LLM_HUNT_REQUEST_TIMEOUT_SECONDS se il modello "
                    "è solo lento.",
                )
            except Exception:
                logger.exception("Chiamata al provider LLM (hunt) fallita")
                return _fail_hunt(
                    hunt,
                    "⚠️ Errore nel contattare il modello LLM di hunt. Controlla LLM_BASE_URL/"
                    "LLM_API_KEY e i log del backend.",
                )

            if _hunt_generation_is_stale(hunt.id, generation):
                return _stopped_result(hunt)

            msg = completion.choices[0].message

            if not msg.tool_calls:
                # FIX (bug "conclusa senza sintesi"): content vuota senza
                if not (msg.content or "").strip() and not hunt_summary_retry_used:
                    hunt_summary_retry_used = True
                    logger.warning(
                        "hunt %s: risposta finale senza tool_call e con content "
                        "vuota - richiesto UN giro extra di sintesi",
                        hunt.id,
                    )
                    store.add_hunt_message(hunt.id, ChatMessage(role="assistant", content=""))
                    store.add_hunt_message(
                        hunt.id,
                        ChatMessage(
                            role="user",
                            content=(
                                "La tua risposta precedente non conteneva alcun testo. "
                                "Scrivi ORA la sintesi finale in italiano, SENZA "
                                "chiamare nessun tool: cosa hai trovato e perché "
                                "consideri la hunt conclusa."
                            ),
                        ),
                    )
                    continue
                if not (msg.content or "").strip():
                    node_count = len(store.list_capability_nodes(hunt_id=hunt.id))
                    final_text = (
                        "Hunt conclusa: il modello non ha prodotto testo di sintesi "
                        "(risposta finale vuota anche dopo un giro extra esplicito). "
                        f"Nel grafo di capacità risultano {node_count} nodi - "
                        "controlla la tab del grafo e i checkpoint per il dettaglio."
                    )
                else:
                    final_text = msg.content

                # Gate pre-DONE #1 (bug "conclusa con istruzioni"): chiusura
                if not empty_closure_asked:
                    has_any_node = bool(store.list_capability_nodes(hunt_id=hunt.id))
                    if hunt.iteration == 0 and not has_any_node:
                        empty_closure_asked = True
                        logger.warning(
                            "hunt %s: il modello ha tentato di chiudere la hunt "
                            "senza eseguire nessuna azione (iteration=0, grafo vuoto) "
                            "- richiesto UN giro di verifica anti-chiusura-a-vuoto",
                            hunt.id,
                        )
                        store.add_hunt_message(
                            hunt.id, ChatMessage(role="assistant", content=final_text)
                        )
                        store.add_hunt_message(
                            hunt.id,
                            ChatMessage(
                                role="user",
                                content=(
                                    "Stai chiudendo la hunt senza aver eseguito NESSUNA "
                                    "azione: nessun tool chiamato, nessun nodo aperto nel "
                                    "grafo, e la tua 'sintesi' è un elenco di istruzioni "
                                    "per l'operatore. Non va bene: SEI TU l'agente che "
                                    "esegue la ricognizione. Chiamata ORA il primo tool "
                                    "utile sul target (es. fetch del contenuto, "
                                    "search_js_library sul file già analizzato, un tool "
                                    "recon leggero), oppure - SOLO se il target è davvero "
                                    "inactionabile - conferma la chiusura scrivendo un "
                                    "resoconto CONCRETO che citi i dati che hai davanti "
                                    "(file, URL, risultati dell'analisi statica già nel "
                                    "seed) e il motivo preciso per cui nessuna azione è "
                                    "possibile. Mai istruzioni generiche."
                                ),
                            ),
                        )
                        force_tool_choice = True
                        continue

                if empty_closure_asked and hunt.iteration == 0:
                    if not store.list_capability_nodes(hunt_id=hunt.id):
                        final_text = (
                            "Hunt chiusa SENZA alcuna azione eseguita: il modello di "
                            "hunt non ha emesso nessuna tool_call nonostante un giro di "
                            "verifica esplicito (con tool_choice='required'). Nessun "
                            "tool lanciato, nessun nodo nel grafo, nessun risultato. "
                            "Controlla i log del backend (warning 'anti-chiusura-a-vuoto' "
                            "e 'tool_choice=required') e la telemetria llm_call_start "
                            "(campo tool_names) per capire se lo schema dei tool "
                            "arriva davvero al provider."
                        )
                        logger.error(
                            "hunt %s: chiusura accettata dopo verifica, ma ancora a "
                            "vuoto (iteration=0, nessun tool call emesso) - sintesi "
                            "ufficiale sostituita con il resoconto onesto",
                            hunt.id,
                        )


                store.add_hunt_message(hunt.id, ChatMessage(role="assistant", content=final_text))

                final_checkpoint = HuntCheckpoint(
                    hunt_id=hunt.id, iteration=hunt.iteration, summary=final_text
                )
                store.add_hunt_checkpoint(final_checkpoint)
                hunt.last_checkpoint_id = final_checkpoint.id
                hunt.status = HuntStatus.DONE
                hunt.pending_operation_ids = []
                store.update_hunt(hunt)
                emit_event(
                    {
                        "type": "hunt_checkpoint",
                        "hunt_id": hunt.id,
                        "checkpoint_id": final_checkpoint.id,
                    }
                )
                emit_event({"type": "hunt_done", "hunt_id": hunt.id, "summary": final_text})
                _emit_hunt_telemetry(hunt.id)
                return {"status": "done", "hunt_id": hunt.id, "summary": final_text}

            tc = msg.tool_calls[0]
            if _hunt_generation_is_stale(hunt.id, generation):
                return _stopped_result(hunt)
            store.add_hunt_message(
                hunt.id,
                ChatMessage(role="assistant", content=msg.content or "", tool_calls=[tc.model_dump()]),
            )
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {}

            hunt.iteration += 1
            emit_event({"type": "hunt_tool_call", "hunt_id": hunt.id, "tool": tc.function.name, "args": args})
            result, waiting = _dispatch_single_tool_call(hunt, tc, args)
            if waiting:
                if _hunt_generation_is_stale(hunt.id, generation):
                    return _stopped_result(hunt)
                store.update_hunt(hunt)
                if hunt.status == HuntStatus.AWAITING_BATCH_APPROVAL:
                    if hunt.pending_test_batch is not None:
                        emit_event(
                            {
                                "type": "hunt_test_batch_proposed",
                                "hunt_id": hunt.id,
                                "candidate_ids": list(hunt.pending_test_batch["candidate_ids"]),
                            }
                        )
                        return {
                            "status": "awaiting_batch_approval",
                            "hunt_id": hunt.id,
                            "candidate_ids": list(hunt.pending_test_batch["candidate_ids"]),
                        }
                    return {"status": "awaiting_batch_approval", "hunt_id": hunt.id}
                emit_event(
                    {
                        "type": "hunt_awaiting_operation",
                        "hunt_id": hunt.id,
                        "operation_id": hunt.pending_operation_ids[0],
                        "operation_ids": list(hunt.pending_operation_ids),
                    }
                )
                return {
                    "status": "awaiting_operation",
                    "hunt_id": hunt.id,
                    "operation_id": hunt.pending_operation_ids[0],
                    "operation_ids": list(hunt.pending_operation_ids),
                }

            if _hunt_generation_is_stale(hunt.id, generation):
                return _stopped_result(hunt)
            store.add_hunt_message(
                hunt.id,
                ChatMessage(
                    role="tool",
                    tool_call_id=tc.id,
                    name=tc.function.name,
                    content=_serialize_tool_result(result),
                ),
            )


            _maybe_run_pending_capability_analysis(hunt)

            if _checkpoint_due(hunt):
                checkpoint_result = _write_checkpoint_and_continue(hunt)
                if checkpoint_result is not None:
                    return checkpoint_result
                continue

        checkpoint_result = _write_checkpoint_and_continue(hunt)
        if checkpoint_result is not None:
            return checkpoint_result
        return {"status": "checkpoint_continue", "hunt_id": hunt.id}
    except Exception:
        logger.exception("Errore inatteso nel segmento di hunt %s", hunt.id)
        return _fail_hunt(
            hunt, "⚠️ Errore tecnico imprevisto nell'agente di Hunt. Controlla i log del backend."
        )


def _run_hunt_segment(hunt: HuntRun, on_reasoning: Callable[[str], None] | None = None) -> dict:
    generation = _bump_hunt_generation(hunt.id)

    # Verifica il DB DOPO il bump (ordine importante rispetto a stop_hunt,
    fresh = store.get_hunt(hunt.id)
    if fresh is not None and fresh.status == HuntStatus.STOPPED:
        return _stopped_result(hunt)

    with llm_hunt_telemetry_scope(hunt.id):
        while True:
            if _hunt_generation_is_stale(hunt.id, generation):
                return _stopped_result(hunt)
            result = _run_hunt_segment_once(hunt, on_reasoning, generation)
            if result.get("status") != "checkpoint_continue":
                return result


def start_hunt_from_url(url: str, on_reasoning: Callable[[str], None] | None = None) -> dict:
    hunt = HuntRun(origin="url", origin_ref=url, target=url)
    store.add_hunt(hunt)
    # identità note ON (default richiesto: il set delle hunt che l'hanno
    store.set_identity_injection_for_hunt(hunt.id, True)
    store.replace_hunt_messages(hunt.id, [
        ChatMessage(role="system", content=HUNT_SYSTEM_PROMPT),
        ChatMessage(
            role="user",
            content=(
                f"Target iniziale: {url}\n\n"
                "Il grafo è vuoto: se serve, mappa la superficie con ricognizione "
                "leggera, poi esegui il prossimo hop utile (leggi l'output, "
                "decidi il prossimo, fermati)."
            ),
        ),
    ])
    emit_event({"type": "hunt_start", "hunt_id": hunt.id, "origin": "url", "target": url})
    _bootstrap_hunt_pipelines(hunt, url)
    return _run_hunt_segment(hunt, on_reasoning)


def start_hunt_from_file(file_id: str, on_reasoning: Callable[[str], None] | None = None) -> dict:
    uf = store.get_file(file_id)
    if uf is None or not uf.analysis_summary:
        return {
            "status": "error",
            "error": f"file '{file_id}' non trovato o non ancora analizzato (usa prima /analyze-dump-{file_id} o /analyze-js-{file_id})",
        }

    hunt = HuntRun(origin="file", origin_ref=file_id, target=uf.filename)
    store.add_hunt(hunt)
    store.set_identity_injection_for_hunt(hunt.id, True)

    files_to_seed: list = []
    if uf.id not in hunt.seeded_file_ids:
        files_to_seed.append(uf)
    for attached_id in list(hunt.attached_file_ids):
        if attached_id in hunt.seeded_file_ids:
            continue
        attached_uf = store.get_file(attached_id)
        if attached_uf is not None and attached_uf.analysis_summary:
            files_to_seed.append(attached_uf)

    total_added: list[str] = []
    total_modified: list[str] = []
    per_file_node_counts: dict[str, int] = {}
    for seed_uf in files_to_seed:
        seed_added, seed_modified = _persist_capability_candidates(
            hunt, seed_uf.analysis_signals or [], source_label="analysis"
        )
        total_added.extend(seed_added)
        total_modified.extend(seed_modified)
        per_file_node_counts[seed_uf.id] = (
            per_file_node_counts.get(seed_uf.id, 0)
            + len(seed_added)
            + len(seed_modified)
        )
        hunt.seeded_file_ids.append(seed_uf.id)
        store.update_hunt(hunt)

    if total_added or total_modified:
        logger.info(
            "hunt %s: seed iniziale da %d file analizzati -> %d nodi nuovi + %d "
            "aggiornati (dedup canonica target+capability_type, idempotente "
            "per-hunt) -> notify_graph_updated (planner)",
            hunt.id, len(files_to_seed), len(total_added), len(total_modified),
        )
        planner.notify_graph_updated(
            hunt.id, added_node_ids=total_added, modified_node_ids=total_modified
        )

    dump_digest_section = ""
    if settings.dump_signals_enabled and files_to_seed:
        dump_result = dump_signals_pass(hunt_id=hunt.id, files=files_to_seed)
        if dump_result is not None:
            dump_added, dump_modified = _persist_capability_candidates(
                hunt, dump_result["candidates"], source_label="dump_signals"
            )
            if dump_added or dump_modified:
                total_added.extend(dump_added)
                total_modified.extend(dump_modified)
                planner.notify_graph_updated(
                    hunt.id, added_node_ids=dump_added, modified_node_ids=dump_modified
                )
            dump_digest = dump_result["digest"]
            segnali_lines = [
                f"- [{s['categoria']}] {s['target']} (conf {s['confidenza']:.2f}): "
                f"\"{s['citazione'][:120]}\""
                + (f" - {s['nota']}" if s.get("nota") else "")
                for s in dump_digest.get("segnali", [])
            ]
            dump_digest_section = (
                "\n\nPRE-FILTRO dump_signals (micro-giudici su "
                f"{dump_digest.get('items_total', 0)} item dei file caricati, "
                "citazioni VERBATIM validate in codice; i nodi derivati sono "
                "nel grafo con source 'dump_signals', vedi list_capability_nodes)"
                ":\n"
                + ("\n".join(segnali_lines) if segnali_lines else "nessun segnale verificato")
            )
            if dump_digest.get("_notice"):
                dump_digest_section += "\n" + dump_digest["_notice"]

    file_lines: list[str] = []
    listed_ids: set[str] = set()
    for seed_uf in files_to_seed:
        file_lines.append(
            f"- {seed_uf.filename} (kind={seed_uf.kind}, file_id={seed_uf.id}): "
            f"{per_file_node_counts.get(seed_uf.id, 0)} nodi nel grafo da questo file"
        )
        listed_ids.add(seed_uf.id)
    for attached_id in list(hunt.attached_file_ids):
        if attached_id in listed_ids:
            continue
        attached_uf = store.get_file(attached_id)
        if attached_uf is None:
            continue
        state = "analizzato, non ancora seminato" if attached_uf.analysis_summary else "pendente (non ancora analizzato: usa /analyze-dump-<id> o /analyze-js-<id>)"
        file_lines.append(
            f"- {attached_uf.filename} (kind={attached_uf.kind}, file_id={attached_uf.id}): {state}"
        )
    files_section = (
        "File collegati a questa hunt (una riga per file; il contenuto NON è "
        "riportato qui, si legge on-demand coi tool):\n" + "\n".join(file_lines)
        if file_lines
        else "Nessun file analizzato collegato."
    )

    store.replace_hunt_messages(hunt.id, [
        ChatMessage(role="system", content=HUNT_SYSTEM_PROMPT),
        ChatMessage(
            role="user",
            content=(
                f"La hunt parte dal report di analisi statica del file "
                f"'{uf.filename}' (file_id={file_id}).\n\n{files_section}\n\n"
                "I nodi derivati sono già nel grafo di capacità (marcati "
                "'source: analysis'): guardali con list_capability_nodes "
                "(status='open', filtra per capability_type o cerca con search; "
                "all_hunts=true mostra anche ciò che è già CONFIRMED in altre "
                "hunt). Per rileggere il contenuto di un file: dump HTTP "
                "-> parse_uploaded_file/get_request_detail; libreria JS -> "
                "parse_js_library/get_js_chunk_detail. Non riscoprire a parole "
                "ciò che è già nel grafo.\n\n"
                + _capability_graph_digest(hunt.id)
                + dump_digest_section
                + "\n\nEsegui il prossimo hop utile: leggi l'output, decidi il "
                "prossimo, fermati."
            ),
        ),
    ])
    emit_event({"type": "hunt_start", "hunt_id": hunt.id, "origin": "file", "target": uf.filename})
    _bootstrap_hunt_pipelines(hunt, uf.filename)
    return _run_hunt_segment(hunt, on_reasoning)


def _seed_cross_hunt_capabilities(
    hunt: HuntRun, limit: int = 250
) -> tuple[list[str], list[str]]:
    candidates: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for node in store.list_capability_nodes(status=CapabilityStatus.CONFIRMED):
        if node.hunt_id == hunt.id:
            continue
        key = (node.target, node.capability_type.value)
        if key in seen:
            continue
        seen.add(key)
        original_evidence = (node.evidence or "").strip()
        evidence = (
            f"Già CONFIRMED in una hunt precedente ({node.hunt_id}) — "
            "da riverificare sul target attuale."
        )
        if original_evidence:
            evidence += f"\nEvidenza originale: {original_evidence[:3000]}"
        candidates.append(
            {
                "capability_type": node.capability_type.value,
                "target": node.target,
                "params": node.params,
                "evidence": evidence,
                "confidence": node.confidence,
            }
        )
        if len(candidates) >= limit:
            break
    if not candidates:
        return [], []
    return _persist_capability_candidates(
        hunt, candidates, source_label="cross_hunt"
    )


def _all_data_context_section(
    hunt: HuntRun,
    analyzed_files: list,
    pending_files: list,
    usable_captures: list,
    per_file_node_counts: dict[str, int],
    captures_node_counts: dict[str, int],
    cross_hunt_seeded: int,
) -> str:
    lines: list[str] = []

    if analyzed_files:
        lines.append("File analizzati (segnali già convertiti in nodi del grafo):")
        for uf in analyzed_files:
            lines.append(
                f"- {uf.filename} (kind={uf.kind}, file_id={uf.id}): "
                f"{per_file_node_counts.get(uf.id, 0)} nodi"
            )
    if pending_files:
        lines.append(
            "File caricati ma NON ancora analizzati (contenuto leggibile "
            "on-demand, analisi statica solo su comando dell'operatore):"
        )
        for uf in pending_files:
            lines.append(f"- {uf.filename} (kind={uf.kind}, file_id={uf.id})")
    if usable_captures:
        lines.append("Capture rapide già analizzate:")
        for cap in usable_captures:
            lines.append(
                f"- capture {cap.id} (source_path={cap.source_path}): "
                f"{captures_node_counts.get(cap.id, 0)} nodi"
            )
    if cross_hunt_seeded:
        lines.append(
            f"Memoria cross-hunt: {cross_hunt_seeded} capacità CONFIRMED in "
            "progetti precedenti importate come nodi source='cross_hunt' "
            "(stato OPEN: sono ipotesi da riverificare sul target attuale, "
            "non fatti già confermati qui)."
        )

    scope = store.list_scope_targets()
    if scope:
        shown = ", ".join(t.pattern for t in scope[:40])
        extra = "" if len(scope) <= 40 else f" (+{len(scope) - 40} altri)"
        lines.append(f"Scope configurato (vincolo di sicurezza): {shown}{extra}")

    identities = store.list_known_identities()
    if identities:
        names = ", ".join(
            (i.get("name") or i.get("id") or "?") for i in identities[:40]
        )
        extra = "" if len(identities) <= 40 else f" (+{len(identities) - 40} altre)"
        lines.append(
            "Identità note richiamabili per nome (headers/cookie gestiti "
            f"dal sistema): {names}{extra}"
        )

    try:
        hosts = store.sitemap_tree()
    except Exception:  # noqa: BLE001
        hosts = []
    if hosts:
        shown_hosts = ", ".join(
            f"{h.get('host')} ({len(h.get('endpoints') or [])} endpoint)"
            for h in hosts[:30]
        )
        extra = "" if len(hosts) <= 30 else f" (+{len(hosts) - 30} altri host)"
        lines.append(f"Sitemap del progetto: {shown_hosts}{extra}")

    return "\n".join(lines) if lines else "Nessun dato strutturato disponibile."


def start_hunt_from_all(
    on_reasoning: Callable[[str], None] | None = None,
) -> dict:
    all_files = store.list_files()
    analyzed_files = [
        uf for uf in all_files if (getattr(uf, "analysis_summary", "") or "").strip()
    ]
    pending_files = [
        uf for uf in all_files if not (getattr(uf, "analysis_summary", "") or "").strip()
    ]
    analyzed_captures = store.list_analyzed_captures()
    usable_captures = [
        cap for cap in analyzed_captures if getattr(cap, "capability_node_candidates", None)
    ]
    confirmed_nodes = store.list_capability_nodes(status=CapabilityStatus.CONFIRMED)
    if not analyzed_files and not usable_captures and not confirmed_nodes:
        return {
            "status": "error",
            "error": (
                "nessun dato utile da caricare: analizza prima almeno un file "
                "(/analyze-dump-<id> o /analyze-js-<id>), una capture rapida, "
                "oppure abbi almeno una capacità CONFIRMED in una hunt precedente."
            ),
        }

    target = (
        f"Tutti i dati del progetto ({len(analyzed_files)} file analizzati, "
        f"{len(usable_captures)} capture)"
    )
    hunt = HuntRun(origin="all", origin_ref="all", target=target)
    store.add_hunt(hunt)
    store.set_identity_injection_for_hunt(hunt.id, True)

    total_added: list[str] = []
    total_modified: list[str] = []
    per_file_node_counts: dict[str, int] = {}
    captures_node_counts: dict[str, int] = {}

    for uf in analyzed_files:
        if uf.id in hunt.seeded_file_ids:
            continue
        added, modified = _persist_capability_candidates(
            hunt, uf.analysis_signals or [], source_label="analysis"
        )
        total_added.extend(added)
        total_modified.extend(modified)
        per_file_node_counts[uf.id] = len(added) + len(modified)
        hunt.seeded_file_ids.append(uf.id)
        store.update_hunt(hunt)

    for cap in usable_captures:
        added, modified = _persist_capability_candidates(
            hunt, cap.capability_node_candidates, source_label="fast_capture"
        )
        total_added.extend(added)
        total_modified.extend(modified)
        captures_node_counts[cap.id] = len(added) + len(modified)

    cross_added, cross_modified = _seed_cross_hunt_capabilities(hunt)
    total_added.extend(cross_added)
    total_modified.extend(cross_modified)

    hunt.attached_file_ids = [uf.id for uf in all_files]
    store.update_hunt(hunt)

    if total_added or total_modified:
        logger.info(
            "hunt %s (/hunt-from-all): seed da %d file analizzati, %d capture e "
            "memoria cross-hunt -> %d nodi nuovi + %d aggiornati",
            hunt.id, len(analyzed_files), len(usable_captures),
            len(total_added), len(total_modified),
        )
        planner.notify_graph_updated(
            hunt.id, added_node_ids=total_added, modified_node_ids=total_modified
        )

    dump_digest_section = ""
    if settings.dump_signals_enabled and analyzed_files:
        dump_result = dump_signals_pass(hunt_id=hunt.id, files=analyzed_files)
        if dump_result is not None:
            dump_added, dump_modified = _persist_capability_candidates(
                hunt, dump_result["candidates"], source_label="dump_signals"
            )
            if dump_added or dump_modified:
                total_added.extend(dump_added)
                total_modified.extend(dump_modified)
                planner.notify_graph_updated(
                    hunt.id, added_node_ids=dump_added, modified_node_ids=dump_modified
                )
            dump_digest = dump_result["digest"]
            segnali_lines = [
                f"- [{s['categoria']}] {s['target']} (conf {s['confidenza']:.2f}): "
                f"\"{s['citazione'][:120]}\""
                + (f" - {s['nota']}" if s.get("nota") else "")
                for s in dump_digest.get("segnali", [])
            ]
            dump_digest_section = (
                "\n\nPRE-FILTRO dump_signals (micro-giudici su "
                f"{dump_digest.get('items_total', 0)} item dei file caricati, "
                "citazioni VERBATIM validate in codice):\n"
                + ("\n".join(segnali_lines) if segnali_lines else "nessun segnale verificato")
            )
            if dump_digest.get("_notice"):
                dump_digest_section += "\n" + dump_digest["_notice"]

    context_section = _all_data_context_section(
        hunt=hunt,
        analyzed_files=analyzed_files,
        pending_files=pending_files,
        usable_captures=usable_captures,
        per_file_node_counts=per_file_node_counts,
        captures_node_counts=captures_node_counts,
        cross_hunt_seeded=len(cross_added) + len(cross_modified),
    )

    store.replace_hunt_messages(hunt.id, [
        ChatMessage(role="system", content=HUNT_SYSTEM_PROMPT),
        ChatMessage(
            role="user",
            content=(
                "Questa hunt parte da TUTTI i dati utili già disponibili nel "
                "progetto (non da un singolo file).\n\n"
                f"{context_section}\n\n"
                "I nodi derivati dalle analisi sono già nel grafo di capacità "
                "(source 'analysis'/'fast_capture') e la memoria cross-hunt è "
                "importata come source 'cross_hunt': guardali con "
                "list_capability_nodes (status='open', filtra per "
                "capability_type o cerca con search; all_hunts=true mostra "
                "anche ciò che è già CONFIRMED in altre hunt). Per rileggere "
                "il contenuto: dump HTTP -> parse_uploaded_file/"
                "get_request_detail; libreria JS -> parse_js_library/"
                "get_js_chunk_detail. Non riscoprire a parole ciò che è già "
                "nel grafo e non fidarti di un nodo 'cross_hunt' senza "
                "riverificarlo sul target attuale.\n\n"
                + _capability_graph_digest(hunt.id)
                + dump_digest_section
                + "\n\nEsegui il prossimo hop utile: leggi l'output, decidi il "
                "prossimo, fermati."
            ),
        ),
    ])
    emit_event({"type": "hunt_start", "hunt_id": hunt.id, "origin": "all", "target": target})
    _bootstrap_hunt_pipelines(hunt, target)
    return _run_hunt_segment(hunt, on_reasoning)


_RECOVERABLE_PENDING_STATUSES = frozenset(
    {HuntStatus.AWAITING_OPERATION, HuntStatus.AWAITING_BATCH_APPROVAL}
)


def _recover_stale_pending_state(hunt: HuntRun) -> tuple[bool, str]:
    if hunt.status == HuntStatus.AWAITING_OPERATION:
        alive: list[str] = []
        for op_id in hunt.pending_operation_ids:
            op = store.get_operation(op_id)
            if op is not None and op.status in (
                OperationStatus.PENDING,
                OperationStatus.RUNNING,
            ):
                alive.append(op_id)
        if alive:
            return False, (
                "la hunt ha ancora operazioni in corso ("
                + ", ".join(alive)
                + "): attendi che finiscano oppure usa /hunt-stop prima di riprenderla"
            )

    notes: list[str] = []

    if hunt.pending_test_batch is not None:
        candidate_ids = set(hunt.pending_test_batch.get("candidate_ids") or [])
        closed = 0
        for cand in store.list_test_batch_candidates(hunt.id):
            if cand.id not in candidate_ids:
                continue
            if cand.status == TestBatchCandidateStatus.PROPOSED:
                cand.status = TestBatchCandidateStatus.REMOVED
                cand.result_preview = {
                    "error": "batch abbandonato: hunt ripresa dal checkpoint"
                }
            elif cand.status == TestBatchCandidateStatus.APPROVED:
                op = (
                    store.get_operation(cand.operation_id)
                    if cand.operation_id
                    else None
                )
                if op is not None and op.status == OperationStatus.DONE:
                    cand.status = TestBatchCandidateStatus.DONE
                    cand.result_preview = op.result
                else:
                    if op is not None and op.status in (
                        OperationStatus.PENDING,
                        OperationStatus.RUNNING,
                    ):
                        try:
                            request_cancel(op.id)
                        except ValueError:
                            pass
                    cand.status = TestBatchCandidateStatus.ERROR
                    cand.result_preview = {
                        "error": "batch abbandonato: hunt ripresa dal checkpoint"
                    }
            else:
                continue
            cand.updated_at = time.time()
            store.update_test_batch_candidate(cand)
            closed += 1
        if closed:
            notes.append(f"{closed} candidati del batch chiusi")

    if hunt.pending_access_matrix is not None:
        matrix_id = hunt.pending_access_matrix.get("matrix_id")
        if matrix_id:
            store.set_access_matrix_status(matrix_id, "cancelled")
        notes.append("matrice di accessi annullata")

    for op_id in list(hunt.pending_operation_ids):
        try:
            request_cancel(op_id)
        except ValueError:
            pass
        except Exception:  # noqa: BLE001
            logger.exception(
                "recupero hunt %s: cancellazione dell'operazione %s fallita",
                hunt.id, op_id,
            )

    hunt.pending_operation_ids = []
    hunt.pending_batch = None
    hunt.pending_test_batch = None
    hunt.pending_access_matrix = None
    return True, "; ".join(notes)


def reconcile_stuck_hunts() -> list[dict]:
    repaired: list[dict] = []
    for hunt in store.list_hunts():
        if hunt.status == HuntStatus.AWAITING_BATCH_APPROVAL:
            if hunt.pending_test_batch is not None:
                candidate_ids = set(
                    hunt.pending_test_batch.get("candidate_ids") or []
                )
                candidates = [
                    c
                    for c in store.list_test_batch_candidates(hunt.id)
                    if c.id in candidate_ids
                ]
                if any(
                    c.status == TestBatchCandidateStatus.PROPOSED
                    for c in candidates
                ):
                    continue
            elif hunt.pending_access_matrix is not None:
                operation_id = hunt.pending_access_matrix.get("operation_id")
                if not operation_id:
                    continue
                op = store.get_operation(operation_id)
                if op is not None and op.status in (
                    OperationStatus.PENDING,
                    OperationStatus.RUNNING,
                ):
                    continue
            else:
                continue
        elif hunt.status != HuntStatus.AWAITING_OPERATION:
            continue

        ok, note = _recover_stale_pending_state(hunt)
        if not ok:
            continue
        try:
            hunt.status = HuntStatus.PAUSED
            store.update_hunt(hunt, force_status=True)
        except Exception:  # noqa: BLE001
            logger.exception("riconciliazione hunt %s fallita", hunt.id)
            continue
        emit_event(
            {
                "type": "hunt_reconciled",
                "hunt_id": hunt.id,
                "note": note,
                "status": HuntStatus.PAUSED.value,
            }
        )
        repaired.append({"hunt_id": hunt.id, "note": note})
    return repaired


def resume_hunt_from_checkpoint(
    hunt_id: str,
    on_reasoning: Callable[[str], None] | None = None,
    checkpoint_id: str | None = None,
) -> dict:
    
    hunt = store.get_hunt(hunt_id)
    if hunt is None:
        return {"status": "error", "error": f"hunt '{hunt_id}' non trovata"}

    recoverable_pending = hunt.status in _RECOVERABLE_PENDING_STATUSES
    if hunt.status not in (
        HuntStatus.PAUSED,
        HuntStatus.ERROR,
        HuntStatus.STOPPED,
        HuntStatus.DONE,
    ) and not recoverable_pending:
        return {
            "status": "error",
            "error": (
                f"la hunt '{hunt_id}' non è in uno stato ripartibile (stato attuale: "
                f"{hunt.status.value}): può essere ripresa con /hunt-continue da "
                "'paused' (legacy), 'error', 'stopped', 'done', oppure dagli stati "
                "pendenti recuperabili 'awaiting_operation'/'awaiting_batch_approval' "
                "quando non c'è più lavoro in corso."
            ),
        }

    explicit_checkpoint: HuntCheckpoint | None = None
    if checkpoint_id is not None:
        explicit_checkpoint = store.get_hunt_checkpoint(checkpoint_id)
        if explicit_checkpoint is None or explicit_checkpoint.hunt_id != hunt_id:
            return {
                "status": "error",
                "error": f"checkpoint '{checkpoint_id}' non trovato per la hunt '{hunt_id}'",
            }

    recovery_note = ""
    if recoverable_pending:
        ok, recovery_note = _recover_stale_pending_state(hunt)
        if not ok:
            return {"status": "error", "error": recovery_note}
        emit_event(
            {
                "type": "hunt_recovered",
                "hunt_id": hunt.id,
                "from_status": hunt.status.value,
                "note": recovery_note,
            }
        )

    hunt.status_before_resume = hunt.status
    was_reopened_after_done = hunt.status_before_resume == HuntStatus.DONE

    checkpoint = explicit_checkpoint or (
        store.get_hunt_checkpoint(hunt.last_checkpoint_id) if hunt.last_checkpoint_id else None
    )

    if explicit_checkpoint is not None:
        hunt.pending_operation_ids = []
        hunt.pending_batch = None
        hunt.pending_test_batch = None
        hunt.pending_access_matrix = None
        hunt.iteration = explicit_checkpoint.iteration
        hunt.last_checkpoint_id = explicit_checkpoint.id

        resume_message = (
            f"ATTENZIONE: l'operatore ha scelto di riprendere questa hunt sul target "
            f"'{hunt.target}' da un checkpoint esplicito (non necessariamente l'ultimo), "
            f"salvato all'iterazione {explicit_checkpoint.iteration}:\n\n"
            f"{explicit_checkpoint.summary}"
        )
        resume_message += (
            "\n\n" + _capability_graph_digest(hunt.id)
            + "\n(Il grafo non viene arrotolato indietro: può includere nodi osservati "
            "DOPO questo checkpoint. Il dettaglio dei singoli nodi si interroga con "
            "list_capability_nodes.)"
        )
        resume_message += (
            "\n\nContinua da qui: qualunque passo proposto o operazione in attesa dopo "
            "questo checkpoint è stato scartato, non riprenderà da sola."
        )
        store.replace_hunt_messages(hunt.id, [
            ChatMessage(role="system", content=HUNT_SYSTEM_PROMPT),
            ChatMessage(role="user", content=resume_message),
        ])

    elif was_reopened_after_done:
        seed = checkpoint.summary if checkpoint else "(nessun checkpoint precedente disponibile)"
        graph_digest = _capability_graph_digest(hunt.id)

        resume_message = (
            f"ATTENZIONE: questa hunt sul target '{hunt.target}' era stata DICHIARATA "
            "CONCLUSA dal modello (vedi la sintesi finale qui sotto, già salvata come "
            f"checkpoint). L'operatore ha scelto di riaprirla manualmente "
            f"all'iterazione {hunt.iteration}.\n\n"
            f"Sintesi finale precedente:\n\n{seed}\n\n"
            f"{graph_digest}\n\n"
            "Se nel grafo resta qualcosa di open/testing, esegui il prossimo hop utile "
            "(interroga il grafo con list_capability_nodes quando ti serve): esegui il "
            "prossimo hop, leggi l'output, fermati."
        )
        store.replace_hunt_messages(hunt.id, [
            ChatMessage(role="system", content=HUNT_SYSTEM_PROMPT),
            ChatMessage(role="user", content=resume_message),
        ])

    elif checkpoint is not None:
        store.replace_hunt_messages(hunt.id, _build_resume_seed_messages(hunt, checkpoint))

    else:
        store.replace_hunt_messages(hunt.id, [
            ChatMessage(role="system", content=HUNT_SYSTEM_PROMPT),
            ChatMessage(
                role="user",
                content=(
                    f"Riprendi la hunt sul target '{hunt.target}': nessun checkpoint "
                    "precedente disponibile, valuta tu stesso da dove ripartire "
                    "interrogando il grafo di capacità (se presente) con "
                    "list_capability_nodes."
                ),
            ),
        ])

    hunt.status_before_resume = None
    hunt.status = HuntStatus.RUNNING
    store.update_hunt(hunt, force_status=True)
    emit_event({
        "type": "hunt_resume",
        "hunt_id": hunt.id,
        "checkpoint_id": checkpoint.id if checkpoint else None,
        "recovered_from": recovery_note or None,
    })
    return _run_hunt_segment(hunt, on_reasoning)


def resume_hunt_after_operation(
    finished_operation: Operation, on_reasoning: Callable[[str], None] | None = None
) -> dict:
    
    hunt = store.get_hunt(finished_operation.hunt_id or "")
    if hunt is None:
        logger.warning(
            "Operation %s ha hunt_id=%s ma nessuna hunt corrispondente in store",
            finished_operation.id, finished_operation.hunt_id,
        )
        return {"status": "error", "error": "hunt non trovata"}

    try:
        if hunt.status == HuntStatus.STOPPED:
            logger.info(
                "Operation %s per hunt %s conclusa dopo lo stop della hunt: risultato scartato, "
                "nessuna ripartenza del loop.",
                finished_operation.id, hunt.id,
            )
            return {"status": "stopped", "hunt_id": hunt.id}

        if hunt.pending_test_batch is not None:
            candidate_ids = hunt.pending_test_batch["candidate_ids"]
            candidates = [
                c
                for c in store.list_test_batch_candidates(hunt.id)
                if c.id in candidate_ids
            ]
            candidate = next(
                (c for c in candidates if c.operation_id == finished_operation.id),
                None,
            )
            if candidate is None:
                finished_tc_id = finished_operation.tool_call_id or ""
                if "::" in finished_tc_id:
                    suffix_id = finished_tc_id.rsplit("::", 1)[-1]
                    candidate = next(
                        (c for c in candidates if c.id == suffix_id), None
                    )
            if candidate is not None:
                if candidate.status not in (
                    TestBatchCandidateStatus.DONE,
                    TestBatchCandidateStatus.ERROR,
                ):
                    if finished_operation.status == OperationStatus.DONE:
                        candidate.status = TestBatchCandidateStatus.DONE
                        candidate.result_preview = finished_operation.result
                    else:
                        candidate.status = TestBatchCandidateStatus.ERROR
                        candidate.result_preview = {
                            "error": (
                                f"Operation conclusa con stato '{finished_operation.status.value}' "
                                "invece di 'done'"
                            )
                        }
                    candidate.operation_id = finished_operation.id
                    candidate.updated_at = time.time()
                    store.update_test_batch_candidate(candidate)
                emit_event(
                    {
                        "type": "hunt_test_batch_item_update",
                        "hunt_id": hunt.id,
                        "candidate": candidate.model_dump(),
                    }
                )
                result = _maybe_resolve_test_batch(hunt, on_reasoning)
                return result or {"status": "awaiting_batch_approval", "hunt_id": hunt.id}

        if hunt.pending_access_matrix is not None:
            pending_matrix = hunt.pending_access_matrix
            execution_op_id = pending_matrix.get("operation_id")
            finished_tc_id = finished_operation.tool_call_id or ""
            original_tc_id = pending_matrix.get("tool_call_id") or ""
            is_matrix_execution = execution_op_id == finished_operation.id or (
                execution_op_id is None
                and bool(original_tc_id)
                and finished_tc_id == f"{original_tc_id}::exec"
            )
            if is_matrix_execution:
                matrix_id = pending_matrix["matrix_id"]
                if finished_operation.status == OperationStatus.DONE:
                    store.set_access_matrix_status(matrix_id, "done")
                    result = finished_operation.result
                else:
                    store.set_access_matrix_status(matrix_id, "error")
                    result = {
                        "error": (
                            f"Operation conclusa con stato '{finished_operation.status.value}' "
                            "invece di 'done'"
                        )
                    }
                emit_event(
                    {
                        "type": "hunt_operation_resolved",
                        "hunt_id": hunt.id,
                        "operation_id": finished_operation.id,
                        "operation_status": finished_operation.status.value,
                    }
                )
                return _resolve_access_matrix(hunt, result, on_reasoning)

        if hunt.pending_batch is not None and finished_operation.id in hunt.pending_batch.get(
            "op_id_to_target", {}
        ):
            # Lock per-hunt (bugfix race condition): N Operation dello stesso
            with store.get_hunt_lock(hunt.id):
                target = hunt.pending_batch["op_id_to_target"][finished_operation.id]
                if finished_operation.status == OperationStatus.DONE:
                    hunt.pending_batch["results"][target] = finished_operation.result
                else:
                    hunt.pending_batch["results"][target] = {
                        "error": f"Operation conclusa con stato '{finished_operation.status.value}' invece di 'done'"
                    }

                if finished_operation.id in hunt.pending_operation_ids:
                    hunt.pending_operation_ids.remove(finished_operation.id)
                store.update_hunt(hunt)

                still_waiting = bool(hunt.pending_operation_ids)
                batch_for_triage = None
                if not still_waiting:
                    batch = hunt.pending_batch
                    aggregated: dict = dict(batch["results"])
                    if batch.get("truncated_from"):
                        aggregated["_notice"] = (
                            f"batch troncato a {settings.hunt_batch_max_targets} target "
                            f"(richiesti {batch['truncated_from']}): i target in eccesso "
                            "non sono stati processati, eventualmente ripetili in una "
                            "chiamata successiva."
                        )
                    if getattr(settings, "triage_recon_enabled", False):
                        batch_for_triage = (
                            batch["tool_call_id"],
                            batch["tool_name"],
                            aggregated,
                        )
                        hunt.pending_batch = None
                        hunt.pending_operation_ids = []
                        hunt.status = HuntStatus.RUNNING
                        store.update_hunt(hunt)
                    else:
                        store.add_hunt_message(
                            hunt.id,
                            ChatMessage(
                                role="tool",
                                tool_call_id=batch["tool_call_id"],
                                name="propose_recon_batch",
                                content=_serialize_tool_result(aggregated),
                            ),
                        )
                        hunt.pending_batch = None
                        hunt.pending_operation_ids = []
                        hunt.status = HuntStatus.RUNNING
                        store.update_hunt(hunt)

            emit_event(
                {
                    "type": "hunt_operation_resolved",
                    "hunt_id": hunt.id,
                    "operation_id": finished_operation.id,
                    "operation_status": finished_operation.status.value,
                }
            )

            if still_waiting:
                return {
                    "status": "awaiting_operation",
                    "hunt_id": hunt.id,
                    "operation_id": finished_operation.id,
                }

            if batch_for_triage is not None:
                triage_tool_call_id, triage_tool_name, triage_aggregated = batch_for_triage
                digest = triage_recon_batch_digest(
                    hunt_id=hunt.id,
                    tool_name=triage_tool_name,
                    aggregated_results=triage_aggregated,
                )
                if digest is not None:
                    triage_content = _serialize_tool_result(digest)
                else:
                    triage_content = _serialize_tool_result(triage_aggregated)
                store.add_hunt_message(
                    hunt.id,
                    ChatMessage(
                        role="tool",
                        tool_call_id=triage_tool_call_id,
                        name="propose_recon_batch",
                        content=triage_content,
                    ),
                )

            _maybe_run_pending_capability_analysis(hunt)

            if _checkpoint_due(hunt):
                checkpoint_result = _write_checkpoint_and_continue(hunt)
                if checkpoint_result is not None:
                    return checkpoint_result
            return _run_hunt_segment(hunt, on_reasoning)

        store.add_hunt_message(
            hunt.id,
            ChatMessage(
                role="tool",
                tool_call_id=finished_operation.tool_call_id,
                name=finished_operation.tool_name,
                content=_serialize_tool_result(finished_operation.result),
            ),
        )
        hunt.pending_operation_ids = []
        hunt.status = HuntStatus.RUNNING
        store.update_hunt(hunt)
        emit_event(
            {
                "type": "hunt_operation_resolved",
                "hunt_id": hunt.id,
                "operation_id": finished_operation.id,
                "operation_status": finished_operation.status.value,
            }
        )

        _maybe_run_pending_capability_analysis(hunt)

        if _checkpoint_due(hunt):
            checkpoint_result = _write_checkpoint_and_continue(hunt)
            if checkpoint_result is not None:
                return checkpoint_result
        return _run_hunt_segment(hunt, on_reasoning)
    except Exception:
        # _maybe_resolve_test_batch, _resolve_access_matrix, o persino un bug
        logger.exception(
            "Eccezione non gestita nella ripresa della hunt %s dopo l'operazione %s",
            hunt.id, finished_operation.id,
        )
        return _fail_hunt(
            hunt,
            "⚠️ Errore tecnico imprevisto nell'agente di Hunt durante la ripresa "
            "dopo un'operazione. Controlla i log del backend.",
        )


def stop_hunt(hunt_id: str) -> dict:
    hunt = store.get_hunt(hunt_id)
    if hunt is None:
        return {"status": "error", "error": f"hunt '{hunt_id}' non trovata"}

    if hunt.origin == "mass_analysis":
        try:
            from . import mass_analysis

            run = store.get_mass_analysis_run_by_hunt(hunt.id)
            if run is not None:
                mass_analysis.MassAnalysisOrchestrator.request_stop(run.id)
            else:
                hunt.status = HuntStatus.STOPPED
                hunt.pending_operation_ids = []
                store.update_hunt(hunt)
        except Exception:  # noqa: BLE001
            logger.exception("stop_hunt mass_analysis: delega fallita")
            hunt.status = HuntStatus.STOPPED
            hunt.pending_operation_ids = []
            store.update_hunt(hunt)
        emit_event({"type": "hunt_stopped", "hunt_id": hunt.id})
        return {"status": "stopped", "hunt_id": hunt.id}

    for op_id in list(hunt.pending_operation_ids):
        try:
            request_cancel(op_id)
        except ValueError:
            pass
        except Exception:  # noqa: BLE001
            logger.exception(
                "stop_hunt %s: cancellazione dell'operazione %s fallita",
                hunt_id, op_id,
            )

    hunt.status = HuntStatus.STOPPED
    hunt.pending_operation_ids = []
    hunt.pending_batch = None
    hunt.pending_test_batch = None
    hunt.pending_access_matrix = None

    try:
        store.update_hunt(hunt)
    finally:
        _bump_hunt_generation(hunt_id)

    emit_event({"type": "hunt_stopped", "hunt_id": hunt.id})
    _emit_hunt_telemetry(hunt.id)
    return {"status": "stopped", "hunt_id": hunt.id}


def _bootstrap_hunt_pipelines(hunt, target: str) -> None:
    """Esegue le pipeline di bootstrap della hunt.

    Regole:
    - se la hunt ha una pipeline associata esplicitamente, gira SOLO quella
      (l'associazione è un override dell'operatore, indipendente dal trigger);
    - altrimenti girano tutte le pipeline con ``trigger: hunt_start``.

    I risultati completi (stati, output, errori) vengono iniettati nella
    cronologia della hunt, non solo il conteggio degli step.
    """
    try:
        from .pipelines import list_pipelines, run_pipeline_sync

        assoc = store.get_kv(f"hunt.{hunt.id}.pipeline")
        names: list[str] = []
        if isinstance(assoc, str) and assoc.strip():
            names.append(assoc.strip())
        else:
            for p in list_pipelines():
                pname = p.get("name")
                if p.get("trigger") == "hunt_start" and pname and not p.get("error"):
                    names.append(pname)
        if not names:
            return

        lines: list[str] = []
        for name in names:
            try:
                ctx = run_pipeline_sync(
                    name,
                    target=target or "",
                    hunt_id=hunt.id,
                    dry_run=False,
                    on_event=emit_event,
                )
                status = getattr(ctx, "step_status", {}) or {}
                done = sum(1 for v in status.values() if v == "done")
                errors = sum(1 for v in status.values() if v == "error")
                skipped = sum(1 for v in status.values() if v == "skipped")
                digest = {
                    "run_id": getattr(ctx, "run_id", ""),
                    "status": getattr(ctx, "status", ""),
                    "error": getattr(ctx, "error", None),
                    "step_status": status,
                    "outputs": getattr(ctx, "step_outputs", {}),
                }
                rendered = json.dumps(digest, default=str, ensure_ascii=False)
                if len(rendered) > 8000:
                    rendered = rendered[:8000] + "…(troncato)"
                lines.append(
                    f"- {name} (run {getattr(ctx, 'run_id', '?')}): "
                    f"{getattr(ctx, 'status', '?')} — "
                    f"{done}/{len(status)} done, {errors} errori, {skipped} saltati\n"
                    f"  {rendered}"
                )
            except Exception as exc:  # noqa: BLE001
                logger.exception("bootstrap pipeline %s fallita", name)
                lines.append(f"- {name}: ERRORE {exc}")
        if lines:
            try:
                store.add_hunt_message(
                    hunt.id,
                    ChatMessage(
                        role="assistant",
                        content="Bootstrap pipeline:\n" + "\n".join(lines),
                    ),
                )
            except Exception:  # noqa: BLE001
                logger.exception(
                    "impossibile iniettare risultati pipeline nella hunt %s", hunt.id
                )
    except Exception:  # noqa: BLE001
        logger.exception("bootstrap pipeline fallito per hunt %s", getattr(hunt, "id", "?"))
