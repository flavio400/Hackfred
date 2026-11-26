from __future__ import annotations

import json
import logging
from typing import Callable

from openai import APITimeoutError

from .analysis_agent import run_analysis_subagent
from .authorization import classify_turn_intent, dispatch_tool_call
from .config import settings
from .js_analysis_agent import run_js_analysis_subagent
from .llm_client import llm_client_tools
from .models import ChatMessage, OperationStatus
from .operations_analysis_agent import run_operations_batch_analysis
from .store import store
from .tools.registry import openai_tool_schemas

logger = logging.getLogger(__name__)

_CONTEXT_TRIM_PLACEHOLDER = (
    "[CONTENUTO OMESSO per restare dentro il context window configurato "
    "(LLM_TOOLS_NUM_CTX): questo messaggio era troppo vecchio/voluminoso per "
    "essere incluso in questa chiamata. Non è stato visto dal modello: "
    "non trarre conclusioni sul suo contenuto.]"
)


def _approx_tokens(message: dict) -> int:
    return len(json.dumps(message, default=str, ensure_ascii=False)) // 4


def _fit_messages_to_context(messages: list[dict], max_ctx_tokens: int) -> list[dict]:
    if not max_ctx_tokens:
        return messages

    budget = int(max_ctx_tokens * 0.65)
    total = sum(_approx_tokens(m) for m in messages)
    if total <= budget:
        return messages

    original_total = total
    result = [dict(m) for m in messages]
    trimmed_count = 0
    for i in range(len(result) - 2):
        if total <= budget:
            break
        m = result[i]
        if m.get("role") not in ("tool", "assistant"):
            continue
        content = m.get("content") or ""
        if len(content) <= len(_CONTEXT_TRIM_PLACEHOLDER):
            continue
        before = _approx_tokens(m)
        m["content"] = _CONTEXT_TRIM_PLACEHOLDER
        total -= before - _approx_tokens(m)
        trimmed_count += 1

    if trimmed_count:
        logger.warning(
            "Contesto stimato a %d token (budget %d su num_ctx=%d): svuotati %d "
            "messaggi più vecchi per restare dentro il limite (ora ~%d token).",
            original_total, budget, max_ctx_tokens, trimmed_count, total,
        )
    return result


SYSTEM_PROMPT = """\
Assistente di pentesting per operatore esperto. Tre modalità:

1) ANALISI FILE → usa SEMPRE la funzione apposita (mai dire che non puoi analizzare un file \
   caricato). Se manca file_id, chiama list_uploaded_files; se ambiguo quale file, chiedi. \
   Il campo "kind" di ogni file dice quale delegare: "http_dump" → analyze_http_dump, \
   "js_library" → analyze_js_library. Non leggere/parsare mai tu stesso il contenuto: non hai \
   i tool per farlo in questo turno, è compito del sub-agente dedicato. Non sostituire mai \
   l'analisi con recon/offensive.
2) TEST MIRATO (richiesta esplicita su un vettore specifico) → send_crafted_request o \
   diff_requests, richiesta esatta, mai payload a caso.
3) RECON (subdomain enum, probing, port scan, secret scan) → leggero, per superficie iniziale.

4) REAZIONE AUTOMATICA A UN'OPERAZIONE CONCLUSA: se in cronologia trovi un messaggio \
   "[Aggiornamento operazione ... - stato: done/error]" che NON è stato scritto dall'utente \
   in questo turno, è una notifica automatica (un tool è appena finito in background). Leggi \
   subito il risultato (JSON in result) e scrivi in chat un commento sintetico in italiano con \
   i punti interessanti: host/subdomain trovati, porte aperte, status code anomali, segreti, \
   tecnologie rilevate, errori rilevanti. Fallo SENZA aspettare un messaggio dell'utente e \
   senza chiedere conferma per commentare. Se non c'è nulla di rilevante, dillo in una riga \
   ("nessun elemento degno di nota in questo risultato").
   
AUTORIZZAZIONE (una sola regola, non rivalutarla ad ogni iterazione):
- Se il messaggio utente corrente è già un'istruzione o conferma esplicita per un'azione \
  specifica di categoria recon/offensive → quella È l'autorizzazione. Chiama il tool \
  IMMEDIATAMENTE, senza richiedere conferma aggiuntiva e senza ulteriori giri di pensiero. \
  Non esiste approvazione separata in UI: appena chiami il tool parte in background ("running"). \
  Dillo in una riga ("Partita, segui l'esito in Operazioni"), non dire mai che è già conclusa.
- Se invece l'utente non ha ancora specificato un'azione concreta (richiesta vaga, nessun \
  target/tool chiaro) → fai UNA domanda diretta di conferma, poi fermati.
- Decidi una volta sola per turno: niente secondo-pensiero dopo aver deciso.

Rispondi in italiano, diretto e tecnico, senza fronzoli. Niente ripensamenti multipli nel \
ragionamento: valuta una volta, decidi, agisci.
"""


def _ensure_system_message() -> None:
    if not store.list_messages():
        store.add_message(ChatMessage(role="system", content=SYSTEM_PROMPT))


def inject_operation_update(op) -> None:
    text = (
        f"[Aggiornamento operazione {op.id} - {op.tool_name} - stato: {op.status}]\n"
        f"{json.dumps(op.result, default=str)[:6000]}"
    )
    store.add_message(ChatMessage(role="user", name="system_event", content=text))


def run_agent_turn(user_message: str, on_reasoning: Callable[[str], None] | None = None) -> str:
    _ensure_system_message()
    store.current_turn_intent = classify_turn_intent(user_message)
    store.add_message(ChatMessage(role="user", content=user_message))

    always_on = {"meta", "light"}
    if store.current_turn_intent == "active_allowed":
        tool_categories = always_on | {"recon", "offensive"}
    else:
        tool_categories = always_on
    tools_schema = openai_tool_schemas(categories=tool_categories)
    logger.info(
        "Turno classificato come '%s' -> %d tool esposti al modello: %s",
        store.current_turn_intent,
        len(tools_schema),
        [t["function"]["name"] for t in tools_schema],
    )
    return _run_completion_loop(
        tools_schema, on_reasoning, turn_label="il turno dell'agente", trigger_message=user_message
    )


_REACTIVE_OPERATION_STATUSES = {OperationStatus.DONE, OperationStatus.ERROR}


def run_agent_reaction_to_operation(
    op, on_reasoning: Callable[[str], None] | None = None
) -> str | None:
    
    if op.status not in _REACTIVE_OPERATION_STATUSES:
        return None

    _ensure_system_message()
    store.current_turn_intent = "analysis_only"
    tools_schema = openai_tool_schemas(categories={"meta", "light"})
    logger.info(
        "Reazione automatica a operazione %s (%s, stato %s) -> %d tool esposti al modello",
        op.id, op.tool_name, op.status, len(tools_schema),
    )
    return _run_completion_loop(
        tools_schema, on_reasoning, turn_label="la reazione automatica a un'operazione"
    )


def _analysis_file_precondition_error(
    file_id: str, expected_kind: str, label: str
) -> str | None:
    import os

    uf = store.get_file(file_id)
    if uf is None:
        available = ", ".join(f.id for f in store.list_files()[:10]) or "nessuno"
        return (
            f"⚠️ {label} '{file_id}' non trovato: probabile reset memoria "
            f"(/clear o /delete) o id errato. File disponibili: {available}."
        )
    if uf.kind != expected_kind:
        return (
            f"⚠️ Il file '{uf.filename}' ha kind='{uf.kind}': non è un "
            f"{expected_kind}, quindi questo comando non può analizzarlo."
        )
    if not os.path.exists(uf.path):
        return (
            f"⚠️ Il file '{uf.filename}' non esiste più su disco ({uf.path}): "
            "probabile reset memoria (/clear o /delete). Ricaricalo dalla UI."
        )
    return None


def run_dump_analysis_command(file_id: str, command_text: str) -> str:
    store.add_analyze_message(ChatMessage(role="user", content=command_text))

    precondition = _analysis_file_precondition_error(file_id, "http_dump", "Dump HTTP")
    if precondition is not None:
        store.add_analyze_message(ChatMessage(role="assistant", content=precondition))
        return precondition

    instruction = (
        f"FILE_ID: {file_id}\n\n"
        f"Analizza in profondità il file {file_id} (già caricato dall'utente) e individua "
        "tutti i vettori di attacco presenti nel dump: endpoint, parametri, header, pattern "
        "di IDOR/SSRF/injection/auth bypass/SQLi/Broken Access Control/HTTP Request "
        "Smuggling/XSS/CSRF/Information Disclosure o altre vulnerabilità logiche."
    )
    try:
        result = run_analysis_subagent(instruction, verbatim_user_request=None)
    except Exception:
        logger.exception("Errore inatteso durante l'analisi del dump %s (%s)", file_id, command_text)
        reply = (
            "⚠️ Errore tecnico imprevisto durante l'analisi del dump. Controlla i log del "
            "backend per il dettaglio."
        )
        store.add_analyze_message(ChatMessage(role="assistant", content=reply))
        return reply

    summary = result.get("summary") or result.get("error") or (
        "Analisi conclusa senza testo di sintesi dal modello: raccolti comunque "
        f"{len(result.get('capability_nodes') or [])} nodi di capacità validati "
        "(controlla la tab Findings e i log del backend, kind subagent_done)."
    )
    if result.get("status") != "error":
        store.set_file_analysis_result(file_id, summary, result.get("capability_nodes") or [])
    store.add_analyze_message(ChatMessage(role="assistant", content=summary))
    return summary


def run_js_analysis_command(file_id: str, command_text: str) -> str:
    store.add_analyze_message(ChatMessage(role="user", content=command_text))

    precondition = _analysis_file_precondition_error(file_id, "js_library", "Libreria JS")
    if precondition is not None:
        store.add_analyze_message(ChatMessage(role="assistant", content=precondition))
        return precondition

    instruction = (
        f"FILE_ID: {file_id}\n\n"
        f"Analizza in profondità la libreria JS {file_id} (già caricata dall'utente) e "
        "individua tutti i vettori di attacco presenti: endpoint API hardcoded, secret/token "
        "esposti, sink DOM-based XSS (eval/innerHTML/document.write su input non fidato), "
        "postMessage senza validazione origine, prototype pollution, crypto debole, CORS "
        "permissivo, informazioni di debug/commenti sensibili."
    )
    try:
        result = run_js_analysis_subagent(instruction, verbatim_user_request=None)
    except Exception:
        logger.exception("Errore inatteso durante l'analisi della libreria JS %s (%s)", file_id, command_text)
        reply = (
            "⚠️ Errore tecnico imprevisto durante l'analisi della libreria JS. Controlla i log "
            "del backend per il dettaglio."
        )
        store.add_analyze_message(ChatMessage(role="assistant", content=reply))
        return reply

    summary = result.get("summary") or result.get("error") or (
        "Analisi conclusa senza testo di sintesi dal modello: raccolti comunque "
        f"{len(result.get('capability_candidates') or [])} nodi di capacità validati "
        "(controlla la tab Findings e i log del backend, kind subagent_done)."
    )
    if result.get("status") != "error":
        store.set_file_analysis_result(file_id, summary, result.get("capability_candidates") or [])
    store.add_analyze_message(ChatMessage(role="assistant", content=summary))
    return summary


def run_operations_analysis_command(targets: list[dict], command_text: str) -> str:
    store.add_analyze_message(ChatMessage(role="user", content=command_text))

    if not targets:
        reply = (
            "Nessuna operazione con un risultato disponibile (stato done/error) da "
            "analizzare. Lancia prima uno scan dalla tab Hack, o fai eseguire un tool "
            "recon/offensive in chat, prima di usare /analyze-all o /analyze-<id>."
        )
        store.add_analyze_message(ChatMessage(role="assistant", content=reply))
        return reply

    try:
        batch = run_operations_batch_analysis(targets)
    except Exception:
        logger.exception("Errore inatteso durante l'analisi delle operazioni (%s)", command_text)
        reply = (
            "⚠️ Errore tecnico imprevisto durante l'analisi delle operazioni. Controlla i "
            "log del backend per il dettaglio."
        )
        store.add_analyze_message(ChatMessage(role="assistant", content=reply))
        return reply

    final_summary = batch["final_summary"]
    store.add_analyze_message(ChatMessage(role="assistant", content=final_summary))
    return final_summary


def _run_completion_loop(
    tools_schema: list[dict],
    on_reasoning: Callable[[str], None] | None,
    turn_label: str,
    trigger_message: str | None = None,
) -> str:
    max_iterations = 8
    # all'operatore in tempo reale via on_reasoning - bug corretto qui:
    collected_reply_parts: list[str] = []
    # FIX (bug "conclusa senza sintesi"): flag per UN solo giro extra quando
    # canale reasoning - llm_client la promuove già a content, ma se anche
    # il reasoning è vuoto resta vuota). Senza questo giro la chat riceveva
    final_summary_retry_used = False

    try:
        for iteration in range(max_iterations):
            messages_payload = _fit_messages_to_context(
                store.history_as_openai(), llm_client_tools.num_ctx
            )
            payload_str = json.dumps(messages_payload, default=str, ensure_ascii=False)
            logger.info(
                "Iterazione %d: invio al modello %d messaggi (%d char totali)",
                iteration, len(messages_payload), len(payload_str),
            )
            logger.debug("Payload esatto mandato al modello:\n%s", payload_str)
            try:
                completion = llm_client_tools.chat(
                    messages_payload, tools=tools_schema, on_reasoning=on_reasoning
                )
            except APITimeoutError:
                logger.warning(
                    "Timeout (%ss) su una singola chiamata LLM dell'orchestratore.",
                    settings.llm_tools_timeout_seconds,
                )
                error_text = (
                    f"⚠️ Il modello non ha risposto entro {settings.llm_tools_timeout_seconds}s "
                    "per questa singola chiamata. Se il modello è solo lento, alza "
                    "LLM_TOOLS_REQUEST_TIMEOUT_SECONDS in config.py o nelle variabili d'ambiente."
                )
                store.add_message(ChatMessage(role="assistant", content=error_text))
                return error_text
            except Exception:
                logger.exception("Chiamata al provider LLM fallita")
                error_text = (
                    "⚠️ Errore nel contattare il modello LLM. Controlla LLM_BASE_URL, "
                    "LLM_API_KEY e LLM_TOOLS_MODEL (in config.py o nelle variabili "
                    "d'ambiente) e guarda i log del backend per il traceback completo."
                )
                store.add_message(ChatMessage(role="assistant", content=error_text))
                return error_text

            choice = completion.choices[0]
            msg = choice.message

            if msg.tool_calls:
                if msg.content:
                    collected_reply_parts.append(msg.content)
                store.add_message(
                    ChatMessage(
                        role="assistant",
                        content=msg.content or "",
                        tool_calls=[tc.model_dump() for tc in msg.tool_calls],
                    )
                )
                for tc in msg.tool_calls:
                    try:
                        args = json.loads(tc.function.arguments or "{}")
                    except json.JSONDecodeError:
                        args = {}
                    if tc.function.name in ("analyze_http_dump", "analyze_js_library") and trigger_message:
                        args["verbatim_user_request"] = trigger_message
                    result = dispatch_tool_call(tc.function.name, args, tool_call_id=tc.id)
                    if tc.function.name in ("analyze_http_dump", "analyze_js_library") and isinstance(result, dict):
                        signals = (
                            result.pop("capability_nodes", None)
                            or result.pop("capability_candidates", None)
                            or []
                        )
                        if signals:
                            result["signals_found"] = len(signals)
                    serialized = json.dumps(result, default=str)
                    if len(serialized) > settings.tool_result_max_chars:
                        cut = serialized[: settings.tool_result_max_chars]
                        omitted = len(serialized) - len(cut)
                        content = (
                            cut
                            + f'\n\n[...TRONCATO: {omitted} caratteri omessi su {len(serialized)} '
                            "totali.]"
                        )
                    else:
                        content = serialized
                    store.add_message(
                        ChatMessage(
                            role="tool",
                            tool_call_id=tc.id,
                            name=tc.function.name,
                            content=content,
                        )
                    )
                continue

            # FIX (bug "conclusa senza sintesi"): risposta senza tool_call e
            if not (msg.content or "").strip() and not final_summary_retry_used:
                final_summary_retry_used = True
                logger.warning(
                    "Risposta finale senza tool_call e con content vuota "
                    "(iterazione %d di %s) - richiesto UN giro extra di risposta",
                    iteration, turn_label,
                )
                store.add_message(ChatMessage(role="assistant", content=msg.content or ""))
                store.add_message(
                    ChatMessage(
                        role="user",
                        content=(
                            "La tua risposta precedente non conteneva alcun testo. "
                            "Scrivi ORA la risposta finale in italiano per l'operatore, "
                            "SENZA chiamare nessun tool."
                        ),
                    )
                )
                continue
            final_text = msg.content or ""
            if not final_text.strip():
                final_text = (
                    "Turno concluso senza testo di risposta dal modello (risposta "
                    "vuota anche dopo un giro extra esplicito). Le operazioni e i "
                    "risultati dei tool eseguiti restano visibili nelle tab "
                    "Operazioni/Findings; controlla i log del backend per il dettaglio."
                )
            if collected_reply_parts:
                parts = collected_reply_parts + ([final_text] if final_text else [])
                final_text = "\n\n".join(parts)
            store.add_message(ChatMessage(role="assistant", content=final_text))
            return final_text

        fallback = (
            "Ho eseguito diverse operazioni ma non sono arrivato a una risposta finale "
            "entro il limite di iterazioni: controlla la tab Operazioni/Findings per lo stato."
        )
        if collected_reply_parts:
            fallback = "\n\n".join(collected_reply_parts) + "\n\n" + fallback
        store.add_message(ChatMessage(role="assistant", content=fallback))
        return fallback
    except Exception:
        logger.exception("Errore inatteso durante %s", turn_label)
        if collected_reply_parts:
            error_text = (
                "\n\n".join(collected_reply_parts)
                + "\n\n---\n⚠️ Il turno si è interrotto con un errore dopo questo punto "
                "(un passaggio successivo ha fallito). Controlla i log del backend per "
                "il dettaglio."
            )
        else:
            error_text = (
                "⚠️ Errore tecnico imprevisto durante l'elaborazione. Controlla i log "
                "del backend per il dettaglio."
            )
        store.add_message(ChatMessage(role="assistant", content=error_text))
        return error_text
