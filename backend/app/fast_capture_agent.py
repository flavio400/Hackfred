from __future__ import annotations

import json
import logging
import threading
import time
from typing import Optional

from openai import APITimeoutError
from pydantic import ValidationError

from .analysis_agent import REPORT_CAPABILITY_NODES_TOOL_SCHEMA
from .config import settings
from .events import emit_event
from .llm_client import llm_client_fast_capture
from .models import (
    CapabilityNode,
    CapabilityStatus,
    CapabilityType,
    HttpCapabilityNodeCandidate,
    RawCapture,
    TechniqueSuggestionFromCapture,
)
from .store import store
from .technique_library import node_has_no_matching_technique

logger = logging.getLogger(__name__)


_current_lock = threading.Lock()
_current_capture: Optional[RawCapture] = None
_current_started_at: Optional[float] = None


def get_currently_analyzing() -> Optional[dict]:
    with _current_lock:
        if _current_capture is None:
            return None
        return {
            "capture_id": _current_capture.id,
            "source_path": _current_capture.source_path,
            "file_mtime": _current_capture.file_mtime,
            "started_at": _current_started_at,
        }


def _set_currently_analyzing(capture: Optional[RawCapture]) -> None:
    global _current_capture, _current_started_at
    with _current_lock:
        _current_capture = capture
        _current_started_at = time.time() if capture is not None else None


_REPORT_RECURRING_PATTERN_SCHEMA = {
    "type": "function",
    "function": {
        "name": "report_recurring_pattern_candidate",
        "description": (
            "Segnala UN pattern che questo testo suggerisce come ricorrente/degno "
            "di una tecnica propria, per cui NESSUNA Technique della libreria attuale "
            "sembra avere una precondition applicabile. Resta un SUGGERIMENTO: verrà "
            "verificato in codice contro techniques.yaml prima di essere accettato "
            "(un suggerimento per cui una tecnica esistente copre già il pattern viene "
            "scartato automaticamente, senza penalità per te) - puoi quindi proporre "
            "con una soglia ragionevole, non devi essere certo al 100%, ma non "
            "proporre per OGNI capability_type che registri con report_capability_nodes: "
            "solo quando il pattern ti sembra DAVVERO non coperto dalle classi comuni "
            "(file_read/file_write/ssrf/sqli/xxe/command_injection/path_traversal/"
            "credential_leak/rce/priv_esc/open_redirect/cors_misconfig/jwt_forge/"
            "race_condition/xss_stored/info_disclosure/idor/auth_bypass/"
            "deserialize_untrusted). Chiamalo zero o più volte, mai obbligatorio."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "suggestions": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "capability_type": {
                                "type": "string",
                                "enum": [t.value for t in CapabilityType],
                                "description": (
                                    "la classe ESISTENTE più vicina al pattern osservato "
                                    "(usata solo per la verifica deterministica contro "
                                    "techniques.yaml, non significa che il pattern sia "
                                    "già ben coperto da quella classe)"
                                ),
                            },
                            "params": {
                                "type": "object",
                                "additionalProperties": {"type": "string"},
                                "description": "dettagli concreti dell'istanza osservata",
                            },
                            "pattern_description": {
                                "type": "string",
                                "description": (
                                    "cosa si ripete e perché ti sembra non coperto dalla "
                                    "libreria attuale - sintesi, non prova letterale"
                                ),
                            },
                            "supporting_excerpt": {
                                "type": "string",
                                "description": (
                                    "frammento LETTERALE copiato ESATTAMENTE dal testo che "
                                    "hai ricevuto in questo messaggio, mai parafrasato o "
                                    "ricostruito a memoria - un frammento che non è una "
                                    "sottostringa esatta del testo originale viene scartato"
                                ),
                            },
                            "confidence": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 5,
                                "description": "1 (debole) - 5 (molto chiaro)",
                            },
                            "confidence_reason": {
                                "type": "string",
                                "description": "perché questo livello di confidence, una frase",
                            },
                        },
                        "required": [
                            "capability_type",
                            "pattern_description",
                            "supporting_excerpt",
                            "confidence",
                            "confidence_reason",
                        ],
                    },
                },
            },
            "required": ["suggestions"],
        },
    },
}


_SYSTEM_PROMPT = """\
Sei un sub-agente di classificazione VELOCE, specializzato ESCLUSIVAMENTE nel leggere \
UN SOLO blob di testo grezzo (copia-incolla manuale dell'operatore: output di tool \
lanciati a mano, log, terminale, qualunque formato) e classificarlo. Non fai tool-calling \
su recon/exploitation, non leggi altri file, non proponi strategie d'attacco o catene \
multi-hop (quella è ricerca su grafo fatta da codice deterministico, a valle di questo \
sub-agente, su nodi che TU aiuti a registrare).

Il testo che ricevi è UN BLOB UNICO, non una lista indicizzata di richieste HTTP come nei \
dump analizzati da altri sub-agenti di questo progetto: per questo, se registri un \
CapabilityNode, l'evidence deve referenziare SEMPRE E SOLO 'request#0' (mai un altro \
indice, mai una coppia 'request#i, request#j': non esiste una seconda richiesta con cui \
confrontare). Conseguenza diretta: NON puoi mai registrare idor o auth_bypass qui (quei \
due richiedono per definizione il confronto fra due richieste distinte, che questo testo \
unico non offre) - se il testo sembra suggerire uno di questi due pattern, è materiale \
per report_recurring_pattern_candidate (sotto), non per report_capability_nodes.

ESEMPI FEW-SHOT: csrf (form senza token), dom_xss (sink JS), nosql_injection ($ne), subdomain_takeover (CNAME dangling), cloud_key_exposure (chiave in testo).

REGOLA ANTI-INVENZIONE (vincolante, non un suggerimento): ogni frammento che citi come \
evidence o supporting_excerpt deve essere copiato LETTERALMENTE, carattere per carattere, \
dal testo che hai ricevuto in questo messaggio - mai parafrasato, mai un esempio da \
manuale, mai "ricostruito a memoria". Un frammento che non è una sottostringa ESATTA del \
testo originale viene scartato automaticamente da una verifica in codice, non solo \
disapprovato: non ha senso provare a indovinare una formattazione leggermente diversa, \
copia esattamente.

OUTPUT STRUTTURATO (canale primario, non opzionale):
1. Chiama report_capability_nodes con OGNI CapabilityNode che riconosci con evidenza \
chiara e letterale nel testo (quanti ne trovi, nessun limite) - capability_type deve \
essere uno dei valori ammessi dallo schema. DEVI chiamarlo ALMENO UNA VOLTA prima di \
concludere, ANCHE CON "nodes": [] se non trovi nulla: una classificazione che non chiama \
mai questo tool viene trattata come INCOMPLETA e ritentata più tardi, sprecando lavoro - \
quindi chiamalo sempre, anche solo per dichiarare esplicitamente "nessuna capacità \
osservata in questo testo".
2. Chiama report_recurring_pattern_candidate (zero o più volte, MAI obbligatorio) solo \
quando il testo suggerisce un pattern che ti sembra DAVVERO non coperto dalle classi \
comuni di CapabilityType - resta un suggerimento, verrà verificato in codice contro la \
libreria di tecniche prima di essere accettato, quindi puoi proporre con una soglia \
ragionevole senza dover essere certo.

Non esiste un canale di "finding" testuale separato da questi due tool: un capability o \
un pattern descritto solo a parole nella tua sintesi finale ma non registrato con uno dei \
due tool è invisibile al resto del sistema, che legge solo nodi strutturati.

Quando hai finito (dopo aver chiamato report_capability_nodes almeno una volta), rispondi \
con una sintesi testuale BREVE e chiara di cosa mostra questo testo, in italiano, tecnico \
e diretto: è ciò che l'operatore vedrà in forma leggibile accanto ai nodi strutturati. Se \
il testo è troncato (te lo segnalerà un avviso esplicito nel messaggio), non concludere \
con certezza sulla parte mancante: dillo nella sintesi.
"""


def _on_fast_capture_reasoning(text: str) -> None:
    emit_event({"kind": "subagent_reasoning", "agent": "fast_capture", "text": text})


def _build_user_prompt(capture: RawCapture) -> str:
    text = capture.filtered_text
    limit = settings.fast_capture_analysis_max_chars
    if len(text) > limit:
        cut = text[:limit]
        omitted = len(text) - limit
        text = (
            cut
            + f"\n\n[...TRONCATO: {omitted} caratteri omessi su {len(text)} totali. "
            "Non concludere con certezza su cosa potrebbe esserci nella parte mancante, "
            "segnalalo nella tua sintesi finale.]"
        )
    return (
        f"Capture id: {capture.id}\n"
        f"Origine (path al momento della cattura): {capture.source_path}\n"
        f"Filtri deterministici già applicati prima che tu veda questo testo: "
        f"{', '.join(capture.filters_applied) or 'nessuno'}\n\n"
        "=== TESTO DA CLASSIFICARE (già ripulito dal watcher) ===\n"
        f"{text}\n"
        "=== FINE TESTO ==="
    )


def _accept_capability_candidate(raw_node: dict, filtered_text: str) -> tuple[Optional[dict], Optional[str]]:
    try:
        candidate = HttpCapabilityNodeCandidate(**raw_node)
    except ValidationError as e:
        return None, str(e)

    if candidate.evidence.count("request#") != 1 or not candidate.evidence.startswith("request#0:"):
        return None, (
            "evidence deve referenziare SOLO 'request#0' (questa capture è un blob di "
            "testo unico, non una lista indicizzata di richieste): ricevuto "
            f"{candidate.evidence!r}. Se il pattern richiede il confronto fra due "
            "richieste distinte (es. idor/auth_bypass), non è registrabile da questo "
            "sub-agente: usa invece report_recurring_pattern_candidate."
        )

    fragment = candidate.evidence[len("request#0:"):].strip()
    if not fragment or fragment not in filtered_text:
        return None, (
            "il frammento dopo 'request#0: ' non è una sottostringa letterale del testo "
            "di questa capture - copia ESATTAMENTE dal testo ricevuto, non parafrasare"
        )

    return candidate.model_dump(), None


def _accept_technique_suggestion(raw_item: dict, filtered_text: str) -> tuple[Optional[dict], Optional[str]]:
    try:
        suggestion = TechniqueSuggestionFromCapture(**raw_item)
    except ValidationError as e:
        return None, str(e)

    if suggestion.supporting_excerpt not in filtered_text:
        return None, (
            "supporting_excerpt non è una sottostringa letterale del testo di questa "
            "capture - copia ESATTAMENTE dal testo ricevuto, non parafrasare"
        )

    try:
        ephemeral_node = CapabilityNode(
            hunt_id="__fast_capture_ephemeral_check__",
            capability_type=suggestion.capability_type,
            target="(verifica effimera fast_capture_agent, mai persistita)",
            params=dict(suggestion.params),
            status=CapabilityStatus.CONFIRMED,
        )
        not_covered = node_has_no_matching_technique(ephemeral_node)
    except Exception as exc:  # noqa: BLE001 - fail-closed: non verificabile == non accettato
        return None, f"verifica deterministica contro techniques.yaml fallita, scarto: {exc}"

    if not not_covered:
        return None, (
            "una Technique esistente ha già una precondition applicabile a questo "
            "capability_type/params: non è un candidato orfano, scarto"
        )

    return suggestion.model_dump(), None


def _analyze_one_capture(capture: RawCapture) -> dict:
    messages: list[dict] = [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": _build_user_prompt(capture)},
    ]
    collected_nodes: list[dict] = []
    collected_suggestions: list[dict] = []
    called_report_capability_nodes = False

    emit_event(
        {
            "kind": "subagent_start",
            "agent": "fast_capture",
            "model": llm_client_fast_capture.model,
            "capture_id": capture.id,
        }
    )

    for iteration in range(settings.fast_capture_analysis_max_iterations):
        emit_event(
            {
                "kind": "subagent_progress",
                "agent": "fast_capture",
                "capture_id": capture.id,
                "iteration": iteration,
                "max_iterations": settings.fast_capture_analysis_max_iterations,
            }
        )
        try:
            completion = llm_client_fast_capture.chat(
                messages,
                tools=[REPORT_CAPABILITY_NODES_TOOL_SCHEMA, _REPORT_RECURRING_PATTERN_SCHEMA],
                tool_choice="auto",
                on_reasoning=_on_fast_capture_reasoning,
            )
        except APITimeoutError:
            error_msg = (
                f"Timeout ({llm_client_fast_capture.model}, capture {capture.id}, "
                f"iterazione {iteration}): nessuna risposta entro "
                f"{settings.llm_fast_capture_timeout_seconds}s."
            )
            logger.warning("fast_capture_agent: %s", error_msg)
            emit_event({"kind": "subagent_done", "agent": "fast_capture", "capture_id": capture.id, "status": "error", "detail": error_msg})
            return {
                "status": "error", "summary": "", "error": error_msg,
                "capability_node_candidates": collected_nodes, "technique_suggestions": collected_suggestions,
            }
        except Exception as e:  # noqa: BLE001
            logger.exception("fast_capture_agent: errore sulla capture %s", capture.id)
            emit_event({"kind": "subagent_done", "agent": "fast_capture", "capture_id": capture.id, "status": "error", "detail": str(e)})
            return {
                "status": "error", "summary": "", "error": str(e),
                "capability_node_candidates": collected_nodes, "technique_suggestions": collected_suggestions,
            }

        msg = completion.choices[0].message

        if msg.tool_calls:
            messages.append(
                {
                    "role": "assistant",
                    "content": msg.content or "",
                    "tool_calls": [tc.model_dump() for tc in msg.tool_calls],
                }
            )
            for tc in msg.tool_calls:
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}

                if tc.function.name == "report_capability_nodes":
                    called_report_capability_nodes = True
                    accepted, rejected = [], []
                    for raw_node in args.get("nodes", []):
                        node, err = _accept_capability_candidate(raw_node, capture.filtered_text)
                        if node is not None:
                            accepted.append(node)
                        else:
                            rejected.append({"node": raw_node, "error": err})
                    collected_nodes.extend(accepted)
                    result = {
                        "accepted": len(accepted),
                        "rejected": rejected,
                        "total_nodes_so_far": len(collected_nodes),
                    }
                elif tc.function.name == "report_recurring_pattern_candidate":
                    accepted, rejected = [], []
                    for raw_item in args.get("suggestions", []):
                        suggestion, err = _accept_technique_suggestion(raw_item, capture.filtered_text)
                        if suggestion is not None:
                            accepted.append(suggestion)
                        else:
                            rejected.append({"suggestion": raw_item, "error": err})
                    collected_suggestions.extend(accepted)
                    result = {
                        "accepted": len(accepted),
                        "rejected": rejected,
                        "total_suggestions_so_far": len(collected_suggestions),
                    }
                else:
                    # alluca una tool call inesistente, non un bug nostro.
                    result = {"error": f"tool non disponibile per fast_capture_agent: {tc.function.name}"}

                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "name": tc.function.name,
                        "content": json.dumps(result, default=str),
                    }
                )
            continue

        summary = msg.content or ""
        if not called_report_capability_nodes:
            incomplete_msg = (
                "Il modello ha concluso senza mai chiamare report_capability_nodes "
                "(nemmeno con nodes: [] per dichiarare esplicitamente 'nessuna capacità "
                "osservata') - classificazione trattata come incompleta, ritentata più tardi."
            )
            logger.warning("fast_capture_agent: capture %s - %s", capture.id, incomplete_msg)
            emit_event({"kind": "subagent_done", "agent": "fast_capture", "capture_id": capture.id, "status": "incomplete", "detail": incomplete_msg})
            return {
                "status": "incomplete", "summary": summary, "error": incomplete_msg,
                "capability_node_candidates": collected_nodes, "technique_suggestions": collected_suggestions,
            }

        emit_event({"kind": "subagent_done", "agent": "fast_capture", "capture_id": capture.id, "status": "done", "detail": summary[:300]})
        return {
            "status": "done", "summary": summary, "error": None,
            "capability_node_candidates": collected_nodes, "technique_suggestions": collected_suggestions,
        }

    incomplete_msg = (
        f"Classificazione non conclusa entro il limite di iterazioni "
        f"({settings.fast_capture_analysis_max_iterations})."
    )
    emit_event({"kind": "subagent_done", "agent": "fast_capture", "capture_id": capture.id, "status": "incomplete", "detail": incomplete_msg})
    return {
        "status": "incomplete", "summary": "", "error": incomplete_msg,
        "capability_node_candidates": collected_nodes, "technique_suggestions": collected_suggestions,
    }


def run_fast_capture_pass(limit: Optional[int] = None) -> list[RawCapture]:
    pending = store.list_pending_captures()
    eligible = [c for c in pending if c.retry_count < settings.fast_capture_max_retries]
    skipped = len(pending) - len(eligible)
    if skipped:
        logger.info(
            "fast_capture_agent: %d capture escluse dai tentativi automatici "
            "(retry_count >= %d)", skipped, settings.fast_capture_max_retries,
        )
    if limit is not None:
        eligible = eligible[:limit]

    analyzed: list[RawCapture] = []
    for capture in eligible:
        _set_currently_analyzing(capture)
        try:
            result = _analyze_one_capture(capture)
        finally:
            _set_currently_analyzing(None)

        if result["status"] == "done":
            updated = store.set_capture_analysis_result(
                capture.id,
                summary=result["summary"],
                capability_candidates=result["capability_node_candidates"],
                technique_suggestions=result["technique_suggestions"],
            )
            if updated is not None:
                analyzed.append(updated)
                logger.info(
                    "fast_capture_agent: capture %s analizzata (%d capability, %d technique "
                    "suggestion)", capture.id, len(result["capability_node_candidates"]),
                    len(result["technique_suggestions"]),
                )
        else:
            store.increment_capture_retry(capture.id, result.get("error") or "esito sconosciuto")

    return analyzed



_scheduler_lock = threading.Lock()
_timer: threading.Timer | None = None


def start_fast_capture_agent() -> None:
    global _timer
    if _timer is not None:
        return

    interval = settings.fast_capture_agent_poll_interval_seconds

    def _tick() -> None:
        try:
            run_fast_capture_pass(limit=1)
        except Exception:
            logger.exception("fast_capture_agent: tick schedulato fallito")
        finally:
            with _scheduler_lock:
                global _timer
                if _timer is not None:
                    _timer = threading.Timer(interval, _tick)
                    _timer.daemon = True
                    _timer.start()

    _timer = threading.Timer(interval, _tick)
    _timer.daemon = True
    _timer.start()
    logger.info("fast_capture_agent: scheduler avviato, intervallo=%.1fs", interval)


def stop_fast_capture_agent() -> None:
    global _timer
    with _scheduler_lock:
        if _timer is not None:
            _timer.cancel()
            _timer = None
    logger.info("fast_capture_agent: scheduler fermato")

def correlate_analysis_signals(signals):
    try:
        from .hunt_agent import correlate_analysis_signals as _c
        return _c(signals)
    except Exception:
        return list(signals or [])


cross_chunk_correlation = correlate_analysis_signals
merge_analysis_signals = correlate_analysis_signals
