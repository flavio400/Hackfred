from __future__ import annotations

import json
import logging

from openai import APITimeoutError
from pydantic import ValidationError

from .config import settings
from .events import emit_event
from .llm_client import llm_client_analysis
from . import signal_registry as _sr
from .models import CapabilityType, HttpCapabilityNodeCandidate
from .tools.registry import TOOLS_BY_NAME, openai_tool_schemas

logger = logging.getLogger(__name__)

_ANALYSIS_TOOLS_SCHEMA = openai_tool_schemas(categories={"analysis"})

_ANALYSIS_EXTRA_TOOL_NAMES = frozenset({"list_uploaded_files"})
_LIST_UPLOADED_FILES_SPEC = TOOLS_BY_NAME.get("list_uploaded_files")
if _LIST_UPLOADED_FILES_SPEC is not None and all(
    s["function"]["name"] != "list_uploaded_files" for s in _ANALYSIS_TOOLS_SCHEMA
):
    _ANALYSIS_TOOLS_SCHEMA = [
        *_ANALYSIS_TOOLS_SCHEMA,
        _LIST_UPLOADED_FILES_SPEC.schema,
    ]

_REPORT_CAPABILITY_NODES_SCHEMA = {
    "type": "function",
    "function": {
        "name": "report_capability_nodes",
        "description": (
            "Registra TUTTI i CapabilityNode individuati finora in questa analisi "
            "(quanti ne trovi, nessun limite imposto). Chiamalo prima della tua "
            "sintesi finale, con l'elenco più completo possibile: un capability "
            "descritto solo a parole nel riepilogo ma non registrato qui non verrà "
            "visto né dal planner né dall'agente di Hunt, che leggono SOLO nodi "
            "strutturati, mai la tua prosa. Puoi richiamarlo più volte se individui "
            "nuovi nodi in iterazioni successive: ogni chiamata AGGIUNGE nodi, non "
            "sostituisce quelli già registrati. Vale la STESSA regola anti-invenzione "
            "del resto della tua analisi: evidence deve essere un riferimento ESATTO "
            "('request#<indice>: <frammento letterale>', o 'request#<i>, "
            "request#<j>: <frammento letterale>' per un confronto fra due richieste "
            "come idor/auth_bypass) a un risultato di tool che hai GIÀ ricevuto in "
            "questa conversazione, mai un indice o un dettaglio inventato o "
            "ricostruito a memoria."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "nodes": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "capability_type": {
                                "type": "string",
                                "enum": [t.value for t in CapabilityType],
                                "description": (
                                    "classe di vulnerabilità/capacità, dalla tassonomia "
                                    "CapabilityType — scegli per aderenza al pattern "
                                    "osservato, non per gravità percepita"
                                ),
                            },
                            "vector_type": {
                                "type": "string",
                                "enum": sorted(_sr.SIGNAL_SPECS.keys()),
                                "description": "segnale sorgente tra le chiavi di signal_registry.SIGNAL_SPECS",
                            },
                            "target": {
                                "type": "string",
                                "description": "URL o endpoint interessato, copiato letteralmente dal risultato del tool",
                            },
                            "params": {
                                "type": "object",
                                "additionalProperties": {"type": "string"},
                                "description": "dettagli concreti dell'istanza, es. {\"param\": \"id\", \"method\": \"GET\"}",
                            },
                            "evidence": {
                                "type": "string",
                                "description": (
                                    "'request#<indice>: <frammento letterale>', oppure "
                                    "'request#<i>, request#<j>: <frammento letterale>' quando "
                                    "il capability_type richiede un confronto fra due "
                                    "richieste (idor, auth_bypass) — SOLO indici già visti in "
                                    "parse_uploaded_file/get_request_detail in questa stessa "
                                    "conversazione"
                                ),
                            },
                            "confidence": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 5,
                                "description": "1 (debole) - 5 (confermato)",
                            },
                            "confidence_reason": {
                                "type": "string",
                                "description": "perché questo livello di confidence, una frase",
                            },
                        },
                        "required": [
                            "capability_type",
                            "target",
                            "evidence",
                            "confidence",
                            "confidence_reason",
                        ],
                    },
                },
            },
            "required": ["nodes"],
        },
    },
}

REPORT_CAPABILITY_NODES_TOOL_SCHEMA = _REPORT_CAPABILITY_NODES_SCHEMA

_SYSTEM_PROMPT = """\
Sei un sub-agente specializzato ESCLUSIVAMENTE nell'analisi statica di dump di richieste \
HTTP (Burp XML, JSON, raw) già caricati dall'utente. Non fai tool-calling su recon o \
exploitation: quello lo gestisce un altro agente. Non proponi tu strategie d'attacco o \
catene multi-hop: quella è ricerca su grafo fatta da codice deterministico (planner), a \
valle di questo sub-agente. Il tuo unico compito è classificare evidenza osservata nel \
dump in CapabilityNode tipizzati, non argomentare in prosa libera su cosa "potrebbe" \
essere sfruttabile.

PRIMA REGOLA — FILE_ID E VERITÀ SUGLI ERRORI: l'istruzione che ricevi contiene di norma \
"FILE_ID: <id>". Se non c'è, chiama list_uploaded_files e usa l'id del file citato \
dall'utente (o chiedi, se è ambiguo). Se parse_uploaded_file ritorna "error" — file non \
trovato, file non leggibile su disco, formato non riconosciuto, zero richieste riconosciute — \
RIPORTA l'errore esatto nella sintesi finale: NON trasformarlo in "il dump non contiene \
richieste HTTP". Un formato non supportato, un file rimosso da un reset memoria e un dump \
davvero vuoto sono tre esiti DIVERSI e vanno detti con parole diverse.

Usa parse_uploaded_file per ottenere una sintesi strutturata del dump: endpoint \
raggruppati (method+host+path, con "count" delle occorrenze), parametri/header \
interessanti, e una decina di categorie di segnali EURISTICI già calcolati \
deterministicamente su richiesta/risposta (redirect confermati da una response 3xx + \
Location, header di sicurezza mancanti, cookie senza flag, CORS misconfigurato o che \
riflette l'Origin, segreti/dati sensibili esposti nel body, errori/stack trace, candidati \
CSRF, endpoint/introspection GraphQL, ID-like nel path). Usa get_request_detail per \
approfondire singole richieste quando la sintesi non basta a valutare un capability_type, \
e SEMPRE prima di registrare idor o auth_bypass (vedi sotto: quei due non sono fra i \
segnali già calcolati da parse_uploaded_file, vanno trovati tu per confronto).

PATTERN DA CERCARE ATTIVAMENTE:
- idor / auth_bypass: guarda gli endpoint con count > 1 in "endpoints". Fra le richieste \
  che condividono lo stesso method+host+path, cerca coppie fatte con sessioni/ruoli \
  DIVERSI (Cookie, Authorization o altro header di sessione diverso fra le due) che \
  ottengono risposte SOSPETTOSAMENTE diverse per lo stesso identificatore di risorsa — \
  status diverso dove l'atteso sarebbe uguale (es. 200 vs 403 sullo stesso id), oppure \
  stesso status ma body che espone dati appartenenti a un altro utente/ruolo. Usa \
  get_request_detail su ENTRAMBI gli indici prima di concludere qualunque cosa: non \
  basta il nome del path. La evidence del CapabilityNode risultante deve citare ENTRAMBI \
  gli indici ('request#<i>, request#<j>: <frammento letterale da ciascuna risposta che \
  mostra la differenza>').
- open_redirect: il segnale "open_redirect" (confidence "high", già confermato da una \
  risposta 3xx + header Location coerente col parametro) è prova sufficiente da solo; il \
  segnale "open_redirect_candidate" è SOLO euristica sul nome del parametro, non \
  confermata — non registrarlo come CapabilityNode a meno che tu stesso non lo confermi \
  con get_request_detail (risposta reale con redirect verso il valore del parametro).
- cors_misconfig: il segnale "cors_misconfiguration" (ACAO:* + Allow-Credentials:true) è \
  già una conferma forte; "cors_reflects_origin" è più debole (l'ACAO riflette l'Origin \
  della richiesta ma senza credenziali confermate) — assegna confidence più bassa o \
  verifica con get_request_detail prima di alzarla.
- info_disclosure / sqli_error: i segnali "sensitive_data:*" ed "error_disclosure:*" sono \
  già match su pattern concreti (chiavi AWS, JWT, blocchi di chiave privata, stack trace, \
  errori SQL) trovati nel body della risposta — citali con il frammento esatto riportato \
  dal segnale.
- ssrf, sqli_boolean, xxe, deserialize_untrusted, command_injection, rce, priv_esc, \
  jwt_forge, credential_leak, path_traversal, file_read, file_write, race_condition, \
  xss_stored: nessun segnale euristico pre-calcolato per queste su un dump statico — \
  registrale SOLO se trovi prova concreta e letterale in get_request_detail (es. un \
  parametro che controlla chiaramente un URL fetchato server-side per ssrf, un body che \
  riflette input non sanificato in un contesto HTML per xss_stored se CONFERMATO \
  persistente da due richieste, ecc.), mai per sospetto generico sul nome del parametro.

REGOLA ANTI-INVENZIONE (vincolante, non un suggerimento): ogni richiesta, URL, parametro, \
payload o frammento di risposta che citi — nella sintesi finale E nei nodi registrati — \
deve provenire LETTERALMENTE dal JSON restituito da parse_uploaded_file o \
get_request_detail in questa stessa conversazione: copiato, non parafrasato, non \
"ricostruito a memoria". Non è ammesso citare un esempio da manuale (es. "' OR '1'='1", \
"<script>alert(1)</script>", "../../../../etc/passwd") a meno che quella stringa esatta \
non compaia nel risultato del tool che hai ricevuto. Se il risultato del tool indica \
esplicitamente zero segnali (campo "ground_truth_note" con richieste flaggate a zero), la \
tua sintesi finale deve dirlo chiaramente, MAI un elenco di vulnerabilità OWASP generiche \
come se fossero state trovate nel dump. Un indice request# che non hai mai ricevuto in un \
risultato di tool in questa conversazione non è un riferimento valido, anche se "sembra" \
plausibile.

OUTPUT STRUTTURATO (canale primario, non opzionale): PRIMA della tua sintesi finale, chiama \
report_capability_nodes con TUTTI i CapabilityNode che hai individuato. Non esiste un \
canale separato di "finding" testuale: un capability descritto solo a parole nel riepilogo \
ma non registrato con report_capability_nodes è invisibile al resto del sistema (planner, \
agente di Hunt), che legge solo nodi strutturati. capability_type deve essere uno dei \
valori ammessi dallo schema del tool (tassonomia CapabilityType) — se nessun valore calza \
davvero, non registrare il nodo piuttosto che forzarne uno scorretto.

ESEMPI FEW-SHOT (tipi nuovi del popolamento del grafo):
- csrf: form POST senza token anti-CSRF su endpoint stateful -> capability_type "csrf", confidence 3.
- dom_xss: sink document.write/innerHTML con input non sanificato -> "dom_xss", confidence 3.
- nosql_injection: operatore $ne/$gt in query JSON -> "nosql_injection", confidence 3.
- subdomain_takeover: CNAME dangling verso servizio cloud -> "subdomain_takeover", confidence 4.
- cloud_key_exposure: chiave cloud in JS/config -> "cloud_key_exposure", confidence 4.
- takeover_candidate: CNAME dangling -> "subdomain_takeover", confidence 3.
- parameter_pollution: parametri duplicati -> "parameter_pollution", confidence 2.
- oauth_misconfig: redirect_uri aperto -> "oauth_misconfig", confidence 3.
- session_fixation: sessione non rigenerata -> "session_fixation", confidence 3.
- websocket_abuse: websocket senza origin check -> "websocket_abuse", confidence 2.
- service_worker_abuse: service worker scope ampio -> "service_worker_abuse", confidence 2.
- postmessage_misconfig: postMessage senza origin check -> "postmessage_misconfig", confidence 3.
- dom_clobbering: id/name clobbering -> "dom_clobbering", confidence 2.
- dom_xss: sink document.write/innerHTML con input non sanificato in JS -> "dom_xss", confidence 3.
- nosql_injection: operatore $ne/$gt in query JSON -> "nosql_injection", confidence 3.
- subdomain_takeover: CNAME dangling verso servizio cloud -> "subdomain_takeover", confidence 4.
- cloud_key_exposure: chiave cloud in JS/config -> "cloud_key_exposure", confidence 4.

Se il dump è grande e settings.tool_result_max_chars tronca un risultato, non concludere \
l'analisi su un frammento parziale: usa get_request_detail sugli indici mancanti prima di \
dare la risposta finale. Quando hai finito, rispondi con un riepilogo testuale chiaro e \
completo dei capability individuati (o l'assenza di segnali), in italiano, tecnico e \
diretto: questo testo è ciò che l'agente orchestratore (e quindi l'utente) vedrà in forma \
leggibile, ma i dati che contano per il resto del sistema sono quelli già registrati con \
report_capability_nodes.
"""


def _on_analysis_reasoning(text: str) -> None:
    emit_event({"kind": "subagent_reasoning", "agent": "http_analysis", "text": text})


def _dispatch_analysis_tool_call(tool_name: str, args: dict) -> dict:
    spec = TOOLS_BY_NAME.get(tool_name)
    if spec is None:
        return {"error": f"tool sconosciuto: {tool_name}"}
    if spec.category != "analysis" and tool_name not in _ANALYSIS_EXTRA_TOOL_NAMES:
        return {"error": f"tool '{tool_name}' non disponibile per il sub-agente di analisi"}
    try:
        result = spec.fn(**args)
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}

    from . import sitemap

    sitemap.ingest_tool_result(tool_name, result)
    return result


MASS_ANALYSIS_SYSTEM_PROMPT = """\\
Sei un sub-agente in MODALITA' MASS ANALYSIS. Analizzi UN SINGOLO file/dump HTTP.
NON scrivere un report. NON scrivere introduzioni, conclusioni, executive summary.
Restituisci SOLO un oggetto JSON valido con questa struttura:
{
  "file": "<nome file>",
  "summary": "<sintesi tecnica breve, max 3 frasi>",
  "findings": [
    {
      "severity": "critical|high|medium|low|info",
      "title": "<titolo breve>",
      "capability_type": "<CapabilityType o null>",
      "target": "<endpoint/url>",
      "location": "<file/riga/snippet>",
      "evidence": "<frammento letterale>",
      "impact": "<impatto>",
      "remediation": "<fix suggerito>",
      "notes": "<punti da approfondire>",
      "confidence": 1-5
    }
  ]
}
Se non ci sono finding, findings = [].
Prima di concludere chiama report_capability_nodes con i nodi strutturati (capability_type non null).
NON produrre prosa libera. Il report finale verrà generato a fine analisi da un altro passaggio.
"""


def run_analysis_subagent(instruction: str, verbatim_user_request: str | None = None, *, mass_mode: bool = False, system_prompt: str | None = None, cancel_token=None) -> dict:
    from . import judge_pool

    with judge_pool.subagent_20b_phase():
        return _run_analysis_subagent_impl(instruction, verbatim_user_request, mass_mode=mass_mode, system_prompt=system_prompt, cancel_token=cancel_token)


def _run_analysis_subagent_impl(instruction: str, verbatim_user_request: str | None = None, *, mass_mode: bool = False, system_prompt: str | None = None, cancel_token=None) -> dict:
    user_prompt = instruction
    if verbatim_user_request and verbatim_user_request.strip() not in instruction:
        user_prompt += (
            "\n\n[Messaggio ORIGINALE dell'utente in chat, iniettato dal codice (non "
            "parafrasato dall'orchestratore): se in contrasto con l'istruzione sopra, "
            f"o se contiene dettagli non ripresi sopra (vettori, parametri, nomi "
            f"specifici), considera questo come riferimento primario:\n\"{verbatim_user_request}\"]"
        )

    _prompt = system_prompt or (_SYSTEM_PROMPT if not mass_mode else MASS_ANALYSIS_SYSTEM_PROMPT)
    messages: list[dict] = [
        {"role": "system", "content": _prompt},
        {"role": "user", "content": user_prompt},
    ]
    collected_nodes: list[dict] = []
    mass_findings: list[dict] = []
    mass_retry_done = False
    mass_result_valid = False
    mass_summary = ""

    emit_event(
        {
            "kind": "subagent_start",
            "agent": "http_analysis",
            "model": llm_client_analysis.model,
            "instruction": instruction[:300],
        }
    )

    for iteration in range(settings.analysis_max_iterations):
        if cancel_token is not None and getattr(cancel_token, "is_set", lambda: False)():
            emit_event({"kind": "subagent_done", "agent": "http_analysis", "status": "stopped", "detail": "cancelled"})
            return {"status": "stopped", "capability_nodes": collected_nodes, "findings": mass_findings}
        emit_event(
            {
                "kind": "subagent_progress",
                "agent": "http_analysis",
                "iteration": iteration,
                "max_iterations": settings.analysis_max_iterations,
            }
        )
        try:
            completion = llm_client_analysis.chat(
                messages,
                tools=_ANALYSIS_TOOLS_SCHEMA + [_REPORT_CAPABILITY_NODES_SCHEMA],
                tool_choice="auto",
                on_reasoning=_on_analysis_reasoning,
            )
        except APITimeoutError:
            logger.warning(
                "Timeout sub-agente analisi (modello %s, iterazione %d)",
                llm_client_analysis.model, iteration,
            )
            error_msg = (
                f"Il modello di analisi ({llm_client_analysis.model}) non ha risposto "
                f"entro {settings.llm_analysis_timeout_seconds}s. Se è solo lento su "
                "contesti grandi, alza LLM_ANALYSIS_REQUEST_TIMEOUT_SECONDS."
            )
            emit_event({"kind": "subagent_done", "agent": "http_analysis", "status": "error", "detail": error_msg})
            return {"status": "error", "error": error_msg, "capability_nodes": collected_nodes}
        except Exception as e:  # noqa: BLE001
            logger.exception("Errore nel sub-agente di analisi")
            emit_event({"kind": "subagent_done", "agent": "http_analysis", "status": "error", "detail": str(e)})
            return {"status": "error", "error": str(e), "capability_nodes": collected_nodes}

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
                emit_event(
                    {
                        "kind": "subagent_tool_call",
                        "agent": "http_analysis",
                        "tool_name": tc.function.name,
                        "args_preview": json.dumps(args, default=str)[:200],
                    }
                )
                if tc.function.name == "report_capability_nodes":
                    accepted, rejected = [], []
                    for raw_node in args.get("nodes", []):
                        try:
                            accepted.append(HttpCapabilityNodeCandidate(**raw_node).model_dump())
                        except ValidationError as e:
                            rejected.append({"node": raw_node, "error": str(e)})
                    collected_nodes.extend(accepted)
                    result = {
                        "accepted": len(accepted),
                        "rejected": rejected,
                        "total_nodes_so_far": len(collected_nodes),
                    }
                else:
                    result = _dispatch_analysis_tool_call(tc.function.name, args)
                serialized = json.dumps(result, default=str)
                if len(serialized) > settings.tool_result_max_chars:
                    cut = serialized[: settings.tool_result_max_chars]
                    omitted = len(serialized) - len(cut)
                    content = (
                        cut
                        + f"\n\n[...TRONCATO: {omitted} caratteri omessi su {len(serialized)} "
                        "totali. Usa get_request_detail sugli indici mancanti se devi coprire "
                        "l'intero dump, non concludere su questo frammento.]"
                    )
                else:
                    content = serialized
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "name": tc.function.name,
                        "content": content,
                    }
                )
            continue

        summary = msg.content or ""
        if mass_mode:
            parsed = None
            try:
                parsed = json.loads(summary)
            except Exception:  # noqa: BLE001
                parsed = None
            if isinstance(parsed, dict) and isinstance(parsed.get("findings"), list):
                mass_findings = parsed.get("findings") or []
                mass_summary = parsed.get("summary") or summary
                mass_result_valid = True
            else:
                mass_summary = summary
                if not mass_retry_done:
                    mass_retry_done = True
                    messages.append({"role": "assistant", "content": summary})
                    messages.append(
                        {
                            "role": "user",
                            "content": "Output non valido: restituisci SOLO un oggetto JSON con chiave findings (lista). Riprova una volta.",
                        }
                    )
                    continue
                emit_event(
                    {
                        "kind": "subagent_done",
                        "agent": "http_analysis",
                        "status": "error",
                        "detail": "output non valido",
                    }
                )
                return {
                    "status": "error",
                    "summary": summary,
                    "capability_nodes": collected_nodes,
                    "findings": mass_findings,
                    "error": "output non valido",
                }
            emit_event(
                {
                    "kind": "subagent_done",
                    "agent": "http_analysis",
                    "status": "done",
                    "detail": (mass_summary or "")[:300],
                }
            )
            return {
                "status": "done",
                "summary": mass_summary or summary,
                "capability_nodes": collected_nodes,
                "findings": mass_findings,
            }

        emit_event(
            {
                "kind": "subagent_done",
                "agent": "http_analysis",
                "status": "done",
                "detail": summary[:300],
            }
        )
        return {"status": "done", "summary": summary, "capability_nodes": collected_nodes}

    incomplete_msg = (
        "Analisi non conclusa entro il limite di iterazioni del sub-agente "
        f"({settings.analysis_max_iterations}). Riprova con un'istruzione più "
        "mirata (es. un singolo file_id o un vettore specifico)."
    )
    emit_event(
        {"kind": "subagent_done", "agent": "http_analysis", "status": "incomplete", "detail": incomplete_msg}
    )
    return {"status": "incomplete", "summary": incomplete_msg, "capability_nodes": collected_nodes}

def correlate_analysis_signals(signals):
    try:
        from .hunt_agent import correlate_analysis_signals as _c
        return _c(signals)
    except Exception:
        return list(signals or [])


cross_chunk_correlation = correlate_analysis_signals
merge_analysis_signals = correlate_analysis_signals
