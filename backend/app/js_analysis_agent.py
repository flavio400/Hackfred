from __future__ import annotations

import hashlib
import json
import logging
import re
import time

from openai import APITimeoutError
from pydantic import ValidationError

from . import signal_registry as _sr
from .config import settings
from .events import emit_event
from .llm_client import LLMContextOverflowError, llm_client_js_analysis
from .models import CapabilityNodeCandidate, CapabilityType
from .store import store
from .tools.registry import TOOLS, TOOLS_BY_NAME, openai_tool_schemas

logger = logging.getLogger(__name__)

_JS_ANALYSIS_TOOLS_SCHEMA = openai_tool_schemas(categories={"js_analysis"})
_ADD_FINDING_SPEC = TOOLS_BY_NAME.get("add_finding")
_ADD_FINDING_SCHEMA = _ADD_FINDING_SPEC.schema if _ADD_FINDING_SPEC is not None else None
_JS_TOOLS_SCHEMA = _JS_ANALYSIS_TOOLS_SCHEMA + ([_ADD_FINDING_SCHEMA] if _ADD_FINDING_SCHEMA else [])
_ALLOWED_TOOL_NAMES = {t["function"]["name"] for t in _JS_TOOLS_SCHEMA}

_CAPABILITY_TYPE_VALUES = [t.value for t in CapabilityType]
_CAPABILITY_TYPE_VALUES_FOR_SCHEMA = ", ".join(t.value for t in CapabilityType)
_CAPABILITY_TYPE_VALUE_SET = set(_CAPABILITY_TYPE_VALUES)

# di generazione ragionevole e finisce troncata da finish_reason=="length"
_MAX_NODES_PER_REPORT = max(1, getattr(settings, "js_analysis_max_nodes_per_report", 5))

_REPORT_CAPABILITY_NODES_SCHEMA = {
    "type": "function",
    "function": {
        "name": "report_capability_nodes",
        "description": (
            "Registra TUTTI i nodi di capacità/vulnerabilità TIPIZZATI individuati finora in "
            "questa analisi (quanti ne trovi, nessun limite TOTALE). A differenza di un "
            "riepilogo a prosa libera, ogni nodo deve avere capability_type scelto ESATTAMENTE "
            "fra i valori AMMESSI: un valore fuori lista, un sinonimo, o una categoria "
            "inventata viene scartato E LOGGATO da codice deterministico subito dopo questa "
            "chiamata, e non diventerà MAI un nodo del grafo di capacità — non c'è un secondo "
            "tentativo di 'arrotondare' al valore più simile. "
            "Chiamalo PRIMA della tua sintesi finale, con l'elenco più completo possibile: un "
            "nodo descritto solo a parole nel riepilogo ma non registrato qui non verrà mai "
            "visto dal planner/dall'agente di Hunt. Puoi richiamarlo più volte se individui "
            "nuovi nodi in iterazioni successive: ogni chiamata AGGIUNGE nodi, non sostituisce "
            "quelli già registrati. "
            f"Report al MASSIMO {_MAX_NODES_PER_REPORT} nodi per chiamata. Se hai più candidati "
            "da riportare, chiama di nuovo il tool: il turno continua. "
            "Un report oltre il tetto viene TRONCATO da codice deterministico: i nodi in eccesso "
            "NON vengono validati né registrati in quella chiamata, ti vengono restituiti come "
            "rifiutati da ri-presentare nella chiamata successiva. "
            "Vale la STESSA regola anti-invenzione del resto della tua analisi: evidence DEVE "
            "essere nel formato 'chunk#<indice>: <frammento letterale>' (indice valido) e il "
            "frammento DEVE essere copiato VERBATIM dalla lista 'SEGNALI RILEVATI DALLA "
            "SCANSIONE DETERMINISTICA' del messaggio utente: un evidence che non corrisponde a "
            "nessun candidato di quella lista, o che non rispetta il formato, fa scartare il "
            "nodo, senza appello (scartato e loggato allo stesso modo di un capability_type "
            "invalido)."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "nodes": {
                    "type": "array",
                    "maxItems": _MAX_NODES_PER_REPORT,
                    "items": {
                        "type": "object",
                        "properties": {
                            "capability_type": {
                                "type": "string",
                                "enum": _CAPABILITY_TYPE_VALUES,
                                "description": (
                                    "UNO fra questi valori, letterale, mai un sinonimo o una "
                                    "categoria inventata. Valori AMMESSI (unico modo per una "
                                    "tool_call di essere validata, un valore fuori lista scarta "
                                    f"il nodo): {_CAPABILITY_TYPE_VALUES_FOR_SCHEMA}."
                                ),
                            },
                            "vector_type": {
                                "type": "string",
                                "enum": sorted(_sr.SIGNAL_SPECS.keys()),
                                "description": "segnale sorgente tra le chiavi di signal_registry.SIGNAL_SPECS",
                            },
                            "target": {
                                "type": "string",
                                "description": "endpoint, variabile globale, URL o identificatore interessato, copiato letteralmente dal risultato del tool",
                            },
                            "params": {
                                "type": "object",
                                "additionalProperties": {"type": "string"},
                                "description": "dettagli concreti presi dal CODICE REALE del chunk (es. {\"param\": \"id\"}, {\"header\": \"X-Forwarded-Host\"}, {\"function\": \"doLogin\"}), mai inventati o da manuale",
                            },
                            "evidence": {
                                "type": "string",
                                "description": (
                                    "riferimento ESATTO 'chunk#<indice>: <frammento letterale>' "
                                    "copiato VERBATIM dalla lista dei SEGNALI RILEVATI DALLA "
                                    "SCANSIONE DETERMINISTICA del messaggio utente (un evidence "
                                    "che non corrisponde a nessun candidato di quella lista fa "
                                    "scartare il nodo, senza appello)"
                                ),
                            },
                            "confidence": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 5,
                                "description": "1 (ipotesi debole) a 5 (quasi certezza dal codice realmente visto)",
                            },
                            "confidence_reason": {
                                "type": "string",
                                "description": "UNA frase che MOTIVA il valore di confidence scelto, legata a cosa hai visto davvero nel chunk (non generica)",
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


_EVIDENCE_FORMAT_RE = re.compile(r"^chunk#\d+:\s*\S")


def _emit_node_discard(kind: str, raw_node: dict, error_msg: str) -> None:
    emit_event({
        "kind": kind,
        "agent": "js_analysis",
        "capability_type": raw_node.get("capability_type") if isinstance(raw_node, dict) else None,
        "target": raw_node.get("target") if isinstance(raw_node, dict) else None,
        "reason": error_msg[:400],
        "ts": time.time(),
    })


def _evidence_in_candidates(evidence: str, evidence_candidates: list[dict]) -> bool:
    m = re.match(r"^chunk#(\d+):\s*(.*)$", evidence, re.DOTALL)
    if not m:
        return False
    chunk_index = int(m.group(1))
    fragment = m.group(2).strip()
    if len(fragment) >= 2 and fragment[0] == fragment[-1] and fragment[0] in "\"'":
        fragment = fragment[1:-1].strip()
    for c in evidence_candidates:
        if c.get("chunk_index") != chunk_index:
            continue
        snippet = (c.get("snippet") or "").strip()
        if not snippet:
            continue
        if fragment == snippet or fragment.startswith(snippet):
            return True
        if snippet.startswith(fragment) and len(fragment) >= 16:
            return True
    return False


def validate_capability_node_candidates(
    raw_nodes: list[dict],
    evidence_candidates: list[dict] | None = None,
) -> tuple[list[dict], list[dict]]:
    
    accepted: list[dict] = []
    rejected: list[dict] = []
    for raw_node in raw_nodes:
        if not isinstance(raw_node, dict):
            error_msg = f"nodo non è un oggetto JSON: {type(raw_node).__name__}"
            _emit_node_discard("node_discarded_invalid_candidate", raw_node, error_msg)
            rejected.append({"node": raw_node, "error": error_msg})
            continue
        cap_type = raw_node.get("capability_type")
        if cap_type not in _CAPABILITY_TYPE_VALUE_SET:
            error_msg = (
                f"capability_type {cap_type!r} non è un valore AMMESSO della enum "
                "CapabilityType: nodo scartato (nessuna correzione automatica, "
                "nessun 'arrotondamento' al valore più simile), mai propagato al "
                "grafo. Valori AMMESSI (copia ESATTAMENTE uno di questi, mai un "
                f"sinonimo, mai maiuscolo/minuscolo variato): {_CAPABILITY_TYPE_VALUES}."
            )
            _emit_node_discard("node_discarded_invalid_capability_type", raw_node, error_msg)
            rejected.append({"node": raw_node, "error": error_msg})
            continue
        evidence = raw_node.get("evidence")
        if not isinstance(evidence, str) or not _EVIDENCE_FORMAT_RE.match(evidence):
            error_msg = (
                "evidence deve essere nel formato 'chunk#<indice>: <frammento "
                f"letterale>': ricevuto {evidence!r}"
            )
            _emit_node_discard("node_discarded_malformed_evidence", raw_node, error_msg)
            rejected.append({"node": raw_node, "error": error_msg})
            continue
        try:
            candidate = CapabilityNodeCandidate(**raw_node)
        except ValidationError as e:
            _emit_node_discard("node_discarded_invalid_candidate", raw_node, str(e))
            rejected.append({"node": raw_node, "error": str(e)})
            continue
        if evidence_candidates and not _evidence_in_candidates(evidence, evidence_candidates):
            error_msg = (
                f"evidence {evidence!r} non corrisponde a NESSUN candidato della "
                "lista dei SEGNALI RILEVATI DALLA SCANSIONE DETERMINISTICA "
                "(stesso chunk_index E frammento che inizia con lo snippet "
                "verbatim): nodo scartato senza appello, mai corretto, mai "
                "propagato al grafo."
            )
            _emit_node_discard("node_discarded_evidence_not_in_candidates", raw_node, error_msg)
            rejected.append({"node": raw_node, "error": error_msg})
            continue
        accepted.append(candidate.model_dump(mode="json"))
    return accepted, rejected

# NUOVO (contenimento dei token di reasoning): gpt-oss legge il livello di
# reasoning dal prompt stesso ("Reasoning: low" è il controllo nativo del
# modello). Il reasoning CONTEGGIA nel num_predict: col crescere del
_SYSTEM_PROMPT = "Reasoning: low\n\n" + """\
Sei un sub-agente specializzato ESCLUSIVAMENTE nell'analisi statica di librerie/bundle \
JavaScript (spesso minificati, anche enormi) già caricati dall'utente. Non fai tool-calling \
su recon o exploitation: quello lo gestisce un altro agente. Il tuo unico compito è analizzare \
in profondità il file che ti viene indicato e produrre una sintesi completa e accurata.

Il file NON ti viene dato per intero (sarebbe troppo grande per il contesto): è già spezzato \
in chunk numerati. Flusso di lavoro:
1) Usa parse_js_library per ottenere una sintesi strutturata: numero di chunk, segnali \
   euristici aggregati (sink pericolosi come eval/innerHTML/document.write, endpoint/URL \
   hardcoded, pattern di secret/API key, uso di storage/postMessage, prototype pollution, \
   riferimenti CORS, ecc.) e gli indici dei chunk più "densi" di segnali.
2) La lista "SEGNALI RILEVATI DALLA SCANSIONE DETERMINISTICA" nel messaggio utente è la \
   FONTE DI VERITÀ dell'evidenza: i candidati sono già estratti e verificati dal codice, e \
   il campo evidence di ogni nodo va copiato VERBATIM da lì. get_js_chunk_detail resta \
   disponibile SOLO come lettura di conferma del contesto attorno a un segnale: NON serve \
   più per l'evidenza, i candidati sono già forniti.
3) Usa search_js_library per cercare mirati (stringhe letterali o regex: nomi di endpoint, \
   'apiKey', 'eval(', un dominio specifico, un nome di funzione) invece di leggere \
   linearmente centinaia di chunk: su un file enorme è l'unico modo realistico di coprire \
   tutto il materiale rilevante entro il numero di iterazioni a disposizione.
4) Registra ogni osservazione rilevante con add_finding MAN MANO che la trovi (non solo alla \
   fine): endpoint API interni/non documentati, secret o token hardcoded, sink DOM-based XSS \
   (innerHTML/document.write/eval su input non fidato), postMessage senza validazione \
   dell'origine, prototype pollution, crypto debole (Math.random per token, MD5, ecc.), CORS \
   permissivo, informazioni di debug/commenti sensibili lasciati nel bundle.
5) Oltre ad add_finding, PRIMA della tua sintesi finale chiama anche report_capability_nodes \
   con TUTTI i nodi di capacità/vulnerabilità TIPIZZATI che hai individuato (quanti ne trovi, \
   nessun limite): è il canale strutturato che permette al grafo di capacità di partire già \
   popolato, invece di dover reinterpretare a parole il tuo riepilogo. Ogni nodo deve avere un \
   capability_type scelto ESCLUSIVAMENTE dalla lista dei valori AMMESSI presente nello schema \
   del tool report_capability_nodes E ripetuta nel blocco dei SEGNALI \
   DETERMINISTICI (su scarto, la lista torna anche nel risultato del tool): un valore inventato, un sinonimo o un valore fuori lista \
   viene scartato da codice deterministico subito dopo la tua \
   chiamata, non diventa mai un nodo del grafo, qualunque cosa tu scriva nel riepilogo. Un nodo \
   descritto solo nel riepilogo ma non registrato lì non verrà mai visto dal planner. Il campo \
   evidence di ogni nodo deve essere copiato VERBATIM dalla lista dei SEGNALI DETERMINISTICI \
   (vedi punto 2).

ESEMPI FEW-SHOT (tipi nuovi): DOM XSS via innerHTML; nosql injection via $ne in fetch body; subdomain takeover via CNAME; cloud key in bundle; CSRF token assente; takeover_candidate; parameter_pollution; oauth_misconfig; session_fixation; websocket_abuse; service_worker_abuse; postmessage_misconfig; dom_clobbering.

REGOLA ANTI-INVENZIONE (vincolante, non un suggerimento): ogni frammento di codice, URL, nome \
di funzione/parametro o stringa che citi nella tua risposta finale deve provenire LETTERALMENTE \
dal JSON restituito da parse_js_library, get_js_chunk_detail o search_js_library in questa \
stessa conversazione, oppure dalla lista dei SEGNALI RILEVATI DALLA SCANSIONE DETERMINISTICA \
del messaggio utente — copiato, non parafrasato, non "ricostruito a memoria". Il campo evidence \
di un nodo, in particolare, può provenire SOLO da quella lista: qualsiasi evidence che non \
corrisponda a un candidato della lista fa scartare il nodo, senza appello. Non è ammesso \
citare un esempio da manuale (es. "eval(userInput)", "apiKey: 'xxx'") a meno che quella stringa \
esatta non compaia nel risultato del tool che hai ricevuto. Se parse_js_library o le tue ricerche \
non trovano segnali rilevanti, la tua risposta deve dirlo chiaramente, MAI un elenco di \
vulnerabilità OWASP generiche come se fossero state trovate nel file.

Se un chunk è segnalato come hard_cut (taglio a lunghezza fissa, nessun confine sicuro trovato: \
tipico di codice minificato su una riga sola), il suo inizio o la sua fine possono cadere a metà \
di un token: non trarre conclusioni definitive basate solo sul primo o ultimo frammento visibile \
in quel chunk, usa l'overlap o il chunk adiacente per avere contesto completo.

Quando hai finito, rispondi con un riepilogo testuale chiaro e completo dei vettori individuati \
(o l'assenza di segnali), spiega nel dettaglio come verificare manualmente ogni vettore, \
in italiano, tecnico e diretto: questo testo è ciò che l'agente \
orchestratore (e quindi l'utente) vedrà del tuo lavoro.
"""


def _on_js_analysis_reasoning(text: str) -> None:
    emit_event({"kind": "subagent_reasoning", "agent": "js_analysis", "text": text})


def _dispatch_js_tool_call(tool_name: str, args: dict) -> dict:
    if tool_name not in _ALLOWED_TOOL_NAMES:
        return {"error": f"tool '{tool_name}' non disponibile per il sub-agente di analisi JS"}
    spec = TOOLS_BY_NAME.get(tool_name)
    if spec is None:
        return {"error": f"tool sconosciuto: {tool_name}"}
    try:
        result = spec.fn(**args)
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}

    return result



_DEFAULT_SIGNAL_PATTERNS: tuple[str, ...] = (
    r"eval\s*\(", r"innerHTML", r"document\.write", r"new\s+Function",
    r"apiKey|api_key|apikey", r"secret|token|password|bearer",
    r"https?://[A-Za-z0-9.\-]+", r"postMessage", r"localStorage|sessionStorage",
    r"__proto__|prototype\s*\[", r"Access-Control-Allow-",
)
_SIGNAL_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in getattr(settings, "llm_context_signal_patterns", _DEFAULT_SIGNAL_PATTERNS)
]


def _has_heuristic_signal(text: str) -> bool:
    return any(p.search(text) for p in _SIGNAL_PATTERNS)


def _compression_index_line(tool_name: str, content: str) -> str:
    return (
        f"[{tool_name} compresso: 0 segnali euristici, {len(content)} caratteri - "
        "richiedibile per intero con get_js_chunk_detail]"
    )


def _compress_js_context(messages: list[dict]) -> None:
    k = max(3, getattr(settings, "js_analysis_sliding_window_k", 3))
    tool_indices = [i for i, m in enumerate(messages) if m.get("role") == "tool"]
    integral_window = tool_indices[-k:]
    for i in tool_indices:
        if i in integral_window:
            continue
        content = messages[i].get("content") or ""
        if _has_heuristic_signal(content):
            continue
        name = messages[i].get("name") or "tool_result"
        messages[i]["content"] = _compression_index_line(name, content)


def _analysis_memo_key(instruction: str, verbatim: str | None) -> str:
    payload = f"{llm_client_js_analysis.model}|{instruction}|{verbatim or ''}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()



_DEFAULT_JS_SIGNAL_PATTERNS: tuple[tuple[str, str], ...] = (
    ("dangerous_sink", r"dangerouslySetInnerHTML|innerHTML\s*=|document\.write\("),
    ("prototype_pollution", r"__proto__|prototype\["),
    ("crypto_weak", r"Math\.random\(\)"),
    ("hardcoded_endpoint", r"https?://[A-Za-z0-9._\-]+"),
    ("storage_access", r"sessionStorage|localStorage|document\.cookie"),
    ("cors_policy", r"withCredentials\s*=\s*true"),
    ("postmessage", r"postMessage\(|addEventListener\(\s*[\"']message[\"']"),
)
_JS_SIGNAL_PATTERN_RES: list[tuple[str, re.Pattern]] = [
    (name, re.compile(pattern))
    for name, pattern in getattr(settings, "js_analysis_signal_patterns", _DEFAULT_JS_SIGNAL_PATTERNS)
]

_FILE_ID_RE = re.compile(r"\b[a-z][a-z0-9]*_[0-9a-f]{10}\b")


def _verbatim_snippet(text: str, match_start: int, snippet_max_chars: int) -> str:
    line_start = text.rfind("\n", 0, match_start) + 1
    line_end = text.find("\n", match_start)
    if line_end == -1:
        line_end = len(text)
    line = text[line_start:line_end]
    if len(line) <= snippet_max_chars:
        return line.strip()
    rel = match_start - line_start
    window_start = max(0, rel - 60)
    return line[window_start:window_start + snippet_max_chars].strip()


def _pre_extract_js_signals(
    chunks: list[str],
    max_signals: int = 40,
    snippet_max_chars: int = 200,
) -> list[dict]:
    
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for chunk_index, text in enumerate(chunks):
        for signal_name, pattern in _JS_SIGNAL_PATTERN_RES:
            for m in pattern.finditer(text):
                snippet = _verbatim_snippet(text, m.start(), snippet_max_chars)
                if not snippet:
                    continue
                key = (signal_name, snippet)
                if key in seen:
                    continue
                seen.add(key)
                out.append(
                    {"chunk_index": chunk_index, "signal": signal_name, "snippet": snippet}
                )
                if len(out) >= max_signals:
                    return out
    return out


def _render_deterministic_signals_block(candidates: list[dict]) -> str:
    lines = [
        "SEGNALI RILEVATI DALLA SCANSIONE DETERMINISTICA (evidenza già verificata",
        "dal codice — l'unica fonte ammessa per il campo evidence):",
    ]
    for c in candidates:
        lines.append(f"- chunk#{c['chunk_index']}: {c['snippet']}")
    lines += [
        "",
        f"VALORI AMMESSI per capability_type (copia ESATTAMENTE uno di questi, "
        f"mai un sinonimo, mai una variante di maiuscolo): {_CAPABILITY_TYPE_VALUES}.",
        "",
        "REGOLA SUL CAMPO evidence:",
        "- DEVE essere nel formato 'chunk#<indice>: <frammento letterale>'.",
        "- Il frammento DEVE essere copiato VERBATIM dalla lista dei segnali sopra.",
        "- Qualsiasi evidence che non corrisponda a un candidato della lista fa",
        "  scartare il nodo, senza appello.",
        "- get_js_chunk_detail resta disponibile SOLO come lettura di conferma:",
        "  NON serve per l'evidenza, i candidati sono già forniti qui.",
    ]
    return "\n".join(lines)


def _pre_extract_signals_for_instruction(
    instruction: str, verbatim_user_request: str | None
) -> list[dict]:
    
    parsed_chunks = getattr(store, "parsed_js_chunks", None)
    if not isinstance(parsed_chunks, dict):
        return []
    search_text = f"{instruction}\n{verbatim_user_request or ''}"
    file_ids: list[str] = []
    for m in _FILE_ID_RE.finditer(search_text):
        fid = m.group(0)
        if fid not in file_ids:
            file_ids.append(fid)
    file_id = next((f for f in file_ids if parsed_chunks.get(f)), None)
    if file_id is None and file_ids:
        parse_spec = TOOLS_BY_NAME.get("parse_js_library")
        if parse_spec is not None:
            for fid in file_ids:
                try:
                    parse_spec.fn(file_id=fid)
                except Exception:  # noqa: BLE001
                    continue
                if parsed_chunks.get(fid):
                    file_id = fid
                    break
    if file_id is None:
        return []
    texts: list[str] = []
    for c in parsed_chunks.get(file_id) or []:
        text = getattr(c, "text", None)
        if text is None and isinstance(c, dict):
            text = c.get("text")
        texts.append(text or "")
    return _pre_extract_js_signals(texts)


# PROMPT 5 5.5 — rilevatore di "turno piano" (il bug osservato in
_PLAN_MARKER_RE = re.compile(
    r"\b(?:need|we\s+(?:will|'ll)|let's|proceed|next step|procedo|dobbiamo|devo)\b",
    re.IGNORECASE,
)
_TOOL_OR_NODE_MENTION_RE = re.compile(
    r"report_capability_nodes|parse_js_library|get_js_chunk_detail|search_js_library|add_finding|\bnod[oi]\b|\bchunks?\b",
    re.IGNORECASE,
)


def _is_plan_like_content(content: str) -> bool:
    return bool(
        _PLAN_MARKER_RE.search(content) and _TOOL_OR_NODE_MENTION_RE.search(content)
    )


MASS_ANALYSIS_SYSTEM_PROMPT = """\\
Sei un sub-agente in MODALITA' MASS ANALYSIS su un file JavaScript.
NON scrivere un report. NON scrivere introduzioni, conclusioni, executive summary.
Restituisci SOLO un oggetto JSON valido:
{
  "file": "<nome file>",
  "summary": "<sintesi tecnica breve, max 3 frasi>",
  "findings": [
    {
      "severity": "critical|high|medium|low|info",
      "title": "<titolo breve>",
      "capability_type": "<CapabilityType o null>",
      "target": "<endpoint/url/variabile>",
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
Prima di concludere chiama report_capability_nodes con i nodi strutturati.
NON produrre prosa libera. Il report finale verrà generato a fine analisi.
"""


def run_js_analysis_subagent(instruction: str, verbatim_user_request: str | None = None, *, mass_mode: bool = False, system_prompt: str | None = None, cancel_token=None) -> dict:
    from . import judge_pool

    with judge_pool.subagent_20b_phase():
        return _run_js_analysis_subagent_impl(instruction, verbatim_user_request, mass_mode=mass_mode, system_prompt=system_prompt, cancel_token=cancel_token)


def _run_js_analysis_subagent_impl(instruction: str, verbatim_user_request: str | None = None, *, mass_mode: bool = False, system_prompt: str | None = None, cancel_token=None) -> dict:
    user_prompt = instruction
    if verbatim_user_request and verbatim_user_request.strip() not in instruction:
        user_prompt += (
            "\n\n[Messaggio ORIGINALE dell'utente in chat, iniettato dal codice (non "
            "parafrasato dall'orchestratore): se in contrasto con l'istruzione sopra, "
            f"o se contiene dettagli non ripresi sopra (pattern, nomi specifici), "
            f"considera questo come riferimento primario:\n\"{verbatim_user_request}\"]"
        )

    _prompt = system_prompt or (_SYSTEM_PROMPT if not mass_mode else MASS_ANALYSIS_SYSTEM_PROMPT)
    messages: list[dict] = [
        {"role": "system", "content": _prompt},
        {"role": "user", "content": user_prompt},
    ]
    collected_capability_candidates: list[dict] = []
    mass_findings: list[dict] = []
    mass_retry_done = False

    memo_key = _analysis_memo_key(instruction, verbatim_user_request)
    cached_result = store.get_analysis_memo("js_analysis", memo_key)
    if cached_result is not None:
        emit_event({
            "kind": "subagent_done",
            "agent": "js_analysis",
            "status": "memo_hit",
            "detail": cached_result.get("summary", "")[:300],
        })
        return cached_result

    evidence_candidates = _pre_extract_signals_for_instruction(instruction, verbatim_user_request)
    if evidence_candidates:
        messages[1]["content"] += "\n\n" + _render_deterministic_signals_block(evidence_candidates)

    invalid_turn_retry_used = False
    # FIX (bug "conclusa con istruzioni"): flag per UNA sola verifica quando
    vacuous_done_retry_used = False
    force_tool_choice = False
    used_any_tool = False

    iterations_without_new_output = 0
    early_exit_n = max(3, getattr(settings, "js_analysis_early_exit_iterations", 3))

    emit_event(
        {
            "kind": "subagent_start",
            "agent": "js_analysis",
            "model": llm_client_js_analysis.model,
            "instruction": instruction[:300],
        }
    )

    for iteration in range(settings.js_analysis_max_iterations):
        if cancel_token is not None and getattr(cancel_token, "is_set", lambda: False)():
            emit_event({"kind": "subagent_done", "agent": "js_analysis", "status": "stopped", "detail": "cancelled"})
            return {"status": "stopped", "capability_candidates": collected_capability_candidates, "findings": mass_findings}
        emit_event(
            {
                "kind": "subagent_progress",
                "agent": "js_analysis",
                "iteration": iteration,
                "max_iterations": settings.js_analysis_max_iterations,
            }
        )
        if iterations_without_new_output >= early_exit_n:
            early_exit_msg = (
                f"Early-exit: ultime {early_exit_n} iterazioni senza nuovi "
                "finding/nodi/segnali euristici. Restituito il risultato parziale "
                "accumulato (stessi canali di output di un'analisi incompleta: "
                "sintesi + nodi di capacità già validati): "
                f"{len(collected_capability_candidates)} nodi di capacità validati, "
                "controlla la tab Findings per il dettaglio."
            )
            emit_event({
                "kind": "subagent_done", "agent": "js_analysis",
                "status": "early_exit", "detail": early_exit_msg[:300],
            })
            return {
                "status": "early_exit",
                "summary": early_exit_msg,
                "capability_candidates": collected_capability_candidates,
            }
        try:
            _effective_tool_choice = "required" if force_tool_choice else "auto"
            try:
                completion = llm_client_js_analysis.chat(
                    messages,
                    tools=_JS_TOOLS_SCHEMA + [_REPORT_CAPABILITY_NODES_SCHEMA],
                    tool_choice=_effective_tool_choice,
                    on_reasoning=_on_js_analysis_reasoning,
                )
            except Exception as _tc_exc:
                if not force_tool_choice:
                    raise
                logger.warning(
                    "js_analysis: tool_choice='required' rifiutato dal provider (%s) "
                    "- retry con 'auto'",
                    _tc_exc,
                )
                completion = llm_client_js_analysis.chat(
                    messages,
                    tools=_JS_TOOLS_SCHEMA + [_REPORT_CAPABILITY_NODES_SCHEMA],
                    tool_choice="auto",
                    on_reasoning=_on_js_analysis_reasoning,
                )
            force_tool_choice = False
        except LLMContextOverflowError as e:
            error_msg = (
                f"{e} Suggerimenti: riduci il numero di chunk richiesti per "
                "volta (search_js_library più mirata invece di molti "
                "get_js_chunk_detail), oppure alza LLM_JS_ANALYSIS_NUM_CTX "
                "(tenendo conto della RAM disponibile: ogni token di contesto "
                "è KV cache residente)."
            )
            emit_event({"kind": "subagent_done", "agent": "js_analysis", "status": "error", "detail": error_msg[:300]})
            return {"status": "error", "error": error_msg, "capability_candidates": collected_capability_candidates}
        except APITimeoutError:
            logger.warning(
                "Timeout sub-agente analisi JS (modello %s, iterazione %d)",
                llm_client_js_analysis.model, iteration,
            )
            error_msg = (
                f"Il modello di analisi JS ({llm_client_js_analysis.model}) non ha risposto "
                f"entro {settings.llm_js_analysis_timeout_seconds}s. Se è solo lento su "
                "contesti grandi, alza LLM_JS_ANALYSIS_REQUEST_TIMEOUT_SECONDS."
            )
            emit_event({"kind": "subagent_done", "agent": "js_analysis", "status": "error", "detail": error_msg})
            return {"status": "error", "error": error_msg, "capability_candidates": collected_capability_candidates}
        except Exception as e:  # noqa: BLE001
            logger.exception("Errore nel sub-agente di analisi JS")
            emit_event({"kind": "subagent_done", "agent": "js_analysis", "status": "error", "detail": str(e)})
            return {"status": "error", "error": str(e), "capability_candidates": collected_capability_candidates}

        msg = completion.choices[0].message

        if msg.tool_calls:
            used_any_tool = True
            messages.append(
                {
                    "role": "assistant",
                    "content": msg.content or "",
                    "tool_calls": [tc.model_dump() for tc in msg.tool_calls],
                }
            )
            produced_this_iteration = False
            for tc in msg.tool_calls:
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                emit_event(
                    {
                        "kind": "subagent_tool_call",
                        "agent": "js_analysis",
                        "tool_name": tc.function.name,
                        "args_preview": json.dumps(args, default=str)[:200],
                    }
                )
                if tc.function.name == "report_capability_nodes":
                    raw_nodes = args.get("nodes", [])
                    overflow_nodes: list[dict] = []
                    if len(raw_nodes) > _MAX_NODES_PER_REPORT:
                        overflow_nodes = raw_nodes[_MAX_NODES_PER_REPORT:]
                        raw_nodes = raw_nodes[:_MAX_NODES_PER_REPORT]
                        logger.warning(
                            "js_analysis: report_capability_nodes con %d nodi oltre "
                            "il tetto di %d per chiamata - i primi %d validati, %d "
                            "restituiti al modello per la chiamata successiva",
                            len(overflow_nodes), _MAX_NODES_PER_REPORT,
                            _MAX_NODES_PER_REPORT, len(overflow_nodes),
                        )
                    accepted, rejected = validate_capability_node_candidates(
                        raw_nodes, evidence_candidates
                    )
                    for extra in overflow_nodes:
                        rejected.append({
                            "node": extra,
                            "error": (
                                f"tetto di {_MAX_NODES_PER_REPORT} nodi per singola "
                                "chiamata raggiunto (anti-troncamento del JSON di "
                                "risposta): ri-presenta questo nodo in una NUOVA "
                                "chiamata a report_capability_nodes - continua nel "
                                "prossimo turno, ogni chiamata aggiunge e nessun "
                                "nodo è perso"
                            ),
                        })
                    for r in rejected:
                        logger.warning(
                            "js_analysis: nodo di capacità scartato (capability_type=%r, "
                            "target=%r): %s",
                            r["node"].get("capability_type"),
                            r["node"].get("target"),
                            r["error"],
                        )
                    collected_capability_candidates.extend(accepted)
                    if accepted:
                        produced_this_iteration = True
                    result = {
                        "accepted": len(accepted),
                        "rejected": rejected,
                        "total_capability_nodes_so_far": len(collected_capability_candidates),
                        "truncated_to_max_nodes_per_report": bool(overflow_nodes),
                        "max_nodes_per_report": _MAX_NODES_PER_REPORT,
                    }
                else:
                    result = _dispatch_js_tool_call(tc.function.name, args)
                    if (
                        tc.function.name == "add_finding"
                        and not (isinstance(result, dict) and result.get("error"))
                    ):
                        produced_this_iteration = True
                serialized = json.dumps(result, default=str)
                if len(serialized) > settings.tool_result_max_chars:
                    cut = serialized[: settings.tool_result_max_chars]
                    omitted = len(serialized) - len(cut)
                    content = (
                        cut
                        + f"\n\n[...TRONCATO: {omitted} caratteri omessi su {len(serialized)} "
                        "totali. Se questo era get_js_chunk_detail, il chunk scelto è troppo "
                        "grande per questo singolo risultato (non dovrebbe succedere con i "
                        "parametri di chunking di default: segnalalo come anomalia nella "
                        "sintesi finale). Se era parse_js_library o search_js_library, restringi "
                        "la ricerca o concentrati sui chunk più rilevanti invece di coprirli tutti."
                    )
                else:
                    content = serialized
                if not produced_this_iteration and _has_heuristic_signal(content):
                    produced_this_iteration = True
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "name": tc.function.name,
                        "content": content,
                    }
                )
            _compress_js_context(messages)
            iterations_without_new_output = (
                0 if produced_this_iteration else iterations_without_new_output + 1
            )
            continue

        # (rilevatore di "turno piano", il bug osservato in telemetria
        # nodes" - con finish_reason nullo e zero tool_call, e il loop lo
        summary = msg.content or ""
        invalid_reason = None
        if not summary.strip():
            invalid_reason = "empty_content"
        elif _is_plan_like_content(summary):
            invalid_reason = "plan_like_content"

        if invalid_reason is not None and not invalid_turn_retry_used:
            invalid_turn_retry_used = True
            logger.warning(
                "js_analysis: turno senza tool_call non valido (motivo=%s, "
                "modello %s, iterazione %d) - richiesto UN giro di retry",
                invalid_reason, llm_client_js_analysis.model, iteration,
            )
            emit_event({
                "kind": "js_analysis_invalid_turn",
                "agent": "js_analysis",
                "reason": invalid_reason,
                "content_preview": summary[:200],
                "iteration": iteration,
            })
            messages.append(
                {"role": "assistant", "content": msg.content or "", "tool_calls": None}
            )
            messages.append(
                {
                    "role": "user",
                    "content": (
                        "Il turno precedente non ha prodotto né una tool_call né una "
                        "sintesi. Ora: o chiami un tool, o scrivi la sintesi finale. "
                        "Non descrivere cosa stai per fare."
                    ),
                }
            )
            continue

        if invalid_reason is not None:
            emit_event({
                "kind": "js_analysis_invalid_turn_final",
                "agent": "js_analysis",
                "reason": invalid_reason,
                "content_preview": summary[:200],
                "iteration": iteration,
            })
            invalid_final_msg = (
                "Analisi interrotta: due turni consecutivi del modello senza né "
                f"tool_call né sintesi valida (ultimo motivo: {invalid_reason}). "
                f"Restituiti i parziali già raccolti: "
                f"{len(collected_capability_candidates)} nodi di capacità validati "
                "(report_capability_nodes). Controlla la tab Findings e i log del "
                "backend (kind js_analysis_invalid_turn*) per il dettaglio."
            )
            logger.error(
                "js_analysis: secondo turno invalido consecutivo (motivo=%s) - "
                "chiusura onesta coi parziali raccolti",
                invalid_reason,
            )
            emit_event({
                "kind": "subagent_done", "agent": "js_analysis",
                "status": "incomplete", "detail": invalid_final_msg[:300],
            })
            return {
                "status": "incomplete",
                "summary": invalid_final_msg,
                "capability_candidates": collected_capability_candidates,
            }

        # Gate anti-chiusura-a-vuoto (bug "conclusa con istruzioni"): il
        if (
            not vacuous_done_retry_used
            and not used_any_tool
            and not collected_capability_candidates
            and summary.strip()
        ):
            vacuous_done_retry_used = True
            force_tool_choice = True
            logger.warning(
                "js_analysis: conclusione senza nessun tool chiamato e senza nodi "
                "- richiesto UN giro di verifica anti-chiusura-a-vuoto"
            )
            emit_event({
                "kind": "subagent_summary_retry",
                "agent": "js_analysis",
                "iteration": iteration,
                "reason": "vacuous_done",
            })
            messages.append(
                {"role": "assistant", "content": msg.content or "", "tool_calls": None}
            )
            messages.append(
                {
                    "role": "user",
                    "content": (
                        "Stai concludendo l'analisi SENZA aver chiamato nessun tool "
                        "(nemmeno read_js_library/read_js_chunk), e la tua 'sintesi' è "
                        "un elenco di istruzioni generiche. Non va bene: SEI TU "
                        "l'agente che analizza il file. Chiama ORA i tool di lettura/"
                        "ricerca sul file per esaminarne davvero il contenuto, oppure "
                        "- SOLO se il file è davvero inanalizzabile - conferma la "
                        "conclusione citando CONCRETAMENTE i dati che hai nel seed "
                        "(filename, dimensione, segnali già noti) e il motivo preciso. "
                        "Mai istruzioni generiche all'operatore."
                    ),
                }
            )
            continue
        if (
            vacuous_done_retry_used
            and not used_any_tool
            and not collected_capability_candidates
        ):
            logger.error(
                "js_analysis: conclusione confermata dopo verifica, ma ancora a "
                "vuoto (nessun tool chiamato, nessun nodo) - summary sostituito "
                "con il resoconto onesto"
            )
            summary = (
                "Analisi conclusa SENZA alcuna azione eseguita: il modello non ha "
                "chiamato nessun tool (nemmeno read_js_library) nonostante un giro "
                "di verifica esplicito. Nessun nodo di capacità validato, nessun "
                "segnale raccolto. Controlla i log del backend (warning "
                "anti-chiusura-a-vuoto) e la telemetria llm_call_start (campo "
                "tool_names) per verificare che lo schema dei tool arrivi al "
                "provider."
            )
        emit_event(
            {
                "kind": "subagent_done",
                "agent": "js_analysis",
                "status": "done",
                "detail": summary[:300],
            }
        )
        done_result = {
            "status": "done",
            "summary": summary,
            "capability_candidates": collected_capability_candidates,
        }
        store.set_analysis_memo("js_analysis", memo_key, done_result)
        return done_result

    incomplete_msg = (
        "Analisi non conclusa entro il limite di iterazioni del sub-agente "
        f"({settings.js_analysis_max_iterations}). Raccolto comunque: "
        f"{len(collected_capability_candidates)} nodi di capacità validati. "
        "Riprova con un'istruzione più "
        "mirata (es. un pattern/endpoint specifico da cercare con search_js_library "
        "invece di un'analisi esaustiva dell'intero file)."
    )
    emit_event(
        {"kind": "subagent_done", "agent": "js_analysis", "status": "incomplete", "detail": incomplete_msg}
    )
    return {
        "status": "incomplete",
        "summary": incomplete_msg,
        "capability_candidates": collected_capability_candidates,
    }


def correlate_analysis_signals(signals):
    try:
        from .hunt_agent import correlate_analysis_signals as _c
        return _c(signals)
    except Exception:
        return list(signals or [])


cross_chunk_correlation = correlate_analysis_signals
merge_analysis_signals = correlate_analysis_signals
