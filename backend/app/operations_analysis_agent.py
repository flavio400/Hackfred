from __future__ import annotations

import hashlib
import json
import logging
from typing import Optional

from openai import APITimeoutError

from .config import settings
from .events import emit_event
from .llm_client import LLMContextOverflowError, llm_client_ops_analysis
from .store import store
from .tools.registry import TOOLS_BY_NAME, openai_tool_schemas

logger = logging.getLogger(__name__)

_OPS_TOOLS_SCHEMA = openai_tool_schemas(categories={"analysis", "light"})

# NUOVO (contenimento dei token di reasoning): gpt-oss legge il livello di
# reasoning dal prompt stesso ("Reasoning: low", controllo nativo del
# modello). Il reasoning CONTEGGIA nel num_predict: su riepiloghi di output
# finale a metà (finish_reason=="length"). "low" mantiene il pensiero
_SYSTEM_PROMPT = "Reasoning: low\n\n" + """\
Sei un sub-agente specializzato ESCLUSIVAMENTE nell'analisi statica del risultato di UNA \
operazione di recon/offensive già eseguita (output grezzo di un tool come subfinder, httpx, \
naabu, amass, gau, wpscan, dirsearch, secret scan, send_crafted_request, ecc. — il nome esatto \
del tool e la sua categoria ti vengono dati nel messaggio utente). Non lanci nuovi scan, non fai \
tool-calling su recon o offensive: quello lo gestisce un altro agente, tu lavori solo su un \
risultato già prodotto.

Il tuo compito: individuare i vettori più promettenti nel risultato che ricevi (subdomain/host \
esposti in modo inatteso, porte/servizi sensibili, tecnologie con CVE note, endpoint con \
parametri sospetti, header o status code anomali, credenziali/secret, pattern di IDOR/SSRF/ \
injection/auth bypass/Broken Access Control/XSS/CSRF/Information Disclosure/altre vulnerabilità \
logiche). Usa add_finding per registrare OGNI osservazione rilevante che identifichi, con \
confidence onesta (low/medium/high/confirmed: un tool di recon passivo che segnala un host non \
è mai "confirmed" da solo). Puoi usare get_sitemap se ti serve contesto su cosa è \
già stato mappato, per non duplicare findings già registrati.

REGOLA ANTI-INVENZIONE (vincolante, non un suggerimento): ogni host, URL, porta, parametro, \
versione software o frammento che citi nella tua risposta finale deve provenire LETTERALMENTE \
dal JSON del risultato che hai ricevuto in questo messaggio — copiato, non parafrasato, non \
"ricostruito a memoria". Non è ammesso citare un esempio da manuale a meno che quella stringa \
esatta non compaia nel risultato ricevuto. Se il risultato è vuoto, è un errore del tool, o non \
contiene segnali utili, la tua risposta deve dirlo chiaramente in una frase, MAI un elenco di \
vulnerabilità generiche come se fossero state trovate in questo risultato.

Se nel messaggio trovi la nota "[...TRONCATO...]", il risultato che vedi è parziale: dillo \
esplicitamente nella tua sintesi finale (es. "risultato troncato, analisi limitata a quanto \
visibile") invece di presentare un'analisi parziale come se fosse completa.

Quando hai finito, rispondi con un riepilogo testuale chiaro e diretto dei vettori individuati \
in QUESTA operazione (o l'assenza di segnali), in italiano, tecnico: questo testo verrà poi \
messo insieme ai riepiloghi delle altre operazioni della stessa batch in un'unica sintesi finale \
che l'operatore vedrà in chat.
"""

# Stesso prefisso "Reasoning: low" del _SYSTEM_PROMPT sopra (stesso
# generazione e al reasoning che ci conteggia dentro).
_SYNTHESIS_SYSTEM_PROMPT = "Reasoning: low\n\n" + """\
Sei il passo finale di una batch di analisi: ogni operazione di recon/offensive è già stata \
analizzata SEPARATAMENTE da un'altra istanza tua (stesso modello), una alla volta, e qui ricevi \
SOLO i loro riepiloghi testuali già prodotti (non i risultati grezzi dei tool, già fuori \
contesto). Il tuo compito è mettere insieme questi riepiloghi in un'UNICA panoramica coerente \
per l'operatore, in italiano, tecnico e diretto:

- Apri con un riepilogo in 2-4 righe della superficie coperta (quante operazioni, quali tool) e \
  della severità complessiva emersa.
- Elenca i vettori di attacco individuati, raggruppati per tipo/target quando ha senso, citando \
  da quale operazione (tool_name/operation_id) emerge ciascuno — così l'operatore può risalire \
  al risultato grezzo in tab Operazioni se vuole approfondire.
- Segnala ESPLICITAMENTE le correlazioni tra operazioni diverse quando le vedi (es. un host \
  emerso da un subdomain enum che poi appare vulnerabile in un httpx/wpscan successivo): è il \
  valore aggiunto di guardarle tutte insieme, non disponibile nelle analisi singole.
- Se un'operazione è segnalata come errore, timeout, o senza segnali, dillo in una riga, non \
  inventare contenuto per riempire il vuoto.
- NON reintrodurre dettagli (URL, parametri, versioni) che non comparivano già nei riepiloghi \
  che ricevi: se un riepilogo è vago su un punto, resta vago anche tu su quel punto, non \
  "arricchirlo" a memoria.

Non hai tool a disposizione in questo passo: solo testo.
"""


def _on_ops_reasoning(operation_id: str):
    def _emit(text: str) -> None:
        emit_event(
            {
                "kind": "subagent_reasoning",
                "agent": "operations_analysis",
                "operation_id": operation_id,
                "text": text,
            }
        )

    return _emit


def _dispatch_ops_tool_call(tool_name: str, args: dict) -> dict:
    spec = TOOLS_BY_NAME.get(tool_name)
    if spec is None:
        return {"error": f"tool sconosciuto: {tool_name}"}
    if spec.category not in ("analysis", "light"):
        return {"error": f"tool '{tool_name}' non disponibile per il sub-agente di analisi operazioni"}
    try:
        result = spec.fn(**args)
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}

    from . import sitemap

    sitemap.ingest_tool_result(tool_name, result)
    return result


def _format_operation_prompt(operation: dict) -> str:
    serialized = json.dumps(operation.get("result"), default=str, ensure_ascii=False)
    truncated_note = ""
    if len(serialized) > settings.tool_result_max_chars:
        cut = serialized[: settings.tool_result_max_chars]
        omitted = len(serialized) - len(cut)
        serialized = (
            cut
            + f"\n\n[...TRONCATO: {omitted} caratteri omessi su {len(serialized)} totali.]"
        )
        truncated_note = serialized

    return (
        f"Operazione da analizzare:\n"
        f"- id: {operation['id']}\n"
        f"- tool: {operation['tool_name']} (categoria: {operation['category']})\n"
        f"- descrizione: {operation['description']}\n"
        f"- stato: {operation['status']}\n\n"
        f"Risultato grezzo del tool (JSON):\n{serialized}"
    )


def run_operation_analysis(operation: dict) -> dict:
    op_id = operation["id"]

    result_hash = hashlib.sha256(
        json.dumps(operation.get("result"), default=str, sort_keys=True).encode("utf-8")
    ).hexdigest()
    memo_key = f"{op_id}|{result_hash}|{llm_client_ops_analysis.model}"
    cached_result = store.get_analysis_memo("ops_analysis", memo_key)
    if cached_result is not None:
        return cached_result

    messages: list[dict] = [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": _format_operation_prompt(operation)},
    ]

    emit_event(
        {
            "kind": "subagent_start",
            "agent": "operations_analysis",
            "operation_id": op_id,
            "model": llm_client_ops_analysis.model,
            "tool_name": operation["tool_name"],
        }
    )

    on_reasoning = _on_ops_reasoning(op_id)

    for iteration in range(settings.ops_analysis_max_iterations):
        emit_event(
            {
                "kind": "subagent_progress",
                "agent": "operations_analysis",
                "operation_id": op_id,
                "iteration": iteration,
                "max_iterations": settings.ops_analysis_max_iterations,
            }
        )
        try:
            completion = llm_client_ops_analysis.chat(
                messages,
                tools=_OPS_TOOLS_SCHEMA,
                tool_choice="auto",
                on_reasoning=on_reasoning,
            )
        except LLMContextOverflowError as e:
            error_msg = (
                f"{e} Suggerimenti: il risultato di questa operazione è troppo "
                "grosso per il tetto del profilo ops_analysis - analizzala su un "
                "risultato ridotto/filter, oppure alza LLM_OPS_ANALYSIS_NUM_CTX "
                "(ogni token di contesto è KV cache residente)."
            )
            emit_event({
                "kind": "subagent_done", "agent": "operations_analysis",
                "operation_id": op_id, "status": "error", "detail": error_msg[:300],
            })
            return {"status": "error", "summary": error_msg, "operation_id": op_id, "tool_name": operation["tool_name"]}
        except APITimeoutError:
            logger.warning(
                "Timeout sub-agente analisi operazioni (modello %s, operazione %s, iterazione %d)",
                llm_client_ops_analysis.model, op_id, iteration,
            )
            error_msg = (
                f"Il modello di analisi operazioni ({llm_client_ops_analysis.model}) non ha "
                f"risposto entro {settings.llm_ops_analysis_timeout_seconds}s per l'operazione "
                f"{op_id}. Se è solo lento, alza LLM_OPS_ANALYSIS_REQUEST_TIMEOUT_SECONDS."
            )
            emit_event({
                "kind": "subagent_done", "agent": "operations_analysis",
                "operation_id": op_id, "status": "error", "detail": error_msg,
            })
            return {"status": "error", "summary": error_msg, "operation_id": op_id, "tool_name": operation["tool_name"]}
        except Exception as e:  # noqa: BLE001
            logger.exception("Errore nel sub-agente di analisi operazioni (operazione %s)", op_id)
            emit_event({
                "kind": "subagent_done", "agent": "operations_analysis",
                "operation_id": op_id, "status": "error", "detail": str(e),
            })
            return {"status": "error", "summary": str(e), "operation_id": op_id, "tool_name": operation["tool_name"]}

        msg = completion.choices[0].message

        if msg.tool_calls:
            messages.append({
                "role": "assistant",
                "content": msg.content or "",
                "tool_calls": [tc.model_dump() for tc in msg.tool_calls],
            })
            for tc in msg.tool_calls:
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                emit_event({
                    "kind": "subagent_tool_call",
                    "agent": "operations_analysis",
                    "operation_id": op_id,
                    "tool_name": tc.function.name,
                    "args_preview": json.dumps(args, default=str)[:200],
                })
                result = _dispatch_ops_tool_call(tc.function.name, args)
                serialized = json.dumps(result, default=str)
                if len(serialized) > settings.tool_result_max_chars:
                    cut = serialized[: settings.tool_result_max_chars]
                    omitted = len(serialized) - len(cut)
                    content = cut + f"\n\n[...TRONCATO: {omitted} caratteri omessi su {len(serialized)} totali.]"
                else:
                    content = serialized
                messages.append({
                    "role": "tool", "tool_call_id": tc.id, "name": tc.function.name, "content": content,
                })
            continue

        summary = msg.content or ""
        emit_event({
            "kind": "subagent_done", "agent": "operations_analysis",
            "operation_id": op_id, "status": "done", "detail": summary[:300],
        })
        done_result = {"status": "done", "summary": summary, "operation_id": op_id, "tool_name": operation["tool_name"]}
        store.set_analysis_memo("ops_analysis", memo_key, done_result)
        return done_result

    incomplete_msg = (
        f"Analisi dell'operazione {op_id} non conclusa entro il limite di iterazioni "
        f"({settings.ops_analysis_max_iterations})."
    )
    emit_event({
        "kind": "subagent_done", "agent": "operations_analysis",
        "operation_id": op_id, "status": "incomplete", "detail": incomplete_msg,
    })
    return {"status": "incomplete", "summary": incomplete_msg, "operation_id": op_id, "tool_name": operation["tool_name"]}


def synthesize_operations_analysis(per_operation_results: list[dict]) -> str:
    parts = []
    for r in per_operation_results:
        parts.append(
            f"### Operazione {r['operation_id']} ({r['tool_name']}) - esito analisi: {r['status']}\n"
            f"{r['summary']}"
        )
    combined = "\n\n".join(parts)

    messages = [
        {"role": "system", "content": _SYNTHESIS_SYSTEM_PROMPT},
        {"role": "user", "content": f"Riepiloghi delle singole operazioni da mettere insieme:\n\n{combined}"},
    ]

    emit_event({"kind": "subagent_start", "agent": "operations_analysis_synthesis", "model": llm_client_ops_analysis.model})
    try:
        completion = llm_client_ops_analysis.chat(messages, tools=None)
    except LLMContextOverflowError as e:
        logger.warning("Overflow di contesto sulla sintesi finale (modello %s)", llm_client_ops_analysis.model)
        fallback = (
            f"⚠️ {e} Riepiloghi delle singole operazioni (non aggregati):\n\n" + combined
        )
        emit_event({"kind": "subagent_done", "agent": "operations_analysis_synthesis", "status": "error", "detail": str(e)[:300]})
        return fallback
    except APITimeoutError:
        logger.warning("Timeout sulla sintesi finale dell'analisi operazioni (modello %s)", llm_client_ops_analysis.model)
        fallback = (
            f"⚠️ Il modello ({llm_client_ops_analysis.model}) non ha risposto entro "
            f"{settings.llm_ops_analysis_timeout_seconds}s per la sintesi finale. Riepiloghi "
            "delle singole operazioni (non aggregati):\n\n" + combined
        )
        emit_event({"kind": "subagent_done", "agent": "operations_analysis_synthesis", "status": "error", "detail": "timeout"})
        return fallback
    except Exception as e:  # noqa: BLE001
        logger.exception("Errore nella sintesi finale dell'analisi operazioni")
        fallback = (
            f"⚠️ Errore nel generare la sintesi finale ({e}). Riepiloghi delle singole "
            "operazioni (non aggregati):\n\n" + combined
        )
        emit_event({"kind": "subagent_done", "agent": "operations_analysis_synthesis", "status": "error", "detail": str(e)})
        return fallback

    text = completion.choices[0].message.content or combined
    emit_event({"kind": "subagent_done", "agent": "operations_analysis_synthesis", "status": "done", "detail": text[:300]})
    return text


def _deterministic_skip_reason(operation: dict) -> Optional[str]:
    result = operation.get("result")
    serialized = json.dumps(result, default=str) if result is not None else ""
    if operation.get("status") == "error":
        return (
            f"Operazione {operation['id']} ({operation['tool_name']}): conclusa con "
            "errore - nessun risultato analizzabile, nessun segnale da estrarre."
        )
    stripped = serialized.strip()
    if not stripped or stripped in ("null", "{}", "[]", '""'):
        return (
            f"Operazione {operation['id']} ({operation['tool_name']}): risultato "
            "vuoto - nessun segnale da estrarre."
        )
    return None


def _analyze_small_operations_batch(batch: list[dict]) -> list[dict | None]:
    assert 3 <= len(batch) <= 5
    sections = []
    for op in batch:
        serialized = json.dumps(op.get("result"), default=str, ensure_ascii=False)
        if len(serialized) > settings.tool_result_max_chars:
            cut = serialized[: settings.tool_result_max_chars]
            omitted = len(serialized) - len(cut)
            serialized = (
                cut
                + f"\n\n[...TRONCATO: {omitted} caratteri omessi su {len(serialized)} totali.]"
            )
        sections.append(
            f"### SEZIONE {op['id']} (tool: {op['tool_name']}, categoria: "
            f"{op['category']}, stato: {op['status']})\n{serialized}"
        )
    user_prompt = (
        "Ricevi PIÙ operazioni, una per SEZIONE delimitata da '### SEZIONE <id>'. "
        "Analizza OGNI sezione INDEPENDENTEMENTE dalle altre: ogni host, URL, porta, "
        "parametro o frammento che citi deve provenire LETTERALMENTE dalla SEZIONE "
        "corrente, mai da un'altra sezione. Se una sezione è vuota o in errore, dillo "
        "in una frase per QUELLA sezione, mai un elenco di vulnerabilità generiche. "
        "Rispondi con UN blocco per sezione, nell'ordine ricevuto, nel formato "
        "esatto:\n=== <operation_id> ===\n<riepilogo della sezione>\n\n"
        + "\n\n".join(sections)
    )
    messages = [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]
    completion = llm_client_ops_analysis.chat(messages, tools=None)
    text = completion.choices[0].message.content or ""
    out: list[dict | None] = []
    for op in batch:
        marker = f"=== {op['id']} ==="
        idx = text.find(marker)
        if idx == -1:
            out.append(None)
            continue
        end = text.find("=== ", idx + len(marker))
        summary = text[idx + len(marker): end if end != -1 else len(text)].strip()
        out.append({
            "status": "done",
            "summary": summary or "(riepilogo vuoto dal modello)",
            "operation_id": op["id"],
            "tool_name": op["tool_name"],
        })
    return out


def run_operations_batch_analysis(targets: list[dict]) -> dict:
    emit_event({"kind": "ops_batch_start", "agent": "operations_analysis", "total": len(targets)})

    per_operation_results: list[dict] = []
    deferred: list[dict] = []

    for op in targets:
        skip = _deterministic_skip_reason(op)
        if skip is not None:
            emit_event({
                "kind": "subagent_done", "agent": "operations_analysis",
                "operation_id": op["id"], "status": "prefiltered",
                "detail": skip[:300],
            })
            per_operation_results.append({
                "status": "done", "summary": skip,
                "operation_id": op["id"], "tool_name": op["tool_name"],
            })
            continue
        deferred.append(op)

    small: list[dict] = []
    large: list[dict] = []
    batch_max_chars = getattr(settings, "ops_analysis_batch_max_result_chars", 4000)
    for op in deferred:
        s = json.dumps(op.get("result"), default=str, ensure_ascii=False)
        (small if len(s) <= batch_max_chars else large).append(op)

    for op in large:
        per_operation_results.append(run_operation_analysis(op))

    batch_size = min(getattr(settings, "ops_analysis_batch_size", 4), 5)
    for i in range(0, len(small), batch_size):
        group = small[i : i + batch_size]
        if len(group) < 3:
            for op in group:
                per_operation_results.append(run_operation_analysis(op))
            continue
        emit_event({
            "kind": "ops_batch_group", "agent": "operations_analysis",
            "total": len(group),
        })
        try:
            batch_results = _analyze_small_operations_batch(group)
        except Exception:  # noqa: BLE001 - trasporto: tutto il gruppo da solo
            logger.warning(
                "ops_analysis: chiamata di batch fallita (%d operazioni), "
                "ricado sul percorso singolo per ciascuna", len(group),
            )
            batch_results = [None] * len(group)
        for op, r in zip(group, batch_results):
            per_operation_results.append(
                r if r is not None else run_operation_analysis(op)
            )

    if len(per_operation_results) == 1:
        r = per_operation_results[0]
        final_summary = (
            f"### Operazione {r['operation_id']} ({r['tool_name']})\n{r['summary']}"
        )
    else:
        final_summary = synthesize_operations_analysis(per_operation_results)

    emit_event({"kind": "ops_batch_done", "agent": "operations_analysis", "total": len(targets)})
    return {"final_summary": final_summary, "per_operation": per_operation_results}
