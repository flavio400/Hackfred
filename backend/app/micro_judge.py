

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from . import llm_slots
from .config import settings
from .events import emit_event
from .llm_client import llm_client_micro_judge, llm_client_verdict

logger = logging.getLogger("hackfred.micro_judge")




def _parse_verdict_json(content: Optional[str]) -> Optional[dict]:
    if not content or not content.strip():
        return None
    text = content.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:]
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


_MICRO_JUDGE_CLIENTS: dict[str, Any] = {
    "verdetto": llm_client_verdict,
}

_MICRO_JUDGE_ROLE_VERDICT = "verdetto"

TRIAGE_RECON_ROLE = "triage_recon"
if TRIAGE_RECON_ROLE not in _MICRO_JUDGE_CLIENTS:
    _MICRO_JUDGE_CLIENTS[TRIAGE_RECON_ROLE] = llm_client_micro_judge

SEGNALE_DUMP_ROLE = "segnale_dump"
if SEGNALE_DUMP_ROLE not in _MICRO_JUDGE_CLIENTS:
    _MICRO_JUDGE_CLIENTS[SEGNALE_DUMP_ROLE] = llm_client_micro_judge

ISTANZA_PAYLOAD_ROLE = "istanza_payload"
if ISTANZA_PAYLOAD_ROLE not in _MICRO_JUDGE_CLIENTS:
    _MICRO_JUDGE_CLIENTS[ISTANZA_PAYLOAD_ROLE] = llm_client_micro_judge


@dataclass
class MicroJudgeResult:
    ok: bool
    data: Optional[dict] = None
    reason: str = ""


def run_micro_judge(
    *,
    role: str,
    system_prompt: str,
    user_payload: dict,
    json_schema: Optional[str] = None,
    validators: Optional[list[Callable[[dict], Optional[str]]]] = None,
    max_retries: Optional[int] = None,
    decision_field: str = "verdict",
    ensemble_n: int = 1,
    temperature: Optional[float] = None,
    seed: Optional[int] = None,
    json_slot: Optional[str] = None,
) -> MicroJudgeResult:
    
    ensemble_n = int(ensemble_n or 1)
    if ensemble_n > 1:
        from .judge_pool import run_micro_judge_ensemble

        outcome = run_micro_judge_ensemble(
            role=role,
            system_prompt=system_prompt,
            user_payload=user_payload,
            json_schema=json_schema,
            validators=validators,
            max_retries=max_retries,
            decision_field=decision_field,
            ensemble_n=ensemble_n,
            json_slot=json_slot,
        )
        return MicroJudgeResult(
            ok=bool(outcome.get("ok")),
            data=outcome.get("data"),
            reason=str(outcome.get("reason") or ""),
        )

    client = _MICRO_JUDGE_CLIENTS.get(role)
    if client is None:
        raise ValueError(
            f"run_micro_judge: nessun client LLM registrato per il ruolo {role!r} "
            "(fail-closed, vedi _MICRO_JUDGE_CLIENTS in micro_judge.py)"
        )

    if max_retries is None:
        max_retries = getattr(settings, "micro_judge_max_retries", None)
        if max_retries is None:
            max_retries = getattr(settings, "verdict_max_retries", 1)
    max_retries = max(0, int(max_retries))

    system = system_prompt
    if json_schema:
        system = (
            system_prompt.rstrip()
            + "\n\nSchema JSON atteso dell'output (rispondi SOLO con un "
            "oggetto conforme, nessun testo prima o dopo):\n"
            + json_schema
        )

    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
    ]

    slot_schema = llm_slots.schema_for(json_slot) if json_slot else None

    attempts = 0
    parsed: Optional[dict] = None
    while True:
        try:
            response = client.chat(
                messages,
                temperature=temperature,
                seed=seed,
                json_mode=bool(json_slot),
                json_schema=slot_schema,
            )
        except Exception:  # noqa: BLE001 - provider giù/malato: fail-closed
            logger.exception(
                "micro_judge[%s]: chiamata LLM fallita, risultato fail-closed", role
            )
            return MicroJudgeResult(
                ok=False, reason="errore di trasporto della chiamata LLM"
            )
        content = None
        choices = getattr(response, "choices", None)
        if choices:
            content = getattr(choices[0].message, "content", None)
        parsed = _parse_verdict_json(content)
        if parsed is not None:
            break
        if attempts >= max_retries:
            return MicroJudgeResult(
                ok=False,
                reason=(
                    "risposta non è un JSON oggetto valido dopo "
                    f"{attempts + 1} tentativi"
                ),
            )
        attempts += 1

    for validator in validators or ():
        reason = validator(parsed)
        if reason is not None:
            return MicroJudgeResult(ok=False, data=parsed, reason=str(reason))
    if json_slot:
        slot_reason = llm_slots.validate_slot(json_slot, parsed)
        if slot_reason is not None:
            return MicroJudgeResult(ok=False, data=parsed, reason=slot_reason)
    return MicroJudgeResult(ok=True, data=parsed)


def _emit_micro_judge_event(event: dict) -> None:
    event = dict(event)
    event.setdefault("ts", time.time())
    try:
        emit_event(event)
    except Exception:  # noqa: BLE001
        logger.exception("micro_judge: emit_event ha sollevato, ignorata")




_TRIAGE_RECON_SYSTEM_PROMPT = (
    "Sei il ruolo 'triage_recon' di un tool di pentest autorizzato. Ricevi "
    "l'output RAW di UN singolo tool di recon eseguito davvero su UN target "
    "(già troncato a un tetto fisso: giudica SOLO sulla parte visibile), ed "
    "estrai SOLO i segnali utili per l'attacco che sono LETTERALMENTE "
    "presenti in quell'output.\n"
    "Regole severe:\n"
    "- Un 'segnale' è un fatto osservabile nell'output: una tecnologia "
    "rilevata, un path/endpoint interessante, uno status code anomalo, un "
    "header rivelatore, una porta aperta, un sottoinsieme interessante, un "
    "errore informativo.\n"
    "- Per OGNI segnale 'evidenza' DEVE essere una sottostringa VERBATIM "
    "copiata carattere per carattere dall'output raw (il frammento esatto "
    "che dimostra il segnale) e 'evidenza_offset' è la posizione carattere "
    "di INIZIO di quel frammento nell'output. Un'evidenza inventata, "
    "parafrasata o presa da fuori rende il segnale INVALIDO - verrà "
    "scartato dal codice.\n"
    "- 'confidenza' è un numero fra 0.0 e 1.0 su quanto il frammento è "
    "davvero il segnale dichiarato.\n"
    "- Se l'output non contiene nessun segnale utile, rispondi con la lista "
    "'segnali' VUOTA: un output povero è un dato, non un fallimento.\n"
    "- 'note' è una frase brevissima in italiano che riassume l'output "
    "(es. 'host vivo, solo redirect 301'), senza inventare nulla.\n"
    "- Rispondi SOLO con un oggetto JSON su una riga, senza testo prima o "
    "dopo."
)

_TRIAGE_RECON_JSON_SCHEMA = (
    '{"segnali": [{"tipo": str, "target": str, "evidenza": str, '
    '"evidenza_offset": int, "confidenza": float}], "note": str}'
)


def _cap_triage_output(raw_output: str) -> tuple[str, bool]:
    cap = max(500, int(getattr(settings, "triage_recon_max_output_chars", 6000)))
    if len(raw_output) <= cap:
        return raw_output, False
    return (
        raw_output[:cap]
        + "\n[... OUTPUT TRONCATO A "
        + str(cap)
        + " CARATTERI: giudica SOLO sulla parte visibile ...]"
    ), True


def _triage_validator(raw_output: str, hunt_id: str, target: str) -> Callable[[dict], Optional[str]]:
    def _validate(parsed: dict) -> Optional[str]:
        segnali = parsed.get("segnali")
        if segnali is None:
            return "output senza campo 'segnali'"
        if not isinstance(segnali, list):
            segnali = [segnali]
        note = parsed.get("note")
        parsed["note"] = note if isinstance(note, str) else ""

        verified: list[dict] = []
        for item in segnali:
            if not isinstance(item, dict):
                _emit_micro_judge_event(
                    {
                        "type": "triage_signal_rejected",
                        "hunt_id": hunt_id,
                        "target": target,
                        "reason": "segnale non è un oggetto",
                    }
                )
                continue
            tipo = item.get("tipo")
            tipo = tipo.strip() if isinstance(tipo, str) else None
            tgt = item.get("target")
            tgt = tgt.strip() if isinstance(tgt, str) else target
            evidenza = item.get("evidenza")
            confidenza = item.get("confidenza")
            if not tipo or not isinstance(evidenza, str) or not evidenza:
                _emit_micro_judge_event(
                    {
                        "type": "triage_signal_rejected",
                        "hunt_id": hunt_id,
                        "target": target,
                        "reason": "segnale senza 'tipo' o 'evidenza' non vuoti",
                        "tipo": tipo or "",
                    }
                )
                continue
            offset = raw_output.find(evidenza)
            if offset < 0:
                _emit_micro_judge_event(
                    {
                        "type": "triage_signal_rejected",
                        "hunt_id": hunt_id,
                        "target": target,
                        "reason": (
                            "evidenza non è una sottostringa VERBATIM "
                            "dell'output raw del tool"
                        ),
                        "tipo": tipo,
                        "evidenza": evidenza[:200],
                    }
                )
                continue
            try:
                confidenza_num = max(0.0, min(1.0, float(confidenza)))
            except (TypeError, ValueError):
                confidenza_num = 0.0
            verified.append(
                {
                    "tipo": tipo,
                    "target": tgt,
                    "evidenza": evidenza,
                    "evidenza_offset": offset,
                    "confidenza": confidenza_num,
                }
            )
        parsed["segnali"] = verified
        return None

    return _validate


def _triage_raw_text(result: Any) -> str:
    if isinstance(result, dict):
        stdout = result.get("stdout")
        stderr = result.get("stderr")
        if isinstance(stdout, str) and stdout.strip():
            text = stdout
            if isinstance(stderr, str) and stderr.strip():
                text += "\n--- stderr ---\n" + stderr
            return text
        if isinstance(result.get("error"), str):
            return str(result["error"])
        return json.dumps(result, ensure_ascii=False, default=str)
    if result is None:
        return ""
    return str(result)


def run_triage_recon_judgment(
    *,
    hunt_id: str,
    tool_name: str,
    target: str,
    result: Any,
) -> MicroJudgeResult:
    
    raw_output = _triage_raw_text(result)
    capped, truncated = _cap_triage_output(raw_output)

    user_payload: dict = {
        "tool_name": tool_name,
        "target": target,
        "output_raw": capped,
    }
    if truncated:
        user_payload["nota_troncamento"] = (
            "l'output è stato troncato deterministicamente per il tetto "
            "del ruolo: giudica SOLO sulla parte visibile, senza presupporre "
            "nulla sulla parte tagliata"
        )

    return run_micro_judge(
        role=TRIAGE_RECON_ROLE,
        system_prompt=_TRIAGE_RECON_SYSTEM_PROMPT,
        user_payload=user_payload,
        json_schema=_TRIAGE_RECON_JSON_SCHEMA,
        validators=[_triage_validator(raw_output, hunt_id, target)],
        max_retries=None,
        decision_field="note",
        json_slot=llm_slots.TRIAGE_RECON,
    )




def grade_triage_recon(
    *,
    tool_name: str,
    aggregated_results: dict,
    judgments: dict[str, dict],
) -> dict:
    
    max_signals = max(1, int(getattr(settings, "triage_recon_max_signals", 40)))

    fused: list[dict] = []
    seen: dict[tuple[str, str], dict] = {}
    error_targets: dict[str, Any] = {}
    empty_targets: list[str] = []
    failed_targets: dict[str, Any] = {}
    notes: dict[str, str] = {}

    for target in sorted(aggregated_results.keys()):
        result = aggregated_results[target]
        is_error = isinstance(result, dict) and "error" in result and "stdout" not in result
        if is_error:
            error_targets[target] = result
            continue
        judgment = judgments.get(target)
        if judgment is None:
            failed_targets[target] = result
            continue
        note = judgment.get("note")
        if isinstance(note, str) and note.strip():
            notes[target] = note.strip()
        segnali = judgment.get("segnali") or []
        if not segnali:
            empty_targets.append(target)
            continue
        for signal in segnali:
            key = (str(signal.get("target", target)), str(signal.get("tipo", "")))
            current = seen.get(key)
            if current is None or float(signal.get("confidenza", 0.0)) > float(
                current.get("confidenza", 0.0)
            ):
                seen[key] = signal

    fused = list(seen.values())
    fused.sort(
        key=lambda s: (
            -float(s.get("confidenza", 0.0)),
            str(s.get("target", "")),
            str(s.get("tipo", "")),
        )
    )
    truncated_signals = 0
    if len(fused) > max_signals:
        truncated_signals = len(fused) - max_signals
        fused = fused[:max_signals]

    digest: dict = {
        "triage_recon": "digest_segnali",
        "tool_name": tool_name,
        "segnali": fused,
        "target_senza_segnali": empty_targets,
        "target_error": error_targets,
        "target_non_triagiati": failed_targets,
        "note_per_target": notes,
    }
    if truncated_signals:
        digest["_notice"] = (
            f"digest troncato a {max_signals} segnali ({truncated_signals} in "
            "eccesso omessi, ordinati per confidenza crescente): ripeti il "
            "recon mirato se servono gli altri."
        )
    return digest


def triage_recon_batch_digest(
    *,
    hunt_id: str,
    tool_name: str,
    aggregated_results: dict,
) -> Optional[dict]:
    
    from .judge_pool import submit_micro_judge

    triageable: list[str] = []
    for target, result in aggregated_results.items():
        if isinstance(result, dict) and "error" in result and "stdout" not in result:
            continue
        triageable.append(target)

    if not triageable:
        _emit_micro_judge_event(
            {
                "type": "triage_recon_fallback",
                "hunt_id": hunt_id,
                "tool_name": tool_name,
                "reason": "nessun risultato del batch è triagiabile (tutti errori)",
            }
        )
        return None

    _emit_micro_judge_event(
        {
            "type": "triage_recon_batch_start",
            "hunt_id": hunt_id,
            "tool_name": tool_name,
            "targets": triageable,
        }
    )

    futures: dict[str, Any] = {}
    for target in triageable:
        raw_output = _triage_raw_text(aggregated_results[target])
        capped, truncated = _cap_triage_output(raw_output)
        user_payload: dict = {
            "tool_name": tool_name,
            "target": target,
            "output_raw": capped,
        }
        if truncated:
            user_payload["nota_troncamento"] = (
                "l'output è stato troncato deterministicamente per il tetto "
                "del ruolo: giudica SOLO sulla parte visibile, senza presupporre "
                "nulla sulla parte tagliata"
            )
        futures[target] = submit_micro_judge(
            role=TRIAGE_RECON_ROLE,
            system_prompt=_TRIAGE_RECON_SYSTEM_PROMPT,
            user_payload=user_payload,
            json_schema=_TRIAGE_RECON_JSON_SCHEMA,
            validators=[_triage_validator(raw_output, hunt_id, target)],
            max_retries=None,
            decision_field="note",
        )

    judgments: dict[str, Optional[dict]] = {}
    for target in triageable:
        try:
            outcome = futures[target].result()
            judgments[target] = outcome.get("data") if outcome.get("ok") else None
        except Exception:  # noqa: BLE001 - fail-closed per singolo target
            logger.exception(
                "triage_recon: giudizio fallito per target %s (hunt %s)", target, hunt_id
            )
            judgments[target] = None

    digest = grade_triage_recon(
        tool_name=tool_name,
        aggregated_results=aggregated_results,
        judgments=judgments,
    )

    ok_count = sum(1 for v in judgments.values() if v is not None)
    if ok_count == 0:
        _emit_micro_judge_event(
            {
                "type": "triage_recon_fallback",
                "hunt_id": hunt_id,
                "tool_name": tool_name,
                "reason": "tutti i micro-giudici del batch sono falliti",
            }
        )
        return None

    _emit_micro_judge_event(
        {
            "type": "triage_recon_batch_done",
            "hunt_id": hunt_id,
            "tool_name": tool_name,
            "giudici_ok": ok_count,
            "giudici_falliti": len(triageable) - ok_count,
            "segnali_totali": len(digest.get("segnali", [])),
        }
    )
    return digest


_DUMP_SIGNAL_CATEGORIES: tuple[str, ...] = (
    "open_redirect",
    "xss_reflected",
    "sqli_boolean",
    "idor",
    "ssrf",
    "csrf",
    "auth_bypass",
    "info_disclosure",
    "secret_exposure",
    "cors_misconfiguration",
    "prototype_pollution",
    "graphql_introspection",
    "nessuna",
)

_SEGNALE_DUMP_SYSTEM_PROMPT = (
    "Sei il ruolo 'segnale_dump' di un tool di pentest autorizzato. Ricevi "
    "il contenuto di UN SINGOLO item (una richiesta HTTP del dump caricato "
    "dall'utente, oppure un chunk di libreria JS) e devi dire SOLO se contiene "
    "il segnale di UN vettore d'attacco, citandolo.\n"
    "Regole severe:\n"
    "- 'categoria' DEVE essere UNA di: " + ", ".join(_DUMP_SIGNAL_CATEGORIES) + ".\n"
    "- Se l'item contiene un segnale concreto, 'citazione' DEVE essere una "
    "sottostringa VERBATIM copiata carattere per carattere dall'item (il "
    "frammento esatto che dimostra il segnale). Una citazione inventata, "
    "parafrasata o da fuori rende il segnale INVALIDO - verrà scartata dal "
    "codice.\n"
    "- Se NON c'è nessun segnale concreto, rispondi categoria='nessuna' con "
    "'citazione' vuota: un item povero è un dato, non un fallimento. NON "
    "forzare una categoria per riempire il vuoto.\n"
    "- 'confidenza' è un numero fra 0.0 e 1.0 su quanto la citazione è davvero "
    "il segnale dichiarato (non su quanto sarebbe grave il vettore).\n"
    "- 'nota' è una frase brevissima in italiano sul PERCHÉ è quel segnale, "
    "senza inventare nulla.\n"
    "- Rispondi SOLO con un oggetto JSON su una riga, senza testo prima o "
    " dopo."
)

_SEGNALE_DUMP_JSON_SCHEMA = (
    '{"categoria": str, "confidenza": float, "citazione": str, "nota": str}'
)


def _cap_dump_input(raw_text: str) -> tuple[str, bool]:
    cap = max(500, int(getattr(settings, "dump_signals_max_input_chars", 6000)))
    if len(raw_text) <= cap:
        return raw_text, False
    return (
        raw_text[:cap]
        + "\n[... CONTENUTO TRONCATO A "
        + str(cap)
        + " CARATTERI: giudica SOLO sulla parte visibile ...]"
    ), True


def _segnale_dump_validator(item_text: str, hunt_id: str, item_label: str) -> Callable[[dict], Optional[str]]:
    def _validate(parsed: dict) -> Optional[str]:
        categoria = parsed.get("categoria")
        if not isinstance(categoria, str) or categoria.strip() not in _DUMP_SIGNAL_CATEGORIES:
            _emit_micro_judge_event(
                {
                    "type": "dump_signal_rejected",
                    "hunt_id": hunt_id,
                    "item": item_label,
                    "reason": (
                        "categoria fuori vocabolario (ammesse: "
                        + ", ".join(_DUMP_SIGNAL_CATEGORIES)
                        + ")"
                    ),
                    "categoria": categoria if isinstance(categoria, str) else "",
                }
            )
            return "categoria fuori vocabolario"
        categoria = categoria.strip()
        citazione = parsed.get("citazione")
        citazione = citazione if isinstance(citazione, str) else ""
        nota = parsed.get("nota")
        nota = nota if isinstance(nota, str) else ""
        try:
            confidenza = max(0.0, min(1.0, float(parsed.get("confidenza"))))
        except (TypeError, ValueError):
            confidenza = 0.0
        if categoria == "nessuna":
            parsed["categoria"] = categoria
            parsed["confidenza"] = 0.0
            parsed["citazione"] = ""
            parsed["nota"] = nota
            return None
        if not citazione:
            _emit_micro_judge_event(
                {
                    "type": "dump_signal_rejected",
                    "hunt_id": hunt_id,
                    "item": item_label,
                    "reason": "segnale senza citazione",
                    "categoria": categoria,
                }
            )
            return "citazione vuota per un segnale dichiarato"
        if citazione not in item_text:
            _emit_micro_judge_event(
                {
                    "type": "dump_signal_rejected",
                    "hunt_id": hunt_id,
                    "item": item_label,
                    "reason": "citazione non è una sottostringa VERBATIM dell'item",
                    "categoria": categoria,
                    "citazione": citazione[:200],
                }
            )
            return "citazione non è una sottostringa VERBATIM dell'item"
        parsed["categoria"] = categoria
        parsed["confidenza"] = confidenza
        parsed["citazione"] = citazione
        parsed["nota"] = nota
        return None

    return _validate


def _dump_item_text_http(file_name: str, flag: dict, req: dict) -> str:
    header = (
        f"[file: {file_name}] [richiesta #{flag['url']}] segnali euristici: "
        + json.dumps(flag.get("signals", []), ensure_ascii=False)
    )
    return header + "\n" + json.dumps(req, ensure_ascii=False, default=str)


def _dump_item_text_js(file_name: str, chunk: Any) -> str:
    signals = getattr(chunk, "signals", None) or {}
    categories = sorted(signals.keys())
    header = (
        f"[file: {file_name}] [chunk #{getattr(chunk, 'index', '?')}] "
        f"segnali euristici: {', '.join(categories) if categories else 'nessuno'}"
    )
    return header + "\n" + str(getattr(chunk, "text", ""))


def _build_dump_signal_items(hunt_id: str, files: list) -> list[dict]:
    from .store import store
    from .tools import http_analysis

    max_items = max(1, int(getattr(settings, "dump_signals_max_items", 20)))
    items: list[dict] = []

    for uf in files:
        file_id = getattr(uf, "id", None)
        file_name = getattr(uf, "filename", "?")
        kind = getattr(uf, "kind", "?")
        if not file_id:
            continue
        if kind == "js_library":
            chunks = store.parsed_js_chunks.get(file_id)
            if not chunks:
                continue
            ranked = sorted(
                chunks,
                key=lambda c: (-sum(len(v) for v in (getattr(c, "signals", None) or {}).values()), getattr(c, "index", 0)),
            )
            for chunk in ranked[:max_items]:
                if not (getattr(chunk, "signals", None) or {}):
                    continue
                items.append(
                    {
                        "key": f"{file_id}#chunk{getattr(chunk, 'index', 0)}",
                        "kind": "js_library",
                        "file_id": file_id,
                        "file_name": file_name,
                        "label": f"chunk #{getattr(chunk, 'index', 0)} di {file_name}",
                        "target": f"{file_name}#chunk{getattr(chunk, 'index', 0)}",
                        "text": _dump_item_text_js(file_name, chunk),
                    }
                )
        else:
            reqs = store.parsed_requests.get(file_id)
            if not reqs:
                continue
            flagged = http_analysis.summarize_requests(reqs).get("flagged_requests", [])
            for flag in flagged[:max_items]:
                idx = flag.get("index")
                if not isinstance(idx, int) or idx < 0 or idx >= len(reqs):
                    continue
                items.append(
                    {
                        "key": f"{file_id}#req{idx}",
                        "kind": "http_dump",
                        "file_id": file_id,
                        "file_name": file_name,
                        "label": f"richiesta #{idx} ({flag.get('method', '?')} {flag.get('url', '?')}) di {file_name}",
                        "target": str(flag.get("url", "")),
                        "text": _dump_item_text_http(file_name, flag, reqs[idx]),
                    }
                )

    logger.info(
        "segnale_dump: hunt %s - %d item costruibili da %d file (cap %d item/file)",
        hunt_id, len(items), len(files), max_items,
    )
    return items


def grade_dump_signals(*, items: list[dict], judgments: dict[str, Optional[dict]]) -> dict:
    max_signals = max(1, int(getattr(settings, "dump_signals_max_signals", 40)))

    seen: dict[tuple[str, str], dict] = {}
    empty_items: list[str] = []
    failed_items: list[str] = []

    for item in items:
        judgment = judgments.get(item["key"])
        if judgment is None:
            failed_items.append(item["key"])
            continue
        categoria = judgment.get("categoria")
        if categoria == "nessuna":
            empty_items.append(item["key"])
            continue
        confidenza = float(judgment.get("confidenza", 0.0))
        key = (str(item["target"]), str(categoria))
        row = {
            "target": item["target"],
            "categoria": categoria,
            "confidenza": confidenza,
            "citazione": str(judgment.get("citazione", "")),
            "nota": str(judgment.get("nota", "")),
            "file_id": item["file_id"],
            "kind": item["kind"],
            "item": item["label"],
        }
        current = seen.get(key)
        if current is None or confidenza > float(current.get("confidenza", 0.0)):
            seen[key] = row

    fused = list(seen.values())
    fused.sort(
        key=lambda s: (-float(s["confidenza"]), str(s["target"]), str(s["categoria"]))
    )
    truncated_signals = 0
    if len(fused) > max_signals:
        truncated_signals = len(fused) - max_signals
        fused = fused[:max_signals]

    # (capability_type/target/evidence/confidence/params/confidence_reason,
    candidates: list[dict] = []
    for row in fused:
        try:
            conf_int = max(1, min(5, round(float(row["confidenza"]) * 5)))
        except (TypeError, ValueError):
            conf_int = 1
        candidates.append(
            {
                "capability_type": row["categoria"],
                "target": row["target"],
                "evidence": (
                    f"[dump_signals] {row['item']}: \"{row['citazione']}\""
                    + (f" - {row['nota']}" if row["nota"] else "")
                ),
                "confidence": conf_int,
                "params": {"file_id": row["file_id"], "kind": row["kind"]},
                "confidence_reason": (
                    row["nota"] or f"segnale {row['categoria']} validato verbatim dal micro-giudice"
                ),
            }
        )

    digest: dict = {
        "dump_signals": "digest_pre_filtro",
        "items_total": len(items),
        "segnali": [
            {
                "categoria": r["categoria"],
                "confidenza": round(float(r["confidenza"]), 2),
                "target": r["target"],
                "citazione": r["citazione"][:200],
                "nota": r["nota"],
                "file_id": r["file_id"],
            }
            for r in fused
        ],
        "items_senza_segnale": len(empty_items),
        "giudici_falliti": failed_items,
    }
    if truncated_signals:
        digest["_notice"] = (
            f"digest troncato a {max_signals} segnali ({truncated_signals} in "
            "eccesso omessi, ordinati per confidenza decrescente): approfondisci "
            "con i tool di lettura file se servono gli altri."
        )
    return {"digest": digest, "candidates": candidates}


def dump_signals_pass(*, hunt_id: str, files: list) -> Optional[dict]:
    from .judge_pool import submit_micro_judge

    items = _build_dump_signal_items(hunt_id, files)
    if not items:
        _emit_micro_judge_event(
            {
                "type": "dump_signals_fallback",
                "hunt_id": hunt_id,
                "reason": "nessun item triagiabile (nessun file con richieste/chunk già parsati)",
            }
        )
        return None

    _emit_micro_judge_event(
        {
            "type": "dump_signals_pass_start",
            "hunt_id": hunt_id,
            "items": [i["key"] for i in items],
        }
    )

    futures: dict[str, Any] = {}
    for item in items:
        capped, truncated = _cap_dump_input(item["text"])
        user_payload: dict = {
            "file": item["file_name"],
            "kind": item["kind"],
            "item": item["label"],
            "contenuto": capped,
        }
        if truncated:
            user_payload["nota_troncamento"] = (
                "il contenuto è stato troncato deterministicamente per il "
                "tetto del ruolo: giudica SOLO sulla parte visibile, senza "
                "presupporre nulla sulla parte tagliata"
            )
        futures[item["key"]] = submit_micro_judge(
            role=SEGNALE_DUMP_ROLE,
            system_prompt=_SEGNALE_DUMP_SYSTEM_PROMPT,
            user_payload=user_payload,
            json_schema=_SEGNALE_DUMP_JSON_SCHEMA,
            validators=[_segnale_dump_validator(item["text"], hunt_id, item["label"])],
            max_retries=None,
            decision_field="nota",
            json_slot=llm_slots.SEGNALE_DUMP,
        )

    judgments: dict[str, Optional[dict]] = {}
    for item in items:
        try:
            outcome = futures[item["key"]].result()
            judgments[item["key"]] = outcome.get("data") if outcome.get("ok") else None
        except Exception:  # noqa: BLE001 - fail-closed per singolo item
            logger.exception(
                "segnale_dump: giudizio fallito per item %s (hunt %s)",
                item["key"], hunt_id,
            )
            judgments[item["key"]] = None

    graded = grade_dump_signals(items=items, judgments=judgments)

    ok_count = sum(1 for v in judgments.values() if v is not None)
    if ok_count == 0:
        _emit_micro_judge_event(
            {
                "type": "dump_signals_fallback",
                "hunt_id": hunt_id,
                "reason": "tutti i micro-giudici del pre-filtro sono falliti",
            }
        )
        return None

    _emit_micro_judge_event(
        {
            "type": "dump_signals_pass_done",
            "hunt_id": hunt_id,
            "giudici_ok": ok_count,
            "giudici_falliti": len(items) - ok_count,
            "segnali_totali": len(graded["digest"].get("segnali", [])),
            "candidati_seed": len(graded["candidates"]),
        }
    )
    return graded

# reason, vedi payload_instantiation._reject): mai inoltrata al tool.
#     (metodo dichiarato, URL che deriva dal target_hint risolto);

_ISTANZA_PAYLOAD_SYSTEM_PROMPT = (
    "Sei il ruolo 'istanza_payload' di un tool di pentest autorizzato. "
    "Ricevi il template GIÀ RISOLTO di una tecnica (i placeholder sono già "
    "stati sostituiti con i valori reali del nodo) e devi COMPILARE i campi "
    "della richiesta HTTP finale: method, url, headers, body.\n"
    "Regole severe:\n"
    "- L'url DEVE essere costruito a partire dal 'template_risolto' fornito: "
    "usa QUELLO come base, puoi aggiungere SOLO i parametri di query che le "
    "note del template chiedono esplicitamente. MAI un host, un path o un "
    "dominio diverso da quelli già presenti nel template o nel target.\n"
    "- 'method' DEVE essere il 'metodo_dichiarato' fornito (in maiuscolo); "
    "se il metodo dichiarato contiene ancora un placeholder non risolto, "
    "scegli il metodo coerente con le note (default GET).\n"
    "- 'headers': SOLO quelli che le note del template richiedono "
    "esplicitamente; oggetto vuoto se nessuno è richiesto.\n"
    "- 'body': SOLO se le note del template lo richiedono, altrimenti null.\n"
    "- NESSUNA generazione libera: non inventi payload di attacco, copi e "
    "componi SOLO dai pezzi forniti (template risolto, note risolte, target, "
    "params reali del nodo).\n"
    "- Rispondi SOLO con un oggetto JSON su una riga, senza testo prima o "
    "dopo."
)

_ISTANZA_PAYLOAD_JSON_SCHEMA = (
    '{"method": str, "url": str, "headers": {"nome": "valore"}, '
    '"body": str|null}'
)

_ISTANZA_RESIDUAL_PLACEHOLDER_RE = re.compile(
    r"\{[a-zA-Z_][a-zA-Z0-9_]*\}"
)


def _istanza_payload_validator(
    source_target: str,
    resolved_target_hint: str,
    method_hint: str,
) -> Callable[[dict], Optional[str]]:
    

    def _validate(parsed: dict) -> Optional[str]:
        method = parsed.get("method")
        if not isinstance(method, str) or not method.strip():
            return "campo 'method' assente o non stringa non vuota"
        method = method.strip().upper()
        url = parsed.get("url")
        if not isinstance(url, str) or not url.strip():
            return "campo 'url' assente o non stringa non vuota"
        url = url.strip()
        raw_headers = parsed.get("headers")
        if raw_headers is None:
            raw_headers = {}
        if not isinstance(raw_headers, dict):
            return "campo 'headers' non è un oggetto"
        headers: dict[str, str] = {}
        for name, value in raw_headers.items():
            if not isinstance(name, str) or not isinstance(value, str):
                return (
                    "header con nome o valore non stringa: "
                    f"{name!r}"
                )
            headers[name] = value
        body = parsed.get("body")
        if body is not None and not isinstance(body, str):
            return "campo 'body' non è una stringa né null"

        if _ISTANZA_RESIDUAL_PLACEHOLDER_RE.search(method):
            return f"placeholder residuo nel method: {method!r}"
        if _ISTANZA_RESIDUAL_PLACEHOLDER_RE.search(url):
            return f"placeholder residuo nell'url: {url!r}"
        if body is not None and _ISTANZA_RESIDUAL_PLACEHOLDER_RE.search(body):
            return f"placeholder residuo nel body: {body!r}"

        # 2) Conformità al template: metodo dichiarato già risolto.
        declared = (method_hint or "").strip()
        if declared and "{" not in declared and method != declared.upper():
            return (
                f"method {method!r} diverso da quello dichiarato dal "
                f"template ({declared.upper()!r})"
            )

        parsed_url = urlparse(url)
        if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
            return f"url non sintatticamente valido (schema/host mancante): {url!r}"
        source_host = (urlparse((source_target or "").strip()).hostname or "").lower()
        if not source_host or (parsed_url.hostname or "").lower() != source_host:
            return (
                f"host dell'url ({parsed_url.hostname!r}) diverso da quello "
                f"del nodo sorgente ({source_host!r})"
            )

        #    dalle note, mai path/host riscritti).
        hint = (resolved_target_hint or "").strip()
        hint_url = urlparse(hint)
        if hint and hint_url.scheme in ("http", "https") and hint_url.netloc:
            if hint not in url:
                return (
                    f"url non deriva dal template risolto: atteso che "
                    f"contenga {hint!r}, emesso {url!r}"
                )

        parsed["method"] = method
        parsed["url"] = url
        parsed["headers"] = headers
        parsed["body"] = body
        return None

    return _validate


def run_istanza_payload_judgment(
    *,
    technique_id: str,
    technique_name: str,
    source_target: str,
    source_params: dict,
    resolved_target_hint: str,
    resolved_notes: str,
    method_hint: str,
) -> MicroJudgeResult:
    
    user_payload: dict = {
        "tecnica": f"{technique_name} ({technique_id})",
        "template_risolto": resolved_target_hint,
        "note_risolte": resolved_notes or "(nessuna)",
        "metodo_dichiarato": method_hint or "(non dichiarato, default GET)",
        "target_reale_del_nodo": source_target,
        "params_reali_del_nodo": source_params or {},
    }
    return run_micro_judge(
        role=ISTANZA_PAYLOAD_ROLE,
        system_prompt=_ISTANZA_PAYLOAD_SYSTEM_PROMPT,
        user_payload=user_payload,
        json_schema=_ISTANZA_PAYLOAD_JSON_SCHEMA,
        validators=[
            _istanza_payload_validator(source_target, resolved_target_hint, method_hint)
        ],
        max_retries=None,
        decision_field="url",
        json_slot=llm_slots.ISTANZA_PAYLOAD,
    )


SINTESI_CHECKPOINT_ROLE = "sintesi_checkpoint"
if SINTESI_CHECKPOINT_ROLE not in _MICRO_JUDGE_CLIENTS:
    _MICRO_JUDGE_CLIENTS[SINTESI_CHECKPOINT_ROLE] = llm_client_micro_judge

_SINTESI_FACT_TYPES: tuple[str, ...] = (
    "hop_eseguito",
    "operazione_completata",
    "operazione_fallita",
    "verdetto",
    "escalazione",
    "segnale_rilevato",
    "errore_tecnico",
    "altro",
)

_SINTESI_CHECKPOINT_SYSTEM_PROMPT = (
    "Sei il ruolo 'sintesi_checkpoint' di un tool di pentest autorizzato. "
    "Ricevi il REGISTRO DEGLI EVENTI RECENTI dell'event log di UNA hunt "
    "(già troncato a un tetto fisso: giudica SOLO sulla parte visibile) e "
    "devi comprimerlo in un elenco di FATTI ACCADUTI, non opinioni.\n"
    "Regole severe:\n"
    "- 'tipo' DEVE essere UNO di: " + ", ".join(_SINTESI_FACT_TYPES) + ".\n"
    "- Per OGNI fatto 'evidenza' DEVE essere una sottostringa VERBATIM "
    "copiata carattere per carattere dal registro (il frammento esatto che "
    "dimostra il fatto). Un'evidenza inventata, parafrasata o presa da "
    "fuori rende il fatto INVALIDO - verrà scartato dal codice.\n"
    "- 'dettaglio' è una frase brevissima in italiano che dice COSA è "
    "successo e su QUALE target/endpoint, SOLO ciò che l'evidenza mostra: "
    "mai ipotesi, mai valutazioni, mai prossimi passi.\n"
    "- 'note' è una frase brevissima di contesto sul periodo coperto "
    "(es. 'recon iniziale su 3 target'), senza opinioni né suggerimenti "
    "strategici.\n"
    "- NON inventare fatti, NON dedurre, NON suggerire: solo fatti "
    "osservabili nel registro. Un registro povero è un dato: elenca "
    "meno fatti, non fatti forzati.\n"
    "- Rispondi SOLO con un oggetto JSON su una riga, senza testo prima "
    "o dopo."
)

_SINTESI_CHECKPOINT_JSON_SCHEMA = (
    '{"fatti": [{"tipo": str, "evidenza": str, "evidenza_offset": int, '
    '"dettaglio": str}], "note": str}'
)


def _cap_sintesi_input(registro_text: str) -> tuple[str, bool]:
    cap = max(500, int(getattr(settings, "sintesi_checkpoint_max_input_chars", 6000)))
    if len(registro_text) <= cap:
        return registro_text, False
    return (
        registro_text[:cap]
        + "\n[... REGISTRO TRONCATO A "
        + str(cap)
        + " CARATTERI: giudica SOLO sulla parte visibile ...]"
    ), True


def _sintesi_validator(registro_text: str, hunt_id: str) -> Callable[[dict], Optional[str]]:
    def _validate(parsed: dict) -> Optional[str]:
        fatti = parsed.get("fatti")
        if fatti is None:
            return "output senza campo 'fatti'"
        if not isinstance(fatti, list):
            fatti = [fatti]
        note = parsed.get("note")
        parsed["note"] = note if isinstance(note, str) else ""

        verified: list[dict] = []
        for item in fatti:
            if not isinstance(item, dict):
                _emit_micro_judge_event(
                    {
                        "type": "sintesi_checkpoint_fact_rejected",
                        "hunt_id": hunt_id,
                        "reason": "fatto non è un oggetto",
                    }
                )
                continue
            tipo = item.get("tipo")
            tipo = tipo.strip() if isinstance(tipo, str) else None
            if tipo not in _SINTESI_FACT_TYPES:
                _emit_micro_judge_event(
                    {
                        "type": "sintesi_checkpoint_fact_rejected",
                        "hunt_id": hunt_id,
                        "reason": (
                            "tipo fuori vocabolario (ammessi: "
                            + ", ".join(_SINTESI_FACT_TYPES)
                            + ")"
                        ),
                        "tipo": tipo or "",
                    }
                )
                continue
            evidenza = item.get("evidenza")
            dettaglio = item.get("dettaglio")
            dettaglio = dettaglio.strip() if isinstance(dettaglio, str) else ""
            if not isinstance(evidenza, str) or not evidenza.strip():
                _emit_micro_judge_event(
                    {
                        "type": "sintesi_checkpoint_fact_rejected",
                        "hunt_id": hunt_id,
                        "reason": "fatto senza 'evidenza' non vuota",
                        "tipo": tipo,
                    }
                )
                continue
            offset = registro_text.find(evidenza)
            if offset < 0:
                _emit_micro_judge_event(
                    {
                        "type": "sintesi_checkpoint_fact_rejected",
                        "hunt_id": hunt_id,
                        "reason": (
                            "evidenza non è una sottostringa VERBATIM del "
                            "registro dell'event log"
                        ),
                        "tipo": tipo,
                        "evidenza": evidenza[:200],
                    }
                )
                continue
            verified.append(
                {
                    "tipo": tipo,
                    "evidenza": evidenza,
                    "evidenza_offset": offset,
                    "dettaglio": dettaglio[:300],
                }
            )
        parsed["fatti"] = verified
        return None

    return _validate


def _sintesi_registro_text(entries: list[dict]) -> str:
    lines: list[str] = []
    for entry in entries:
        payload = json.dumps(entry.get("payload", {}), ensure_ascii=False, default=str)
        lines.append(
            f"[{entry.get('ts', 0):.0f}] {entry.get('event_type', 'unknown')} "
            f"{payload[:400]}"
        )
    return "\n".join(lines)


def sintesi_checkpoint_digest(
    *,
    hunt_id: str,
    since_ts: Optional[float] = None,
) -> Optional[dict]:
    
    from . import event_log as _event_log

    max_events = max(10, int(getattr(settings, "sintesi_checkpoint_max_events", 60)))

    hunt_entries = _event_log.list_events(
        hunt_id=hunt_id, since_ts=since_ts, limit=max_events, source="auto"
    )
    verdict_entries = _event_log.list_events(
        type_prefix="verdict", since_ts=since_ts, limit=max_events, source="auto"
    ) + _event_log.list_events(
        type_prefix="micro_judge", since_ts=since_ts, limit=max_events, source="auto"
    )

    merged: dict[str, dict] = {}
    for entry in hunt_entries + verdict_entries:
        merged[entry.get("id", f"{entry.get('ts', 0)}_{entry.get('event_type', '')}")] = entry
    ordered = sorted(merged.values(), key=lambda e: e.get("ts", 0))
    if len(ordered) > max_events:
        ordered = ordered[-max_events:]

    if not ordered:
        _emit_micro_judge_event(
            {
                "type": "sintesi_checkpoint_fallback",
                "hunt_id": hunt_id,
                "reason": "nessun evento nel registro per la finestra richiesta",
            }
        )
        return None

    registro = _sintesi_registro_text(ordered)
    capped, truncated = _cap_sintesi_input(registro)

    user_payload: dict = {
        "hunt_id": hunt_id,
        "registro_eventi": capped,
    }
    if truncated:
        user_payload["nota_troncamento"] = (
            "il registro è stato troncato deterministicamente per il tetto "
            "del ruolo: giudica SOLO sulla parte visibile, senza presupporre "
            "nulla sulla parte tagliata"
        )

    _emit_micro_judge_event(
        {
            "type": "sintesi_checkpoint_start",
            "hunt_id": hunt_id,
            "eventi_nel_registro": len(ordered),
        }
    )

    result = run_micro_judge(
        role=SINTESI_CHECKPOINT_ROLE,
        system_prompt=_SINTESI_CHECKPOINT_SYSTEM_PROMPT,
        user_payload=user_payload,
        json_schema=_SINTESI_CHECKPOINT_JSON_SCHEMA,
        validators=[_sintesi_validator(registro, hunt_id)],
        max_retries=None,
        decision_field="note",
        json_slot=llm_slots.SINTESI_CHECKPOINT,
    )
    if not result.ok:
        _emit_micro_judge_event(
            {
                "type": "sintesi_checkpoint_fallback",
                "hunt_id": hunt_id,
                "reason": f"micro-giudice fallito: {result.reason}",
            }
        )
        return None

    data = result.data or {}
    fatti = data.get("fatti") or []

    max_fatti = max(1, int(getattr(settings, "sintesi_checkpoint_max_facts", 30)))
    omitted_facts = 0
    if len(fatti) > max_fatti:
        omitted_facts = len(fatti) - max_fatti
        fatti = fatti[:max_fatti]

    if not fatti:
        _emit_micro_judge_event(
            {
                "type": "sintesi_checkpoint_fallback",
                "hunt_id": hunt_id,
                "reason": "nessun fatto verificabile nel giudizio (tutti rigettati o lista vuota)",
            }
        )
        return None

    digest: dict = {
        "sintesi_checkpoint": "digest_fatti",
        "fatti": fatti,
        "note": data.get("note", ""),
    }
    if omitted_facts:
        digest["_notice"] = (
            f"digest troncato a {max_fatti} fatti ({omitted_facts} in eccesso omessi)"
        )

    _emit_micro_judge_event(
        {
            "type": "sintesi_checkpoint_ready",
            "hunt_id": hunt_id,
            "fatti_totali": len(fatti),
            "eventi_nel_registro": len(ordered),
        }
    )
    return digest


RANKING_CANDIDATI_ROLE = "ranking_candidati"
if RANKING_CANDIDATI_ROLE not in _MICRO_JUDGE_CLIENTS:
    _MICRO_JUDGE_CLIENTS[RANKING_CANDIDATI_ROLE] = llm_client_micro_judge

_RANKING_CANDIDATI_SYSTEM_PROMPT = (
    "Sei il ruolo 'ranking_candidati' di un tool di pentest autorizzato. "
    "Ricevi l'elenco CHIUSO dei candidati al prossimo test di UNA hunt, "
    "ognuno con punteggio deterministico, provenienza (nodo/tecnica/chain) "
    "ed evidenza, e devi ordinare SOLO QUELLI dal più promettente al meno "
    "promettente per far avanzare la copertura della hunt.\n"
    "Regole severe:\n"
    "- 'ordine' DEVE essere UNA stringa con gli id dei candidati separati "
    "da ', ', in ordine di priorità decrescente. PUOI riordinare, MAI "
    "aggiungere id che non ti sono stati dati, MAI ometterne qualcuno: un "
    "id inventato verrà scartato dal codice, un id omesso verrà accodato "
    "dal codice.\n"
    "- 'motivazione' è una frase brevissima in italiano sul criterio "
    "dell'ordinamento (es. 'gap di copertura su nodo confermato prima "
    "della recon residua'), senza inventare nulla.\n"
    "- Se un candidato porta 'feedback_operatore', tienine conto: "
    "rifiuti ripetuti su quel nodo sono un segnale NEGATIVO forte, "
    "approvazioni/modifiche ripetute un segnale positivo, MAI un divieto "
    "di per se' (il filtro sui rifiuti oltre soglia e' gia' applicato in "
    "codice: qui ricevi solo cio' che e' ammesso).\n"
    "- Non commentare, non suggerire azioni: solo l'ordinamento.\n"
    "- Rispondi SOLO con un oggetto JSON su una riga, senza testo prima "
    "o dopo."
)

_RANKING_CANDIDATI_JSON_SCHEMA = '{"ordine": str, "motivazione": str}'


def _ranking_candidati_validator(
    deterministico: list[str],
    hunt_id: str,
) -> Callable[[dict], Optional[str]]:
    

    ammissibili = frozenset(deterministico)

    def _validate(parsed: dict) -> Optional[str]:
        ordine = parsed.get("ordine")
        if ordine is None:
            return "output senza campo 'ordine'"
        if isinstance(ordine, list):
            ordine = ", ".join(str(x) for x in ordine)
        if not isinstance(ordine, str):
            return "'ordine' non è una stringa"
        motivazione = parsed.get("motivazione")
        parsed["motivazione"] = (
            motivazione.strip()[:300] if isinstance(motivazione, str) else ""
        )

        seen: set[str] = set()
        ranked: list[str] = []
        for token in ordine.split(","):
            token = token.strip()
            if not token:
                continue
            if token not in ammissibili:
                _emit_micro_judge_event(
                    {
                        "type": "ranking_candidato_rejected",
                        "hunt_id": hunt_id,
                        "reason": (
                            "id fuori dall'elenco chiuso dei candidati "
                            "enumerati in codice"
                        ),
                        "id": token[:200],
                    }
                )
                continue
            if token in seen:
                continue
            seen.add(token)
            ranked.append(token)

        for cid in deterministico:
            if cid not in seen:
                ranked.append(cid)

        parsed["ordine"] = ", ".join(ranked)
        parsed["_ordine_lista"] = ranked
        return None

    return _validate


def ranking_candidati_rank(
    *,
    hunt_id: str,
    candidati: list[dict],
) -> dict:
    
    if not candidati:
        return {
            "ordine": [],
            "origine": "deterministica",
            "motivazione": "nessun candidato enumerato",
            "giudizio_ok": False,
            "candidati_totali": 0,
        }

    deterministico: list[str] = [str(c["id"]) for c in candidati]
    by_id = {str(c["id"]): c for c in candidati}

    ensemble_n = max(1, int(getattr(settings, "deterministic_proposals_ensemble_n", 3)))

    # qui si copiano solo le chiavi note, mai si serializza l'intero dict
    contesto_chiavi = (
        "tipo",
        "target",
        "punteggio",
        "provenienza",
        "evidenza",
        "gap",
        "feedback_operatore",
    )
    payload_candidati = [
        {k: c[k] for k in contesto_chiavi if k in c} | {"id": str(c["id"])}
        for c in candidati
    ]

    _emit_micro_judge_event(
        {
            "type": "ranking_candidati_start",
            "hunt_id": hunt_id,
            "candidati": len(candidati),
            "ensemble_n": ensemble_n,
        }
    )

    result = run_micro_judge(
        role=RANKING_CANDIDATI_ROLE,
        system_prompt=_RANKING_CANDIDATI_SYSTEM_PROMPT,
        user_payload={
            "hunt_id": hunt_id,
            "candidati": payload_candidati,
        },
        json_schema=_RANKING_CANDIDATI_JSON_SCHEMA,
        validators=[_ranking_candidati_validator(deterministico, hunt_id)],
        max_retries=None,
        decision_field="ordine",
        ensemble_n=ensemble_n,
        json_slot=llm_slots.RANKING_CANDIDATI,
    )

    if not result.ok:
        _emit_micro_judge_event(
            {
                "type": "ranking_candidati_fallback",
                "hunt_id": hunt_id,
                "reason": f"micro-giudice fallito: {result.reason}",
            }
        )
        return {
            "ordine": [by_id[cid] for cid in deterministico],
            "origine": "deterministica",
            "motivazione": "",
            "giudizio_ok": False,
            "candidati_totali": len(candidati),
        }

    ranked_ids = result.data.get("_ordine_lista") or deterministico
    return {
        "ordine": [by_id[cid] for cid in ranked_ids],
        "origine": "micro_giudice",
        "motivazione": str(result.data.get("motivazione", "")),
        "giudizio_ok": True,
        "candidati_totali": len(candidati),
    }
