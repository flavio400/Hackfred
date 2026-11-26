from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional

from . import llm_slots
from .config import settings
from .events import emit_event
from .llm_client import llm_client_verdict
from .models import CapabilityNode, CapabilityStatus, Chain
from .store import store

logger = logging.getLogger("hackfred.verdict")

_VERDICT_ALLOWED = ("confirmed", "discarded")

_VERDICT_SYSTEM_PROMPT = (
    "Sei il ruolo 'verdetto' di un tool di pentest autorizzato. Ricevi l'output "
    "RAW di UNA singola richiesta inviata davvero durante il replay di una "
    "tecnica, e giudichi UNA sola cosa: la postcondition dichiarata dalla "
    "tecnica è stata raggiunta in QUESTA risposta?\n"
    "Regole severe:\n"
    "- Giudichi SOLO ciò che è letteralmente presente nell'output raw: "
    "nessuna conoscenza generale, nessuna inferenza oltre l'evidenza.\n"
    "- 'evidence_quote' DEVE essere una sottostringa VERBATIM copiata "
    "carattere per carattere dall'output raw (il frammento che dimostra il "
    "verdetto). Se il verdetto è 'discarded', stringa vuota.\n"
    "- 'ground_truth_note' è una frase breve in italiano che dice COSA "
    "nell'output motiva il verdetto, senza inventare nulla.\n"
    "- Rispondi SOLO con un oggetto JSON su una riga, senza testo prima "
    "o dopo, nel formato:\n"
    '{"verdict": "confirmed" | "discarded", "evidence_quote": str, '
    '"ground_truth_note": str}\n'
    "- Se l'output non dimostra la postcondition, il verdetto è "
    "'discarded': un'esito non dimostrato NON è un successo."
)


def _raw_output_text(response: dict) -> str:
    try:
        return json.dumps(response, default=str, ensure_ascii=False, sort_keys=False)
    except Exception:  # noqa: BLE001 - difensivo, mai bloccare il replay
        return str(response)


def _truncate_raw_output(raw: str, limit: int) -> tuple[str, bool]:
    if len(raw) <= limit:
        return raw, False
    return (
        raw[:limit]
        + f"\n... [troncato deterministicamente a {limit} caratteri, "
        + f"{len(raw)} caratteri totali]"
    ), True


def _emit_verdict_event(event: dict) -> None:
    event = dict(event)
    event.setdefault("ts", time.time())
    try:
        emit_event(event)
    except Exception:  # noqa: BLE001
        logger.exception(
            "verdict: emit_event ha sollevato oltre la sua stessa gestione interna"
        )


def _target_node_for_hop(chain: Chain, hop_index: int) -> Optional[CapabilityNode]:
    idx = hop_index + 1
    if 0 < idx < len(chain.nodes):
        return chain.nodes[idx]
    return None


def _source_node_for_hop(chain: Chain, hop_index: int) -> Optional[CapabilityNode]:
    if 0 <= hop_index < len(chain.nodes):
        return chain.nodes[hop_index]
    return None


from .micro_judge import (  # noqa: F401 - re-export per compatibilità
    MicroJudgeResult,
    _MICRO_JUDGE_CLIENTS,
    _MICRO_JUDGE_ROLE_VERDICT,
    _parse_verdict_json,
    run_micro_judge,
)



def _uninterpretable_verdict(reason: str) -> dict:
    return {
        "verdict": "discarded",
        "evidence_quote": "",
        "ground_truth_note": f"verdetto LLM non interpretabile ({reason}) - fail-closed",
    }


def run_verdict(
    *,
    technique: Any,
    source_node: Optional[CapabilityNode],
    target_node: Optional[CapabilityNode],
    raw_output: str,
) -> dict:
    
    limit = max(500, int(getattr(settings, "verdict_raw_output_max_chars", 6000)))
    capped, truncated = _truncate_raw_output(raw_output, limit)

    user_payload = {
        "nodo_sorgente": {
            "id": getattr(source_node, "id", None),
            "target": getattr(source_node, "target", None),
            "capability_type": getattr(getattr(source_node, "capability_type", None), "value", None),
            "params": getattr(source_node, "params", None),
        },
        "tecnica": {
            "id": technique.id,
            "name": technique.name,
            "postcondition_attesa": {
                "capability_type": technique.postcondition.capability_type.value,
                "params_derivation": technique.postcondition.params_derivation,
            },
        },
        "nodo_target_atteso": (
            {
                "id": target_node.id,
                "target": target_node.target,
                "capability_type": target_node.capability_type.value,
            }
            if target_node is not None
            else None
        ),
        "output_raw": capped,
    }
    if truncated:
        user_payload["nota_troncamento"] = (
            "l'output è stato troncato deterministicamente per il tetto del "
            "ruolo: giudica SOLO sulla parte visibile, senza presupporre nulla "
            "sulla parte tagliata"
        )

    state: dict = {"evidence_quote": "", "note": "", "verbatim_rejected": False}

    def _vocabulary_validator(parsed: dict) -> Optional[str]:
        eq = parsed.get("evidence_quote")
        state["evidence_quote"] = eq if isinstance(eq, str) else ""
        nt = parsed.get("ground_truth_note")
        state["note"] = nt if isinstance(nt, str) else ""
        parsed["evidence_quote"] = state["evidence_quote"]
        parsed["ground_truth_note"] = state["note"]
        if parsed.get("verdict") not in _VERDICT_ALLOWED:
            return f"verdict {parsed.get('verdict')!r} fuori vocabolario"
        return None

    def _verbatim_validator(parsed: dict) -> Optional[str]:
        if parsed.get("verdict") != "confirmed":
            return None
        evidence_quote = state["evidence_quote"]
        if evidence_quote and evidence_quote in raw_output:
            return None
        state["verbatim_rejected"] = True
        _emit_verdict_event(
            {
                "type": "evidence_quote_rejected",
                "evidence_quote": evidence_quote or "",
                "reason": (
                    "evidence_quote vuota"
                    if not evidence_quote
                    else "evidence_quote non è una sottostringa VERBATIM dell'output raw"
                ),
                "ground_truth_note": state["note"],
            }
        )
        return "evidence_quote non è una sottostringa VERBATIM dell'output raw"

    ensemble_n = max(1, int(getattr(settings, "verdict_ensemble_n", 1)))
    result = run_micro_judge(
        role=_MICRO_JUDGE_ROLE_VERDICT,
        system_prompt=_VERDICT_SYSTEM_PROMPT,
        user_payload=user_payload,
        json_schema=None,
        validators=[_vocabulary_validator, _verbatim_validator],
        max_retries=None,
        ensemble_n=ensemble_n,
        json_slot=llm_slots.VERDETTO,
    )

    if not result.ok:
        if ensemble_n <= 1 and not state["verbatim_rejected"]:
            from .escalation import escalate_micro_judge

            escalated_result = escalate_micro_judge(
                role=_MICRO_JUDGE_ROLE_VERDICT,
                system_prompt=_VERDICT_SYSTEM_PROMPT,
                user_payload=user_payload,
                json_slot=llm_slots.VERDETTO,
                validators=[_vocabulary_validator, _verbatim_validator],
                decision_field="verdict",
                trigger_reason=f"verdetto non interpretabile: {result.reason}",
            )
            if escalated_result is not None:
                result = escalated_result
        if state["verbatim_rejected"]:
            return {
                "verdict": "discarded",
                "evidence_quote": "",
                "ground_truth_note": (
                    "verdetto LLM 'confirmed' SCARTATO dal controllo verbatim "
                    "sull'evidenza (fail-closed): "
                    + (state["note"] or "nessuna nota del modello")
                ),
            }
        return _uninterpretable_verdict(result.reason)

    parsed = result.data or {}
    if parsed.get("verdict") != "confirmed":
        return {
            "verdict": "discarded",
            "evidence_quote": "",
            "ground_truth_note": state["note"],
        }
    return {
        "verdict": "confirmed",
        "evidence_quote": state["evidence_quote"],
        "ground_truth_note": state["note"],
    }


def _apply_verdict_to_target_node(
    *,
    chain: Chain,
    hop_index: int,
    technique: Any,
    confirmed: bool,
    evidence_quote: str,
    note: str,
    verifier: str,
) -> Optional[CapabilityNode]:
    
    target = _target_node_for_hop(chain, hop_index)
    if target is None:
        logger.warning(
            "verdict: nessun nodo target per hop %d della chain %s, "
            "verdetto (%s) registrato solo come evento",
            hop_index, chain.id, "confirmed" if confirmed else "discarded",
        )
        return None

    evidence = (
        f"[verdetto {verifier} su chain {chain.id} hop {hop_index}, "
        f"tecnica {technique.id}] {evidence_quote or note}".strip()
    )

    if confirmed:
        node = store.apply_verdict_node_status(
            target.model_copy(deep=True), CapabilityStatus.CONFIRMED, evidence
        )
        _emit_verdict_event(
            {
                "type": "node_confirmed",
                "hunt_id": target.hunt_id,
                "node_id": target.id,
                "target": target.target,
                "capability_type": target.capability_type.value,
                "chain_id": chain.id,
                "hop_index": hop_index,
                "technique_id": technique.id,
                "verifier": verifier,
                "evidence_quote": evidence_quote,
                "ground_truth_note": note,
            }
        )
        return node

    existing = store.get_capability_node(target.id)
    if existing is not None and existing.status in (
        CapabilityStatus.OPEN,
        CapabilityStatus.TESTING,
    ):
        existing = store.apply_verdict_node_status(
            existing.model_copy(deep=True), CapabilityStatus.DEAD_END, evidence
        )
    _emit_verdict_event(
        {
            "type": "node_discarded",
            "hunt_id": target.hunt_id,
            "node_id": target.id,
            "target": target.target,
            "capability_type": target.capability_type.value,
            "chain_id": chain.id,
            "hop_index": hop_index,
            "technique_id": technique.id,
            "verifier": verifier,
            "evidence_quote": evidence_quote,
            "ground_truth_note": note,
            "node_marked_dead_end": existing is not None
            and existing.status == CapabilityStatus.DEAD_END,
        }
    )
    return existing


def record_deterministic_hop_verdict(
    *,
    chain: Chain,
    hop_index: int,
    technique: Any,
    passed: bool,
    detail: str = "",
    on_event=None,
) -> None:
    
    _emit_verdict_event(
        {
            "type": "verdict_by_deterministic_verifier",
            "hunt_id": chain.nodes[0].hunt_id if chain.nodes else None,
            "chain_id": chain.id,
            "hop_index": hop_index,
            "technique_id": technique.id,
            "verification_type": (
                technique.verification.type if technique.verification is not None else None
            ),
            "passed": passed,
            "detail": detail,
        }
    )
    _apply_verdict_to_target_node(
        chain=chain,
        hop_index=hop_index,
        technique=technique,
        confirmed=passed,
        evidence_quote="",
        note=detail or (
            "verificatore deterministico soddisfatto" if passed else
            "verificatore deterministico non soddisfatto"
        ),
        verifier="deterministic",
    )
    if passed:
        target = _target_node_for_hop(chain, hop_index)
        if target is not None:
            if on_event is not None:
                try:
                    on_event({
                        "type": "chain_hop_success",
                        "chain_id": chain.id,
                        "hop_index": hop_index,
                        "technique_id": technique.id,
                        "derived_node_id": target.id,
                    })
                except Exception:  # noqa: BLE001
                    logger.exception("verdict: on_event ha sollevato, ignorata")
            try:
                from . import hunt_agent
                hunt_agent.handle_chain_hop_success(
                    target.hunt_id, target, technique
                )
            except Exception:  # noqa: BLE001
                logger.exception("verdict: handle_chain_hop_success fallita")
    if on_event is not None:
        try:
            on_event(
                {
                    "type": "node_verdict",
                    "chain_id": chain.id,
                    "hop_index": hop_index,
                    "technique_id": technique.id,
                    "verifier": "deterministic",
                    "verdict": "confirmed" if passed else "discarded",
                }
            )
        except Exception:  # noqa: BLE001
            logger.exception("verdict: on_event ha sollevato, ignorata")


def record_llm_hop_verdict(
    *,
    chain: Chain,
    hop_index: int,
    technique: Any,
    response: dict,
    on_event=None,
) -> tuple[bool, str]:
    
    source_node = _source_node_for_hop(chain, hop_index)
    target_node = _target_node_for_hop(chain, hop_index)
    raw_output = _raw_output_text(response)
    result = run_verdict(
        technique=technique,
        source_node=source_node,
        target_node=target_node,
        raw_output=raw_output,
    )
    passed = result["verdict"] == "confirmed"
    detail = (
        f"verdetto LLM: {result['verdict']} - {result['ground_truth_note']}"
    )
    _apply_verdict_to_target_node(
        chain=chain,
        hop_index=hop_index,
        technique=technique,
        confirmed=passed,
        evidence_quote=result["evidence_quote"],
        note=result["ground_truth_note"],
        verifier="llm",
    )
    if passed:
        target = _target_node_for_hop(chain, hop_index)
        if target is not None:
            if on_event is not None:
                try:
                    on_event({
                        "type": "chain_hop_success",
                        "chain_id": chain.id,
                        "hop_index": hop_index,
                        "technique_id": technique.id,
                        "derived_node_id": target.id,
                    })
                except Exception:  # noqa: BLE001
                    logger.exception("verdict: on_event ha sollevato, ignorata")
            try:
                from . import hunt_agent
                hunt_agent.handle_chain_hop_success(
                    target.hunt_id, target, technique
                )
            except Exception:  # noqa: BLE001
                logger.exception("verdict: handle_chain_hop_success fallita")
    if on_event is not None:
        try:
            on_event(
                {
                    "type": "node_verdict",
                    "chain_id": chain.id,
                    "hop_index": hop_index,
                    "technique_id": technique.id,
                    "verifier": "llm",
                    "verdict": result["verdict"],
                }
            )
        except Exception:  # noqa: BLE001
            logger.exception("verdict: on_event ha sollevato, ignorata")
    return passed, detail
