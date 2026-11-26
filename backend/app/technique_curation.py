from __future__ import annotations

import json
import logging
from collections import defaultdict
from typing import Any, Optional

from .models import (
    CapabilityNode,
    CapabilityStatus,
    Chain,
    ChainStatus,
    CapabilityType,
    HopVerificationOutcome,
    Technique,
    TechniqueDraft,
    TechniqueDraftSource,
    TechniqueDraftStatus,
    VerificationType,
)
from . import technique_library
from .config import settings
from .llm_client import llm_client_curation
from .store import store
from .technique_library import (
    get_technique,
    node_has_no_matching_technique,
    technique_to_yaml_source,
)

logger = logging.getLogger(__name__)

# (technique_id, failure_reason) perché valga la pena proporlo in revisione.
# failure_reason possibili: un singolo request_error non dice nulla sulla
DEFAULT_MIN_OCCURRENCES = 3


def _failing_hop(chain: Chain) -> Optional[tuple[int, str]]:
    entries = [
        e
        for e in store.list_replay_log_for_chain(chain.id)
        if e.verification_outcome in (HopVerificationOutcome.FAILURE, HopVerificationOutcome.ERROR)
    ]
    if not entries:
        return None
    worst = max(entries, key=lambda e: e.hop_index)
    if worst.hop_index < 0 or worst.hop_index >= len(chain.edges):
        return None
    return worst.hop_index, chain.edges[worst.hop_index].technique_id


def find_orphan_node_candidates(hunt_id: Optional[str] = None) -> list[TechniqueDraftSource]:
    candidates: list[TechniqueDraftSource] = []
    for node in store.list_capability_nodes(hunt_id=hunt_id, status=CapabilityStatus.CONFIRMED):
        if not node_has_no_matching_technique(node):
            continue
        candidates.append(
            TechniqueDraftSource(
                kind="orphan_node",
                capability_node_id=node.id,
                hunt_id=node.hunt_id,
                capability_type=node.capability_type,
                params=dict(node.params),
            )
        )
    return candidates


def find_recurring_failure_candidates(
    hunt_id: Optional[str] = None,
    min_occurrences: int = DEFAULT_MIN_OCCURRENCES,
) -> list[TechniqueDraftSource]:
    
    if min_occurrences < 1:
        raise ValueError("min_occurrences deve essere >= 1")

    groups: dict[tuple[str, str], list[tuple[Chain, int]]] = defaultdict(list)
    for chain in store.list_chains(hunt_id=hunt_id, status=ChainStatus.FAILED):
        if not chain.failure_reason:
            # Difensivo: FAILED senza failure_reason non dovrebbe accadere
            continue
        hop = _failing_hop(chain)
        if hop is None:
            continue
        hop_index, technique_id = hop
        groups[(technique_id, chain.failure_reason)].append((chain, hop_index))

    candidates: list[TechniqueDraftSource] = []
    for (technique_id, failure_reason), entries in groups.items():
        if len(entries) < min_occurrences:
            continue
        candidates.append(
            TechniqueDraftSource(
                kind="recurring_failure",
                technique_id=technique_id,
                failure_reason=failure_reason,
                chain_ids=[c.id for c, _ in entries],
                hop_indices=[idx for _, idx in entries],
                occurrence_count=len(entries),
            )
        )
    return candidates


def run_technique_curation(
    hunt_id: Optional[str] = None,
    min_occurrences: int = DEFAULT_MIN_OCCURRENCES,
) -> list[TechniqueDraft]:
    
    sources = find_orphan_node_candidates(hunt_id=hunt_id) + find_recurring_failure_candidates(
        hunt_id=hunt_id, min_occurrences=min_occurrences
    )
    logger.info(
        "technique_curation: run completata, %d candidati (orfani + pattern ricorrenti)",
        len(sources),
    )
    return [store.upsert_technique_draft_from_source(source) for source in sources]


#      QUESTO draft con un log.warning, non solleva e non blocca gli altri

_SIMPLE_VERIFICATION_TYPES: tuple[VerificationType, ...] = (
    VerificationType.STATUS_CODE,
    VerificationType.BODY_CONTAINS,
    VerificationType.HEADER_PRESENT,
    VerificationType.HEADER_ABSENT,
    VerificationType.BODY_REGEX,
)

_CAPABILITY_TYPE_VALUES = [t.value for t in CapabilityType]
_VERIFICATION_TYPE_VALUES = [t.value for t in _SIMPLE_VERIFICATION_TYPES]

#     prompt): causa radice del bug per cui ~100/205 voci esistenti in
_CURATION_SYSTEM_PROMPT = f"""Sei il motore di generazione bozze per la libreria dichiarativa di tecniche \
di un agente di pentest autorizzato (Hackfred). Il tuo output è SEMPRE e SOLO una bozza che un operatore \
umano revisionerà prima di qualunque uso: non esegui nulla, non proponi comandi, non generi un payload \
d'attacco pronto all'uso.

Riceverai il contesto di UN SOLO candidato (un nodo del grafo senza tecnica nota, oppure una tecnica \
esistente che fallisce in modo ricorrente). Il tuo compito è proporre UNA voce (o variante) per \
techniques.yaml, nello stesso stile DICHIARATIVO e MINIMALE già in uso nel file: precondizione/\
postcondizione nel grafo tipizzato delle capacità, più un payload_template SOLO DESCRITTIVO (cosa deve fare \
la richiesta, mai una stringa di exploit concreta - il payload reale viene costruito altrove, in un \
passaggio successivo, ancorato al nodo osservato davvero).

Rispondi con UN SOLO oggetto JSON, nient'altro: niente prosa, niente markdown, niente backtick, nessun \
testo prima o dopo. Lo schema esatto:

{{
  "id": "<stringa snake_case univoca, prefissata dal capability_type di postcondizione>",
  "name": "<nome human-readable>",
  "precondition": {{
    "capability_type": "<uno fra: {', '.join(_CAPABILITY_TYPE_VALUES)}>",
    "params_pattern": {{"<param>": "<pattern: valore esatto, '*', o 'regex:<espressione>'>"}}
  }},
  "postcondition": {{
    "capability_type": "<uno fra gli stessi valori sopra>",
    "params_derivation": {{"<param>": "<derivazione, es. '{{target}}' o valore fisso>"}}
  }},
  "payload_template": {{
    "description": "<descrizione di COSA deve fare la richiesta, generica>",
    "method": "<GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS>",
    "target_hint": "<es. '{{target}}{{path}}', con placeholder fra graffe>",
    "notes": "<vincoli, mai un payload offensivo concreto>"
  }},
  "verification": {{
    "type": "<SOLO uno fra: {', '.join(_VERIFICATION_TYPE_VALUES)}>",
    "expected": "<valore LETTERALE, formato ESATTO e diverso per ogni type - vedi il contratto dettagliato subito sotto, PRIMA di scrivere questo campo. Mai una frase descrittiva, qualunque sia il type scelto.>"
  }},
  "confidence_baseline": <intero 1-5>,
  "notes": "<falsi positivi noti, limiti, varianti - testo libero>"
}}

Contratto ESATTO di `verification.expected`, DIVERSO per ciascun `verification.type` che puoi scegliere. \
La tua risposta viene validata IN CODICE dopo la generazione con lo STESSO controllo già applicato a \
techniques.yaml in caricamento: una voce il cui expected non rispetta il formato sotto per il type scelto \
viene scartata e l'intera generazione fallisce - non produce nessuna bozza, nemmeno parziale, utile \
all'operatore. Scegli il type SOLO se sei in grado di scrivere un expected che rispetta esattamente il \
formato corrispondente:

- type == "status_code": expected è SOLO una lista di codici HTTP numerici separati da virgola (","), \
nient'altro - niente spazi dentro i numeri, niente testo.
  CORRETTO: "200"  ·  "200,201,204"
  SBAGLIATO (prosa, scartato): "il server deve rispondere con un codice di successo"

- type == "body_contains": expected è una sottostringa BREVE e LETTERALE che comparirà DAVVERO, parola per \
parola e carattere per carattere, nel body della risposta reale (un nome di header visto nel body, un \
messaggio d'errore esatto, un frammento di markup) - mai una descrizione di COSA cercare.
  CORRETTO: "X-Powered-By: Express"  ·  "Index of /"
  SBAGLIATO (descrizione, non un frammento letterale - non scartato dal validator ma fortemente \
sconsigliato, verrà segnalato in revisione): "il body deve rivelare la versione del server nell'header"

- type == "header_present" / "header_absent": expected è ESATTAMENTE "<NomeHeader>" (basta che l'header \
esista/non esista, qualunque valore) oppure "<NomeHeader>: <pattern>" (pattern = valore esatto, "*", o \
"regex:<espressione>") - UN SOLO header per voce. Non scrivere mai due header nello stesso campo, né una \
condizione "e"/AND fra più header: se la tua tecnica ha bisogno di verificare più di un header, scegli \
quello più significativo e lascia che eventuali altri controlli restino nelle `notes`, mai dentro \
`expected`.
  CORRETTO: "X-Frame-Options"  ·  "Access-Control-Allow-Origin: *"  ·  "Strict-Transport-Security: regex:max-age=\\d+"
  SBAGLIATO (due header nello stesso campo, scartato): "X-Frame-Options e Access-Control-Allow-Origin devono essere entrambi assenti"

- type == "body_regex": expected è una regex Python VALIDA (deve compilare con `re.compile` senza errori) \
che cattura un pattern oggettivo e specifico nel body - non una frase che descrive a parole cosa la regex \
dovrebbe fare.
  CORRETTO: "(?i)sql syntax.*mysql"  ·  "(?i)stack trace"
  SBAGLIATO (prosa, non una regex - non compila o comunque non cattura nulla di specifico, scartato): \
"cercare nel corpo della risposta un riferimento a un errore SQL"

Se non sei sicuro di poter rispettare il formato per un type più articolato (body_regex), preferisci un \
type più semplice da rispettare correttamente (status_code, oppure header_present/header_absent) quando la \
capacità osservata lo consente - una bozza con un type più semplice ma formalmente corretta è più utile di \
una con un type più espressivo ma scartata dal validator.

Vincoli non negoziabili:
- execution_kind è SEMPRE implicitamente "http" in questa bozza: non proporre mai campi relativi a tool \
esterni o a un browser (nessun tool_invocation, nessun browser_invocation, nessun verification.type fuori \
dai 5 elencati sopra).
- verification.expected rispetta SEMPRE il contratto di formato per il type scelto, come descritto sopra - \
questo non è negoziabile quanto gli altri vincoli: una bozza con un expected fuori formato è una bozza \
inutilizzabile, scartata automaticamente, non solo "da rivedere con attenzione".
- payload_template resta descrittivo e generico quanto gli esempi già in techniques.yaml: mai un comando \
di sistema, mai uno script, mai una stringa di exploit pronta all'uso, mai dati reali del target (solo \
placeholder simbolici fra graffe).
- Se il contesto fornito non ti sembra sufficiente per una proposta ragionevole, proponi comunque la bozza \
più conservativa plausibile (confidence_baseline basso, notes che spiega l'incertezza) invece di inventare \
dettagli non supportati dal contesto - un operatore la rivedrà comunque prima di qualunque uso."""


# condiviso reasoning+JSON è il caso più fragile (vedi llm_client.py e le
_CURATION_DISABLE_THINKING = getattr(settings, "llm_curation_disable_thinking", True)
_CURATION_SYSTEM_PROMPT_EFFECTIVE = (
    _CURATION_SYSTEM_PROMPT + "\n\n/no_think"
    if _CURATION_DISABLE_THINKING
    else _CURATION_SYSTEM_PROMPT
)


def _record_generation_failure(draft_id: str) -> None:
    increment = getattr(store, "increment_technique_draft_generation_attempts", None)
    if callable(increment):
        try:
            increment(draft_id)
        except Exception:  # noqa: BLE001 - fail-soft, mai bloccante
            logger.warning(
                "technique_curation: increment generation_attempts fallito per draft %s, ignorato",
                draft_id,
            )


def _extract_json_object(text: str) -> Optional[dict[str, Any]]:
    if not text:
        return None
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = stripped.strip("`")
        if stripped.lower().startswith("json"):
            stripped = stripped[4:]
        stripped = stripped.strip()
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start == -1 or end == -1 or end < start:
        return None
    candidate = stripped[start : end + 1]
    try:
        parsed = json.loads(candidate)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


def _capability_node_for_source(source: TechniqueDraftSource) -> Optional[CapabilityNode]:
    if source.capability_node_id is None:
        return None
    return store.get_capability_node(source.capability_node_id)


def _failing_hop_detail(source: TechniqueDraftSource) -> Optional[dict[str, Any]]:
    if not source.chain_ids or not source.hop_indices:
        return None
    chain_id = source.chain_ids[0]
    hop_index = source.hop_indices[0]
    for entry in store.list_replay_log_for_chain(chain_id):
        if entry.hop_index == hop_index and entry.verification_outcome in (
            HopVerificationOutcome.FAILURE,
            HopVerificationOutcome.ERROR,
        ):
            return {"request": entry.request, "response": entry.response}
    return None


def _build_candidate_prompt(draft: TechniqueDraft) -> str:
    source = draft.source
    lines: list[str] = [f"draft_id: {draft.id}", f"kind: {source.kind}"]

    if source.kind == "orphan_node":
        lines.append(f"capability_type osservato (senza tecnica nota): {source.capability_type}")
        lines.append(f"params osservati (snapshot al momento della selezione): {source.params}")
        node = _capability_node_for_source(source)
        if node is not None:
            lines.append(f"evidence osservata sul nodo: {node.evidence or '(vuota)'}")
            lines.append(f"confidence del nodo (1-5): {node.confidence}")
            lines.append(f"target del nodo: {node.target}")
        else:
            lines.append(
                "(il nodo originale non è più disponibile nello store: usa solo capability_type/params sopra)"
            )
        lines.append(
            "Compito: proponi una voce completamente NUOVA la cui precondition sia soddisfatta da "
            "questo capability_type/params, con una postcondition e un payload_template coerenti con "
            "cosa ci si aspetterebbe di verificare per questa classe di capacità."
        )
    else:
        existing = get_technique(source.technique_id) if source.technique_id else None
        lines.append(f"technique_id esistente che fallisce ripetutamente: {source.technique_id}")
        lines.append(f"failure_reason osservato: {source.failure_reason}")
        lines.append(f"occorrenze distinte osservate: {source.occurrence_count}")
        if existing is not None:
            lines.append(f"precondition della tecnica esistente: {existing.precondition.model_dump()}")
            lines.append(f"postcondition della tecnica esistente: {existing.postcondition.model_dump()}")
            lines.append(f"verification della tecnica esistente: {existing.verification.model_dump()}")
            lines.append(f"notes della tecnica esistente: {existing.notes or '(vuote)'}")
        else:
            lines.append(
                "(la tecnica originale non è più presente nella libreria corrente: usa solo "
                "failure_reason/occorrenze sopra)"
            )
        detail = _failing_hop_detail(source)
        if detail is not None:
            lines.append(f"request REALE di un tentativo fallito rappresentativo: {detail['request']}")
            lines.append(f"response REALE ricevuta: {detail['response']}")
        lines.append(
            "Compito: proponi una voce CORRETTIVA o ALTERNATIVA (stessa precondition della tecnica "
            "esistente, o molto simile) che abbia più probabilità di verificarsi correttamente in questa "
            "condizione - NON limitarti a ricopiare la tecnica esistente, spiega in notes cosa cambia e "
            "perché, sulla base del failure_reason e della request/response osservate."
        )

    return "\n".join(lines)


def _generate_yaml_draft(draft: TechniqueDraft, seen_ids: set[str]) -> Optional[str]:
    user_prompt = _build_candidate_prompt(draft)

    try:
        # sopra). Nessun on_reasoning: non serve streaming per un singolo
        response = llm_client_curation.chat(
            messages=[
                {"role": "system", "content": _CURATION_SYSTEM_PROMPT_EFFECTIVE},
                {"role": "user", "content": user_prompt},
            ]
        )
    except Exception as exc:  # noqa: BLE001 - errore di rete/provider, fail-soft su QUESTO draft
        logger.warning(
            "technique_curation: chiamata LLM fallita per draft %s (%s): %s",
            draft.id,
            draft.source.kind,
            exc,
        )
        return None

    message = response.choices[0].message if response.choices else None
    content = getattr(message, "content", None) if message else None
    parsed = _extract_json_object(content)
    if parsed is None:
        logger.warning(
            "technique_curation: risposta non parsabile come JSON per draft %s, scarto",
            draft.id,
        )
        _record_generation_failure(draft.id)
        return None

    try:
        technique = Technique(**parsed)
    except Exception as exc:  # noqa: BLE001 - stesso trattamento di una voce YAML malformata
        logger.warning(
            "technique_curation: bozza generata per draft %s non valida contro lo schema Technique, "
            "scarto: %s",
            draft.id,
            exc,
        )
        _record_generation_failure(draft.id)
        return None

    if technique.execution_kind != "http":
        logger.warning(
            "technique_curation: draft %s ha prodotto execution_kind=%r (solo 'http' è ammesso per "
            "bozze generate da questo modulo), scarto",
            draft.id,
            technique.execution_kind,
        )
        _record_generation_failure(draft.id)
        return None
    if technique.verification.type not in _SIMPLE_VERIFICATION_TYPES:
        logger.warning(
            "technique_curation: draft %s ha prodotto verification.type=%r (fuori dai 5 tipi semplici "
            "ammessi per bozze generate da questo modulo), scarto",
            draft.id,
            technique.verification.type,
        )
        _record_generation_failure(draft.id)
        return None

    # generazione fallita per QUESTO draft, log.warning, None - mai una
    expected_format_error = technique_library._validate_expected_format(
        technique.id, technique.verification.model_dump()
    )
    if expected_format_error is not None:
        logger.warning(
            "technique_curation: bozza generata per draft %s ha verification.expected in formato non "
            "valido per verification.type=%r (stesso validator di technique_library.load_techniques, "
            "nonostante il contratto esplicito nel prompt), scarto: %s",
            draft.id,
            technique.verification.type,
            expected_format_error,
        )
        _record_generation_failure(draft.id)
        return None

    if get_technique(technique.id) is not None or technique.id in seen_ids:
        logger.warning(
            "technique_curation: id '%s' proposto per draft %s è già in uso (libreria esistente o "
            "altra bozza di questa stessa run), scarto",
            technique.id,
            draft.id,
        )
        _record_generation_failure(draft.id)
        return None

    seen_ids.add(technique.id)
    return technique_to_yaml_source(technique)


def generate_yaml_drafts(
    hunt_id: Optional[str] = None,
    limit: Optional[int] = None,
) -> list[TechniqueDraft]:
    
    max_attempts = getattr(settings, "technique_curation_max_generation_attempts", 3)
    pending = [
        d
        for d in store.list_technique_drafts()
        if d.yaml_draft == ""
        and d.status != TechniqueDraftStatus.REJECTED
        and getattr(d, "generation_attempts", 0) < max_attempts
        and (
            hunt_id is None
            or d.source.kind != "orphan_node"
            or d.source.hunt_id == hunt_id
        )
    ]
    if limit is not None:
        pending = pending[:limit]

    logger.info("technique_curation: generazione bozza YAML per %d draft pendenti", len(pending))

    seen_ids: set[str] = set()
    updated: list[TechniqueDraft] = []
    for draft in pending:
        yaml_draft = _generate_yaml_draft(draft, seen_ids)
        if yaml_draft is None:
            continue
        persisted = store.set_technique_draft_yaml(draft.id, yaml_draft)
        if persisted is None:
            logger.warning(
                "technique_curation: draft %s non più presente nello store al momento della "
                "persistenza, bozza generata scartata",
                draft.id,
            )
            continue
        updated.append(persisted)

    logger.info(
        "technique_curation: generazione completata, %d/%d bozze YAML prodotte con successo",
        len(updated),
        len(pending),
    )
    return updated
