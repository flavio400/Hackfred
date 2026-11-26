from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field, ValidationError

from .config import settings
from .events import emit_event
from .models import CapabilityNode, TechniqueRequestLeg
from .payload_validation import VALID_HTTP_METHODS, ValidationResult, validate_payload
from .store import store
from .technique_library import Technique

logger = logging.getLogger("hackfred.payload_instantiation")

_DEFAULT_MAX_ATTEMPTS = 3




class _MissingPlaceholder(KeyError):
    pass


class _SafeFormatDict(dict):
    def __missing__(self, key):  # noqa: D105
        raise _MissingPlaceholder(key)


def _node_context(
    source_node: CapabilityNode, extra: Optional[dict[str, str]] = None
) -> _SafeFormatDict:
    
    context = _SafeFormatDict(source_node.params)
    context["target"] = source_node.target
    if extra:
        context.update(extra)
    return context


def render_payload_template(
    template_text: str,
    source_node: CapabilityNode,
    extra: Optional[dict[str, str]] = None,
) -> Optional[str]:
    
    if not template_text:
        return template_text

    context = _node_context(source_node, extra=extra)
    try:
        return template_text.format_map(context)
    except _MissingPlaceholder as exc:
        logger.info(
            "render_payload_template: placeholder %s non risolvibile per il nodo %s "
            "(params disponibili: %s)",
            exc,
            source_node.id,
            sorted(source_node.params.keys()),
        )
        return None
    except (KeyError, IndexError, ValueError) as exc:
        logger.warning(
            "render_payload_template: template malformato %r: %s", template_text, exc
        )
        return None


_RESIDUAL_PLACEHOLDER_RE = re.compile(r"\{[a-zA-Z_][a-zA-Z0-9_]*\}")




def instantiate_baseline_request(
    technique: Technique,
    source_node: CapabilityNode,
    variant_request: dict[str, Any],
) -> Optional[dict[str, Any]]:
    
    template = technique.payload_template

    if (template.baseline_target_hint or "").strip():
        baseline_url = render_payload_template(template.baseline_target_hint, source_node)
        if baseline_url is None:
            return None
    else:
        baseline_url = source_node.target

    baseline_url = (baseline_url or "").strip()
    parsed = urlparse(baseline_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None

    if not _same_host(baseline_url, source_node.target):
        logger.info(
            "instantiate_baseline_request: host baseline (%s) diverso dal nodo sorgente "
            "(%s) per tecnica %s su nodo %s, scartata",
            urlparse(baseline_url).hostname, urlparse(source_node.target).hostname,
            technique.id, source_node.id,
        )
        return None

    method = (template.baseline_method or template.method or "GET").upper()
    return {
        "method": method,
        "url": baseline_url,
        "headers": dict(variant_request.get("headers") or {}),
        "body": None,
    }




class CraftedPayload(BaseModel):
    method: str
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: Optional[str] = None

    def as_request_dict(self) -> dict[str, Any]:
        return {
            "method": self.method.upper(),
            "url": self.url,
            "headers": dict(self.headers),
            "body": self.body,
        }


_EMIT_CRAFTED_REQUEST_TOOL = {
    "type": "function",
    "function": {
        "name": "emit_crafted_request",
        "description": (
            "Emette il payload HTTP finale per questo hop, assemblato "
            "ESCLUSIVAMENTE dal template gia' risolto e dai dati reali "
            "del nodo forniti - mai valori inventati."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "method": {"type": "string"},
                "url": {"type": "string"},
                "headers": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
                "body": {"type": ["string", "null"]},
            },
            "required": ["method", "url"],
        },
    },
}

_REPORT_INSUFFICIENT_DATA_TOOL = {
    "type": "function",
    "function": {
        "name": "report_insufficient_data",
        "description": (
            "Da chiamare SOLO se il template risolto e i dati del nodo "
            "non bastano ad assemblare una richiesta valida (nessuna "
            "invenzione consentita come alternativa)."
        ),
        "parameters": {
            "type": "object",
            "properties": {"reason": {"type": "string"}},
            "required": ["reason"],
        },
    },
}

_SYSTEM_PROMPT = """Assembli il payload HTTP finale per UN hop di un replay di sicurezza \
già autorizzato. Non decidi la strategia: la tecnica e il template sono già stati scelti, \
il tuo unico compito è DERIVARE il payload finale dal template già risolto che ricevi.

REGOLE, STRETTE:
- Ogni placeholder {{nome}} nel template è già stato sostituito con un valore reale PRIMA \
che tu lo veda: se vedi ancora un token "{{...}}" nel template risolto, NON inventare un \
valore per riempirlo - chiama report_insufficient_data.
- Puoi usare SOLO: (a) il testo del template già risolto, (b) i params reali del nodo e il \
suo target, entrambi forniti qui sotto. Non introdurre host, path, parametri o valori che \
non provengono da questi due punti.
- Se il template risolto basta a costruire una richiesta valida, chiama emit_crafted_request \
con method/url/headers/body. Altrimenti chiama report_insufficient_data con una motivazione \
breve.
- method, se non dichiarato esplicitamente nel template, è GET.
"""


def _build_user_prompt(
    technique: Technique,
    source_node: CapabilityNode,
    resolved_target_hint: str,
    resolved_notes: str,
    method_hint: str,
    rejection_feedback: Optional[str] = None,
) -> str:
    
    feedback_block = ""
    if rejection_feedback:
        feedback_block = (
            f"\nATTENZIONE: il payload che hai emesso nel tentativo precedente e' "
            f"stato RIFIUTATO con questo motivo: {rejection_feedback}\n"
            "Correggi SOLO l'aspetto segnalato, restando dentro le regole sopra "
            "(nessun valore inventato, usa solo il template gia' risolto e i dati "
            "reali del nodo). Se non e' possibile correggerlo con i dati "
            "disponibili, chiama report_insufficient_data invece di ripetere lo "
            "stesso errore.\n"
        )
    return (
        f"Tecnica: {technique.name} ({technique.id})\n"
        f"Descrizione tecnica: {technique.payload_template.description or '(nessuna)'}\n"
        f"Metodo dichiarato dal template: {method_hint or '(non dichiarato, default GET)'}\n"
        f"Template risolto (target/URL): {resolved_target_hint!r}\n"
        f"Note risolte: {resolved_notes!r}\n\n"
        f"Dati reali del nodo sorgente (unica fonte ammessa oltre al template risolto):\n"
        f"  target: {source_node.target!r}\n"
        f"  params: {json.dumps(source_node.params, ensure_ascii=False)}\n"
        f"{feedback_block}"
    )


def _same_host(url_a: str, url_b: str) -> bool:
    try:
        return (urlparse(url_a).hostname or "").lower() == (urlparse(url_b).hostname or "").lower()
    except ValueError:
        return False


def _payload_memo_key(
    technique: Technique,
    source_node: CapabilityNode,
    resolved_target_hint: str,
    resolved_notes: str,
    method_hint: str,
    leg_extra: Optional[dict[str, str]],
) -> str:
    
    parts = [
        technique.id,
        source_node.id,
        (source_node.target or ""),
        json.dumps(source_node.params or {}, sort_keys=True, ensure_ascii=False),
        resolved_target_hint or "",
        resolved_notes or "",
        (method_hint or "").upper(),
        json.dumps(leg_extra or {}, sort_keys=True, ensure_ascii=False),
    ]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def _looks_ungrounded(payload: CraftedPayload, source_node: CapabilityNode) -> Optional[str]:
    if _RESIDUAL_PLACEHOLDER_RE.search(payload.url):
        return f"placeholder residuo nell'url: {payload.url!r}"
    if payload.body and _RESIDUAL_PLACEHOLDER_RE.search(payload.body):
        return f"placeholder residuo nel body: {payload.body!r}"
    if not _same_host(payload.url, source_node.target):
        return (
            f"host dell'url generato ({urlparse(payload.url).hostname!r}) diverso "
            f"da quello del nodo sorgente ({urlparse(source_node.target).hostname!r})"
        )
    return None


def _reject(
    technique: Technique,
    source_node: CapabilityNode,
    attempt: int,
    max_attempts: int,
    level: str,
    reason: str,
) -> None:
    
    logger.warning(
        "instantiate_payload: tentativo %d/%d rifiutato (%s) per tecnica %s su nodo %s: %s",
        attempt, max_attempts, level, technique.id, source_node.id, reason,
    )
    emit_event(
        {
            "type": "payload_instantiation_rejected",
            "technique_id": technique.id,
            "node_id": source_node.id,
            "attempt": attempt,
            "max_attempts": max_attempts,
            "level": level,
            "reason": reason,
        }
    )


def _instantiate_via_micro_judge(
    technique: Technique,
    source_node: CapabilityNode,
    resolved_target_hint: str,
    resolved_notes: str,
    method_hint: str,
    memo_key: str,
    max_attempts: int,
) -> Optional[dict[str, Any]]:
    
    from .micro_judge import run_istanza_payload_judgment

    for attempt in range(1, max_attempts + 1):
        judgment = run_istanza_payload_judgment(
            technique_id=technique.id,
            technique_name=getattr(technique, "name", technique.id),
            source_target=source_node.target,
            source_params=dict(source_node.params or {}),
            resolved_target_hint=resolved_target_hint,
            resolved_notes=resolved_notes,
            method_hint=method_hint,
        )
        if not judgment.ok:
            _reject(
                technique,
                source_node,
                attempt,
                max_attempts,
                "istanza_payload_judge",
                judgment.reason or "micro-giudice istanza_payload fallito",
            )
            continue

        data = judgment.data or {}
        payload_dict: dict[str, Any] = {
            "method": str(data.get("method") or ""),
            "url": str(data.get("url") or ""),
            "headers": dict(data.get("headers") or {}),
            "body": data.get("body"),
        }

        result: ValidationResult = validate_payload(payload_dict, technique, source_node)
        if not result.ok:
            _reject(
                technique, source_node, attempt, max_attempts,
                result.level, result.reason,
            )
            continue

        store.set_payload_memo(memo_key, payload_dict)
        return payload_dict

    logger.warning(
        "_instantiate_via_micro_judge: esauriti %d tentativi senza un'istanza "
        "valida per tecnica %s su nodo %s - hop trattato come fallito",
        max_attempts, technique.id, source_node.id,
    )
    return None


_METHOD_PLACEHOLDER_ALIASES = (
    "original_method",
    "ORIGINAL_METHOD",
    "http_method",
    "HTTP_METHOD",
)


def _method_extra(
    source_node: CapabilityNode, leg_extra: Optional[dict[str, str]]
) -> dict[str, str]:
    extra = dict(leg_extra or {})
    params = source_node.params or {}
    original = (
        params.get("original_method")
        or params.get("method")
        or params.get("http_method")
    )
    if original:
        for alias in _METHOD_PLACEHOLDER_ALIASES:
            extra.setdefault(alias, str(original))
    return extra


def _render_method_hint(
    method_hint: str,
    source_node: CapabilityNode,
    leg_extra: Optional[dict[str, str]],
) -> str:
    if not method_hint.strip():
        return ""
    rendered = render_payload_template(
        method_hint, source_node, extra=_method_extra(source_node, leg_extra)
    )
    return (rendered or "").strip().upper()


@dataclass(frozen=True)
class DeterministicInstantiation:
    payload: Optional[dict[str, Any]] = None
    reason: str = ""
    resolved_target_hint: str = ""
    resolved_notes: str = ""
    method_hint: str = ""
    memo_key: str = ""
    needs_llm: bool = False
    from_cache: bool = False
    validation: Optional[ValidationResult] = None


def try_deterministic_payload(
    technique: Technique,
    source_node: CapabilityNode,
    *,
    oob_placeholders: Optional[dict[str, str]] = None,
    leg: Optional[TechniqueRequestLeg] = None,
) -> DeterministicInstantiation:
    """Tenta l'istanza deterministica di UN payload HTTP.

    Unica fonte di verità usata sia da ``instantiate_payload`` sia da
    ``applicability_engine``: se questa funzione restituisce un payload,
    nessuna chiamata LLM è necessaria (o ammessa) per quell'hop.

    Il percorso deterministico è volutamente conservativo:
    - il target_hint, dopo la sostituzione dei placeholder, deve essere un
      URL http(s) concreto e sullo stesso host del nodo sorgente;
    - il metodo HTTP deve essere concreto e valido (i placeholder
      ``{original_method}``/``{ORIGINAL_METHOD}`` vengono risolti dai params
      del nodo);
    - il payload deve superare ``validate_payload`` (scope + vincoli della
      tecnica). ``payload_template.notes`` e ``payload_constraints`` NON sono
      motivi di esclusione: le note sono testo per l'operatore e i vincoli
      sono già verificati dalla validazione.
    """

    template = technique.payload_template
    target_hint = (leg.target_hint if leg is not None else template.target_hint) or ""
    raw_method_hint = (leg.method if leg is not None else template.method) or ""
    notes_hint = (leg.notes if leg is not None else template.notes) or ""

    leg_extra: dict[str, str] = dict(oob_placeholders or {})
    if leg is not None and leg.bindings:
        leg_extra.update(leg.bindings)

    if not target_hint.strip():
        parsed = urlparse((source_node.target or "").strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return DeterministicInstantiation(
                reason="target del nodo non è un URL http(s) valido",
                method_hint=raw_method_hint,
            )

        method = _render_method_hint(raw_method_hint, source_node, leg_extra) or "GET"
        if method not in VALID_HTTP_METHODS:
            return DeterministicInstantiation(
                reason=f"metodo HTTP non valido: {method!r}",
                method_hint=method,
            )

        memo_key = _payload_memo_key(
            technique, source_node, "", "", method, leg_extra
        )
        cached = store.get_payload_memo(memo_key)
        if cached is not None:
            return DeterministicInstantiation(
                payload=cached,
                method_hint=method,
                memo_key=memo_key,
                from_cache=True,
            )

        payload = {
            "method": method,
            "url": source_node.target,
            "headers": {},
            "body": None,
        }
        result = validate_payload(payload, technique, source_node)
        if not result.ok:
            return DeterministicInstantiation(
                reason=result.reason,
                method_hint=method,
                memo_key=memo_key,
                validation=result,
            )
        store.set_payload_memo(memo_key, payload)
        return DeterministicInstantiation(
            payload=payload,
            method_hint=method,
            memo_key=memo_key,
            validation=result,
        )

    resolved_target_hint = render_payload_template(
        target_hint, source_node, extra=leg_extra
    )
    if resolved_target_hint is None:
        return DeterministicInstantiation(
            reason="placeholder non risolvibile nel target_hint",
            method_hint=raw_method_hint,
            needs_llm=True,
        )

    resolved_notes = (
        render_payload_template(notes_hint, source_node, extra=leg_extra) or ""
    )
    method = _render_method_hint(raw_method_hint, source_node, leg_extra)
    prompt_method = method or raw_method_hint

    memo_key = _payload_memo_key(
        technique,
        source_node,
        resolved_target_hint,
        resolved_notes,
        raw_method_hint,
        leg_extra,
    )
    cached = store.get_payload_memo(memo_key)
    if cached is not None:
        return DeterministicInstantiation(
            payload=cached,
            resolved_target_hint=resolved_target_hint,
            resolved_notes=resolved_notes,
            method_hint=prompt_method,
            memo_key=memo_key,
            from_cache=True,
        )

    if not getattr(settings, "payload_deterministic_fast_path", True):
        return DeterministicInstantiation(
            reason=(
                "fast path deterministico disabilitato "
                "(PAYLOAD_DETERMINISTIC_FAST_PATH=0)"
            ),
            resolved_target_hint=resolved_target_hint,
            resolved_notes=resolved_notes,
            method_hint=prompt_method,
            memo_key=memo_key,
            needs_llm=True,
        )

    if not method:
        return DeterministicInstantiation(
            reason="metodo HTTP non dichiarato o non risolvibile dal template",
            resolved_target_hint=resolved_target_hint,
            resolved_notes=resolved_notes,
            method_hint=raw_method_hint,
            memo_key=memo_key,
            needs_llm=True,
        )
    if method not in VALID_HTTP_METHODS:
        return DeterministicInstantiation(
            reason=f"metodo HTTP non valido: {method!r}",
            resolved_target_hint=resolved_target_hint,
            resolved_notes=resolved_notes,
            method_hint=method,
            memo_key=memo_key,
            needs_llm=True,
        )

    parsed_hint = urlparse(resolved_target_hint.strip())
    if parsed_hint.scheme not in ("http", "https") or not parsed_hint.netloc:
        return DeterministicInstantiation(
            reason="target_hint non è un URL http(s) concreto",
            resolved_target_hint=resolved_target_hint,
            resolved_notes=resolved_notes,
            method_hint=method,
            memo_key=memo_key,
            needs_llm=True,
        )
    if not _same_host(resolved_target_hint, source_node.target):
        return DeterministicInstantiation(
            reason=(
                "host del target_hint diverso dal nodo sorgente "
                f"({urlparse(resolved_target_hint).hostname!r} != "
                f"{urlparse(source_node.target).hostname!r})"
            ),
            resolved_target_hint=resolved_target_hint,
            resolved_notes=resolved_notes,
            method_hint=method,
            memo_key=memo_key,
            needs_llm=True,
        )

    payload = {
        "method": method,
        "url": resolved_target_hint.strip(),
        "headers": {},
        "body": None,
    }
    result = validate_payload(payload, technique, source_node)
    if not result.ok:
        return DeterministicInstantiation(
            reason=result.reason,
            resolved_target_hint=resolved_target_hint,
            resolved_notes=resolved_notes,
            method_hint=method,
            memo_key=memo_key,
            needs_llm=True,
            validation=result,
        )

    store.set_payload_memo(memo_key, payload)
    return DeterministicInstantiation(
        payload=payload,
        resolved_target_hint=resolved_target_hint,
        resolved_notes=resolved_notes,
        method_hint=method,
        memo_key=memo_key,
        validation=result,
    )


def instantiate_payload(
    technique: Technique,
    source_node: CapabilityNode,
    llm_client: Optional[Any] = None,
    max_attempts: Optional[int] = None,
    oob_placeholders: Optional[dict[str, str]] = None,
    leg: Optional[TechniqueRequestLeg] = None,
) -> Optional[dict[str, Any]]:
    
    resolved_max_attempts = (
        max_attempts
        if max_attempts is not None
        else getattr(settings, "payload_validation_max_attempts", _DEFAULT_MAX_ATTEMPTS)
    )
    if resolved_max_attempts < 1:
        resolved_max_attempts = 1

    template = technique.payload_template
    target_hint = (leg.target_hint if leg is not None else template.target_hint) or ""

    deterministic = try_deterministic_payload(
        technique,
        source_node,
        oob_placeholders=oob_placeholders,
        leg=leg,
    )
    if deterministic.payload is not None:
        emit_event(
            {
                "type": "payload_deterministic_used",
                "technique_id": technique.id,
                "node_id": source_node.id,
                "method": deterministic.payload.get("method"),
                "host": urlparse(deterministic.payload.get("url") or "").hostname,
                "from_cache": deterministic.from_cache,
            }
        )
        return deterministic.payload

    if not target_hint.strip():
        _reject(
            technique,
            source_node,
            1,
            1,
            "deterministic",
            deterministic.reason,
        )
        return None

    if not deterministic.memo_key:
        logger.warning(
            "instantiate_payload: impossibile risolvere il target_hint per la "
            "tecnica %s sul nodo %s: %s",
            technique.id,
            source_node.id,
            deterministic.reason,
        )
        return None

    resolved_target_hint = deterministic.resolved_target_hint
    resolved_notes = deterministic.resolved_notes
    method_hint = deterministic.method_hint
    memo_key = deterministic.memo_key

    if getattr(settings, "payload_instantiation_judge_enabled", False):
        return _instantiate_via_micro_judge(
            technique,
            source_node,
            resolved_target_hint,
            resolved_notes,
            method_hint,
            memo_key,
            resolved_max_attempts,
        )

    if llm_client is None:
        from .llm_client import llm_client_payload as llm_client

    rejection_feedback: Optional[str] = None

    for attempt in range(1, resolved_max_attempts + 1):
        messages = [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {
                "role": "user",
                "content": _build_user_prompt(
                    technique,
                    source_node,
                    resolved_target_hint,
                    resolved_notes,
                    method_hint,
                    rejection_feedback=rejection_feedback,
                ),
            },
        ]

        try:
            response = llm_client.chat(
                messages=messages,
                tools=[_EMIT_CRAFTED_REQUEST_TOOL, _REPORT_INSUFFICIENT_DATA_TOOL],
                tool_choice="required",
            )
        except Exception as exc:
            logger.warning(
                "instantiate_payload: chiamata LLM fallita (tentativo %d/%d) per tecnica %s su nodo %s: %s",
                attempt, resolved_max_attempts, technique.id, source_node.id, exc,
            )
            return None

        tool_calls = getattr(response.choices[0].message, "tool_calls", None) or []
        if not tool_calls:
            _reject(
                technique, source_node, attempt, resolved_max_attempts,
                "no_tool_call", "nessuna tool_call nella risposta del modello",
            )
            rejection_feedback = (
                "non hai chiamato nessuna funzione. Devi chiamare esattamente una "
                "tra emit_crafted_request e report_insufficient_data."
            )
            continue

        call = tool_calls[0]
        try:
            arguments = json.loads(call.function.arguments)
        except (json.JSONDecodeError, TypeError) as exc:
            _reject(
                technique, source_node, attempt, resolved_max_attempts,
                "unparsable_arguments", str(exc),
            )
            rejection_feedback = f"gli argomenti emessi non erano JSON valido: {exc}"
            continue

        if call.function.name == "report_insufficient_data":
            logger.info(
                "instantiate_payload: modello segnala dati insufficienti (tentativo %d/%d) "
                "per tecnica %s su nodo %s: %s",
                attempt, resolved_max_attempts, technique.id, source_node.id,
                arguments.get("reason"),
            )
            return None

        if call.function.name != "emit_crafted_request":
            _reject(
                technique, source_node, attempt, resolved_max_attempts,
                "unexpected_tool_call", f"tool_call inattesa: {call.function.name!r}",
            )
            rejection_feedback = (
                f"hai chiamato '{call.function.name}', che non esiste. Chiama "
                "emit_crafted_request o report_insufficient_data."
            )
            continue

        try:
            payload = CraftedPayload.model_validate(arguments)
        except ValidationError as exc:
            _reject(
                technique, source_node, attempt, resolved_max_attempts,
                "invalid_schema", str(exc),
            )
            rejection_feedback = f"il payload emesso non rispetta lo schema atteso: {exc}"
            continue

        ungrounded_reason = _looks_ungrounded(payload, source_node)
        if ungrounded_reason is not None:
            _reject(
                technique, source_node, attempt, resolved_max_attempts,
                "ungrounded", ungrounded_reason,
            )
            rejection_feedback = ungrounded_reason
            continue

        payload_dict = payload.as_request_dict()
        result: ValidationResult = validate_payload(payload_dict, technique, source_node)
        if not result.ok:
            _reject(
                technique, source_node, attempt, resolved_max_attempts,
                result.level, result.reason,
            )
            rejection_feedback = result.reason
            continue

        store.set_payload_memo(memo_key, payload_dict)
        return payload_dict

    logger.warning(
        "instantiate_payload: esauriti %d tentativi senza un payload valido per "
        "tecnica %s su nodo %s - hop trattato come fallito",
        resolved_max_attempts, technique.id, source_node.id,
    )
    emit_event(
        {
            "type": "payload_instantiation_failed",
            "technique_id": technique.id,
            "node_id": source_node.id,
            "max_attempts": resolved_max_attempts,
        }
    )
    return None


