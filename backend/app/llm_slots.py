
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

JSONSchema = dict[str, Any]


@dataclass(frozen=True)
class LLMSlot:
    name: str
    kind: str
    description: str
    schema: JSONSchema
    decision_field: str = ""
    required_fields: tuple[str, ...] = field(default_factory=tuple)


def _obj(properties: JSONSchema, required: tuple[str, ...]) -> JSONSchema:
    return {
        "type": "object",
        "properties": properties,
        "required": list(required),
    }


SLOTS: dict[str, LLMSlot] = {
    "verdetto": LLMSlot(
        name="verdetto",
        kind="judge",
        description=(
            "Giudica se la postcondition di una tecnica e' dimostrata "
            "dall'output raw di UN hop. L'evidenza resta verificata "
            "verbatim in codice (verdict.py), qui si vincola solo la forma."
        ),
        decision_field="verdict",
        required_fields=("verdict", "evidence_quote", "ground_truth_note"),
        schema=_obj(
            {
                "verdict": {"type": "string", "enum": ["confirmed", "discarded"]},
                "evidence_quote": {"type": "string"},
                "ground_truth_note": {"type": "string"},
            },
            ("verdict", "evidence_quote", "ground_truth_note"),
        ),
    ),
    "triage_recon": LLMSlot(
        name="triage_recon",
        kind="extractor",
        description=(
            "Estrae segnali strutturati dall'output di UN tool recon, con "
            "offset dell'evidenza verificato in codice."
        ),
        decision_field="note",
        required_fields=("segnali", "note"),
        schema=_obj(
            {
                "segnali": {
                    "type": "array",
                    "items": _obj(
                        {
                            "tipo": {"type": "string"},
                            "target": {"type": "string"},
                            "evidenza": {"type": "string"},
                            "evidenza_offset": {"type": "integer"},
                            "confidenza": {"type": "number"},
                        },
                        ("tipo", "evidenza"),
                    ),
                },
                "note": {"type": "string"},
            },
            ("segnali", "note"),
        ),
    ),
    "segnale_dump": LLMSlot(
        name="segnale_dump",
        kind="classifier",
        description=(
            "Classifica UN item di un dump HTTP/JS in un vocabolario chiuso, "
            "con citazione verbatim verificata in codice."
        ),
        decision_field="categoria",
        required_fields=("categoria", "citazione"),
        schema=_obj(
            {
                "categoria": {"type": "string"},
                "confidenza": {"type": "number"},
                "citazione": {"type": "string"},
                "nota": {"type": "string"},
            },
            ("categoria", "citazione"),
        ),
    ),
    "istanza_payload": LLMSlot(
        name="istanza_payload",
        kind="filler",
        description=(
            "Riempie i placeholder residui di un template GIA' risolto: "
            "method/url/headers/body, conformita' al template in codice."
        ),
        decision_field="url",
        required_fields=("method", "url", "headers"),
        schema=_obj(
            {
                "method": {"type": "string"},
                "url": {"type": "string"},
                "headers": {"type": "object"},
                "body": {"type": ["string", "null"]},
            },
            ("method", "url", "headers"),
        ),
    ),
    "sintesi_checkpoint": LLMSlot(
        name="sintesi_checkpoint",
        kind="extractor",
        description=(
            "Estrae fatti osservabili dal registro di un segmento di hunt, "
            "con evidenza e offset verificati in codice."
        ),
        decision_field="note",
        required_fields=("fatti", "note"),
        schema=_obj(
            {
                "fatti": {
                    "type": "array",
                    "items": _obj(
                        {
                            "tipo": {"type": "string"},
                            "evidenza": {"type": "string"},
                            "evidenza_offset": {"type": "integer"},
                            "dettaglio": {"type": "string"},
                        },
                        ("tipo", "evidenza"),
                    ),
                },
                "note": {"type": "string"},
            },
            ("fatti", "note"),
        ),
    ),
    "ranking_candidati": LLMSlot(
        name="ranking_candidati",
        kind="ranker",
        description=(
            "Riordina un insieme CHIUSO di candidati gia' enumerati in "
            "codice: id fuori elenco sono rigettati dal validatore."
        ),
        decision_field="ordine",
        required_fields=("ordine", "motivazione"),
        schema=_obj(
            {
                "ordine": {"type": "string"},
                "motivazione": {"type": "string"},
            },
            ("ordine", "motivazione"),
        ),
    ),
}

VERDETTO = "verdetto"
TRIAGE_RECON = "triage_recon"
SEGNALE_DUMP = "segnale_dump"
ISTANZA_PAYLOAD = "istanza_payload"
SINTESI_CHECKPOINT = "sintesi_checkpoint"
RANKING_CANDIDATI = "ranking_candidati"


def get_slot(name: str) -> Optional[LLMSlot]:
    return SLOTS.get(name)


def schema_for(name: str) -> Optional[JSONSchema]:
    slot = SLOTS.get(name)
    return dict(slot.schema) if slot is not None else None


def decision_field_for(name: str) -> str:
    slot = SLOTS.get(name)
    return slot.decision_field if slot is not None else ""


def _check_type(value: Any, expected: Any, path: str) -> Optional[str]:
    if isinstance(expected, list):
        for candidate in expected:
            if _check_type(value, candidate, path) is None:
                return None
        return f"{path}: tipo non ammesso"
    if expected == "object":
        return None if isinstance(value, dict) else f"{path}: atteso oggetto"
    if expected == "array":
        return None if isinstance(value, list) else f"{path}: attesa lista"
    if expected == "string":
        return None if isinstance(value, str) else f"{path}: attesa stringa"
    if expected == "integer":
        return None if isinstance(value, int) and not isinstance(value, bool) else f"{path}: atteso intero"
    if expected == "number":
        return None if isinstance(value, (int, float)) and not isinstance(value, bool) else f"{path}: atteso numero"
    if expected == "boolean":
        return None if isinstance(value, bool) else f"{path}: atteso booleano"
    if expected == "null":
        return None if value is None else f"{path}: atteso null"
    return None


def validate_slot(name: str, data: Any) -> Optional[str]:
    slot = SLOTS.get(name)
    if slot is None:
        return f"slot LLM sconosciuto: {name!r}"
    if not isinstance(data, dict):
        return "output non e' un oggetto JSON"

    def _walk(schema: JSONSchema, value: Any, path: str) -> Optional[str]:
        if not isinstance(schema, dict):
            return None
        expected = schema.get("type")
        if expected is not None:
            reason = _check_type(value, expected, path)
            if reason is not None:
                return reason
        enum = schema.get("enum")
        if enum is not None and value not in enum:
            return f"{path}: valore fuori vocabolario ({value!r})"
        if isinstance(value, dict):
            for field_name in schema.get("required", []) or []:
                if field_name not in value:
                    return f"{path}: campo obbligatorio mancante {field_name!r}"
            for field_name, sub in (schema.get("properties") or {}).items():
                if field_name in value:
                    reason = _walk(sub, value[field_name], f"{path}.{field_name}")
                    if reason is not None:
                        return reason
        elif isinstance(value, list):
            items = schema.get("items")
            if isinstance(items, dict):
                for index, item in enumerate(value):
                    reason = _walk(items, item, f"{path}[{index}]")
                    if reason is not None:
                        return reason
        return None

    return _walk(slot.schema, data, name)


def describe_slots() -> list[dict]:
    return [
        {
            "name": slot.name,
            "kind": slot.kind,
            "description": slot.description,
            "decision_field": slot.decision_field,
            "required_fields": list(slot.required_fields),
        }
        for slot in sorted(SLOTS.values(), key=lambda s: s.name)
    ]
