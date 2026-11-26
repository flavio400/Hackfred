from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Optional

from .browser_payload_instantiation import instantiate_browser_invocation
from .models import CapabilityNode
from .payload_instantiation import try_deterministic_payload
from .payload_validation import ValidationResult
from .store import store
from .technique_library import (
    Technique,
    list_techniques,
    technique_applies_to_node,
)
from .tool_payload_instantiation import instantiate_tool_invocation

logger = logging.getLogger("hackfred.applicability_engine")


@dataclass
class ApplicabilityResult:
    technique_id: str
    execution_kind: str
    instantiable: Optional[bool]
    payload: Optional[Any] = None
    validation: Optional[ValidationResult] = None
    requires_llm_assembly: bool = False
    reason: str = ""


def _check_http(technique: Technique, source_node: CapabilityNode) -> ApplicabilityResult:
    template = technique.payload_template

    if template.legs:
        return ApplicabilityResult(
            technique_id=technique.id,
            execution_kind="http",
            instantiable=None,
            reason=(
                "hop HTTP multi-leg (payload_template.legs non vuoto): la "
                "sequenza/concorrenza/timing è responsabilità di "
                "replay_harness.execute_chain, non fornito in questa "
                "sessione - non valutato da questo motore statico"
            ),
        )

    deterministic = try_deterministic_payload(technique, source_node)
    if deterministic.payload is not None:
        return ApplicabilityResult(
            technique_id=technique.id,
            execution_kind="http",
            instantiable=True,
            payload=deterministic.payload,
            validation=deterministic.validation,
            requires_llm_assembly=False,
            reason="",
        )

    # Senza target_hint non esiste un fallback LLM sensato: l'unica istanza
    # possibile è la richiesta diretta al target del nodo.
    if not (template.target_hint or "").strip():
        return ApplicabilityResult(
            technique_id=technique.id,
            execution_kind="http",
            instantiable=False,
            requires_llm_assembly=False,
            reason=(
                deterministic.reason
                or "payload deterministico non valido per questo nodo"
            ),
        )

    return ApplicabilityResult(
        technique_id=technique.id,
        execution_kind="http",
        instantiable=None,
        requires_llm_assembly=True,
        reason=(
            f"istanza deterministica non disponibile ({deterministic.reason}); "
            "serve l'assemblaggio LLM di "
            "payload_instantiation.instantiate_payload"
        ),
    )


def _check_tool(technique: Technique, source_node: CapabilityNode) -> ApplicabilityResult:
    argv = instantiate_tool_invocation(technique, source_node)
    if argv is None:
        return ApplicabilityResult(
            technique_id=technique.id,
            execution_kind="tool",
            instantiable=False,
            reason=(
                "instantiate_tool_invocation ha restituito None (tool_name "
                "senza ToolProfile, binario non nel PATH, target_param non "
                "risolvibile, flag non in allowlist, o vincolo del profilo "
                "non soddisfatto - dettaglio nei log di "
                "tool_payload_instantiation)"
            ),
        )
    return ApplicabilityResult(
        technique_id=technique.id,
        execution_kind="tool",
        instantiable=True,
        payload=argv,
    )


def _check_browser(technique: Technique, source_node: CapabilityNode) -> ApplicabilityResult:
    session = instantiate_browser_invocation(technique, source_node)
    if session is None:
        return ApplicabilityResult(
            technique_id=technique.id,
            execution_kind="browser",
            instantiable=False,
            reason=(
                "instantiate_browser_invocation ha restituito None (target_param "
                "non risolvibile, numero di azioni oltre il tetto configurato, "
                "o una singola azione non instanziabile - dettaglio nei log di "
                "browser_payload_instantiation)"
            ),
        )
    return ApplicabilityResult(
        technique_id=technique.id,
        execution_kind="browser",
        instantiable=True,
        payload=session,
    )


def check_technique_applicability(
    technique: Technique, source_node: CapabilityNode
) -> ApplicabilityResult:
    
    if not technique_applies_to_node(technique, source_node):
        return ApplicabilityResult(
            technique_id=technique.id,
            execution_kind=technique.execution_kind,
            instantiable=False,
            reason=(
                "precondition non soddisfatta o tecnica non eleggibile "
                "(capability_type/params_pattern non combaciano col nodo "
                "sorgente, oppure status quarantena/deprecato)"
            ),
        )

    if technique.execution_kind == "http":
        return _check_http(technique, source_node)
    if technique.execution_kind == "tool":
        return _check_tool(technique, source_node)
    if technique.execution_kind == "browser":
        return _check_browser(technique, source_node)

    logger.warning(
        "check_technique_applicability: execution_kind %r non riconosciuto "
        "per la tecnica %s - trattata come non instanziabile (fail-closed)",
        technique.execution_kind, technique.id,
    )
    return ApplicabilityResult(
        technique_id=technique.id,
        execution_kind=technique.execution_kind,
        instantiable=False,
        reason=f"execution_kind {technique.execution_kind!r} non riconosciuto",
    )


def check_applicability(
    source_node: CapabilityNode, techniques: list[Technique]
) -> list[ApplicabilityResult]:
    
    return [check_technique_applicability(t, source_node) for t in techniques]




def compute_applicability_for_hunt(
    hunt_id: str,
    techniques: Optional[list[Technique]] = None,
    force_recompute: bool = False,
) -> dict[str, list[ApplicabilityResult]]:
    
    resolved_techniques = techniques if techniques is not None else list_techniques()

    nodes = store.list_capability_nodes(hunt_id=hunt_id)

    results: dict[str, list[ApplicabilityResult]] = {}
    for node in nodes:
        cached = None if force_recompute else store.get_node_applicability(node.id)
        if cached is not None:
            results[node.id] = cached
            continue

        node_results = check_applicability(node, resolved_techniques)
        store.set_node_applicability(node.id, node_results)
        results[node.id] = node_results

    return results
