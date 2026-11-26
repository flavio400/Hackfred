from __future__ import annotations

from unittest import mock

import pytest

from app import applicability_engine, payload_instantiation
from app.config import settings
from app.models import (
    CapabilityNode,
    CapabilityType,
    PayloadConstraints,
    ScopeTarget,
    Technique,
    TechniquePayloadTemplate,
    TechniquePostcondition,
    TechniquePrecondition,
    TechniqueVerification,
    VerificationType,
)
from app.tests._support import install_test_store


@pytest.fixture()
def scoped_store(monkeypatch):
    store = install_test_store()
    payload_instantiation.store = store
    applicability_engine.store = store
    store.add_scope_target(ScopeTarget(pattern="example.com"))
    monkeypatch.setattr(settings, "payload_deterministic_fast_path", True)
    return store


def _technique(**overrides) -> Technique:
    data = {
        "id": "t_deterministic",
        "name": "deterministic payload",
        "precondition": TechniquePrecondition(
            capability_type=CapabilityType.SQLI_ERROR
        ),
        "postcondition": TechniquePostcondition(
            capability_type=CapabilityType.RCE
        ),
        "payload_template": TechniquePayloadTemplate(
            method="GET",
            target_hint="{target}{endpoint}?id=1",
            # Le note NON devono bloccare il percorso deterministico: sono
            # testo per l'operatore, non istruzioni di assemblaggio.
            notes="nota operativa: leggi la risposta con attenzione",
        ),
        "verification": TechniqueVerification(
            type=VerificationType.BODY_CONTAINS, expected="SQL syntax error"
        ),
    }
    data.update(overrides)
    return Technique(**data)


def _node(params: dict | None = None, target: str = "https://app.example.com") -> CapabilityNode:
    return CapabilityNode(
        hunt_id="hunt_test",
        capability_type=CapabilityType.SQLI_ERROR,
        target=target,
        params={"endpoint": "/item", **(params or {})},
    )


def test_deterministic_payload_ignores_notes(scoped_store):
    det = payload_instantiation.try_deterministic_payload(
        _technique(), _node()
    )
    assert det.payload == {
        "method": "GET",
        "url": "https://app.example.com/item?id=1",
        "headers": {},
        "body": None,
    }
    assert det.reason == ""
    assert det.needs_llm is False


def test_deterministic_payload_allows_constraints_when_valid(scoped_store):
    technique = _technique(
        payload_constraints=PayloadConstraints(host_patterns=["example.com"])
    )
    det = payload_instantiation.try_deterministic_payload(technique, _node())
    assert det.payload is not None
    assert det.needs_llm is False


def test_instantiate_payload_does_not_call_llm(scoped_store):
    llm = mock.Mock()
    llm.chat.side_effect = AssertionError(
        "il percorso deterministico non deve chiamare l'LLM"
    )
    payload = payload_instantiation.instantiate_payload(
        _technique(), _node(), llm_client=llm
    )
    assert payload is not None
    assert payload["url"] == "https://app.example.com/item?id=1"
    llm.chat.assert_not_called()


def test_original_method_placeholder_is_resolved_from_node_params(scoped_store):
    technique = _technique(
        payload_template=TechniquePayloadTemplate(
            method="{ORIGINAL_METHOD}",
            target_hint="{target}{endpoint}",
        )
    )
    det = payload_instantiation.try_deterministic_payload(
        technique, _node(params={"method": "POST"})
    )
    assert det.payload is not None
    assert det.payload["method"] == "POST"


def test_prose_target_hint_requires_llm(scoped_store):
    technique = _technique(
        payload_template=TechniquePayloadTemplate(
            method="POST",
            target_hint="invia un body JSON all'endpoint indicato",
        )
    )
    det = payload_instantiation.try_deterministic_payload(technique, _node())
    assert det.payload is None
    assert det.needs_llm is True
    assert "URL" in det.reason

    result = applicability_engine.check_technique_applicability(
        technique, _node()
    )
    assert result.instantiable is None
    assert result.requires_llm_assembly is True


def test_applicability_reports_deterministic_payload(scoped_store):
    result = applicability_engine.check_technique_applicability(
        _technique(), _node()
    )
    assert result.instantiable is True
    assert result.requires_llm_assembly is False
    assert result.payload is not None
    assert result.payload["url"] == "https://app.example.com/item?id=1"


def test_fast_path_disabled_falls_back_to_llm(scoped_store, monkeypatch):
    monkeypatch.setattr(settings, "payload_deterministic_fast_path", False)
    det = payload_instantiation.try_deterministic_payload(
        _technique(), _node()
    )
    assert det.payload is None
    assert det.needs_llm is True
    assert "disabilitato" in det.reason

    result = applicability_engine.check_technique_applicability(
        _technique(), _node()
    )
    assert result.instantiable is None
    assert result.requires_llm_assembly is True


def test_out_of_scope_target_is_not_deterministic(scoped_store):
    technique = _technique()
    det = payload_instantiation.try_deterministic_payload(
        technique, _node(target="https://outside.invalid")
    )
    assert det.payload is None
    assert det.needs_llm is True
