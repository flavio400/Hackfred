from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from app import technique_curation as tc  # noqa: E402
from app.models import (  # noqa: E402
    TechniqueDraft,
    TechniqueDraftSource,
)




def test_system_prompt_contiene_contratto_esplicito_per_ogni_type():
    prompt = tc._CURATION_SYSTEM_PROMPT

    assert "status_code" in prompt
    assert '"200,201,204"' in prompt or '"200"' in prompt
    assert "il server deve rispondere con un codice di successo" in prompt

    assert "sottostringa BREVE e LETTERALE" in prompt
    assert "mai una descrizione" in prompt

    assert "header_present" in prompt and "header_absent" in prompt
    assert "UN SOLO header per voce" in prompt
    assert "mai due header nello stesso campo" in prompt or "mai due header" in prompt

    assert "body_regex" in prompt
    assert "deve compilare" in prompt or "VALIDA (deve compilare" in prompt

    assert "non negoziabile" in prompt.lower() or "Vincoli non negoziabili" in prompt




def _make_orphan_draft() -> TechniqueDraft:
    source = TechniqueDraftSource(
        kind="orphan_node",
        capability_node_id="cap_test0001",
        hunt_id="hunt_test0001",
        capability_type="info_disclosure",
        params={"param": "debug"},
    )
    return TechniqueDraft(source=source)


def _technique_payload(verification_type: str, expected: str) -> dict:
    return {
        "id": "info_disclosure_debug_test_draft",
        "name": "Draft di test",
        "precondition": {"capability_type": "info_disclosure", "params_pattern": {}},
        "postcondition": {"capability_type": "info_disclosure", "params_derivation": {}},
        "payload_template": {
            "description": "Richiede l'endpoint di debug",
            "method": "GET",
            "target_hint": "{target}",
            "notes": "",
        },
        "verification": {"type": verification_type, "expected": expected},
        "confidence_baseline": 2,
        "notes": "bozza di test",
    }


def test_generate_yaml_draft_scarta_expected_fuori_formato_status_code(caplog, monkeypatch):
    import logging

    caplog.set_level(logging.WARNING, logger="app.technique_curation")

    draft = _make_orphan_draft()
    bad_payload = _technique_payload("status_code", "il server deve rispondere con successo")

    def fake_chat(messages):
        class _R:
            class _C:
                class _M:
                    content = json.dumps(bad_payload)
                message = _M()
            choices = [_C()]
        return _R()

    monkeypatch.setattr(tc.llm_client_curation, "chat", fake_chat)
    monkeypatch.setattr(tc, "get_technique", lambda technique_id: None)

    result = tc._generate_yaml_draft(draft, seen_ids=set())

    assert result is None, "una bozza con status_code.expected non numerico deve essere scartata"
    warning_text = "\n".join(r.message for r in caplog.records)
    assert "formato non" in warning_text
    assert draft.id in warning_text


def test_generate_yaml_draft_scarta_expected_fuori_formato_header_present_con_and(caplog, monkeypatch):
    import logging

    caplog.set_level(logging.WARNING, logger="app.technique_curation")

    draft = _make_orphan_draft()
    bad_payload = _technique_payload(
        "header_present", "X-Frame-Options e Access-Control-Allow-Origin devono essere entrambi assenti"
    )

    def fake_chat(messages):
        class _R:
            class _C:
                class _M:
                    content = json.dumps(bad_payload)
                message = _M()
            choices = [_C()]
        return _R()

    monkeypatch.setattr(tc.llm_client_curation, "chat", fake_chat)
    monkeypatch.setattr(tc, "get_technique", lambda technique_id: None)

    result = tc._generate_yaml_draft(draft, seen_ids=set())

    assert result is None


def test_generate_yaml_draft_scarta_expected_fuori_formato_body_regex_non_compilabile(caplog, monkeypatch):
    import logging

    caplog.set_level(logging.WARNING, logger="app.technique_curation")

    draft = _make_orphan_draft()
    bad_payload = _technique_payload("body_regex", "sql syntax [")

    def fake_chat(messages):
        class _R:
            class _C:
                class _M:
                    content = json.dumps(bad_payload)
                message = _M()
            choices = [_C()]
        return _R()

    monkeypatch.setattr(tc.llm_client_curation, "chat", fake_chat)
    monkeypatch.setattr(tc, "get_technique", lambda technique_id: None)

    result = tc._generate_yaml_draft(draft, seen_ids=set())

    assert result is None


def test_generate_yaml_draft_accetta_expected_in_formato_valido(monkeypatch):
    draft = _make_orphan_draft()
    good_payload = _technique_payload("status_code", "200,201")

    def fake_chat(messages):
        class _R:
            class _C:
                class _M:
                    content = json.dumps(good_payload)
                message = _M()
            choices = [_C()]
        return _R()

    monkeypatch.setattr(tc.llm_client_curation, "chat", fake_chat)
    monkeypatch.setattr(tc, "get_technique", lambda technique_id: None)

    result = tc._generate_yaml_draft(draft, seen_ids=set())

    assert result is not None, "una bozza con expected in formato valido deve essere accettata"
    assert "status_code" in result
    assert "200,201" in result


def test_generate_yaml_draft_body_contains_sospetto_viene_scartato(monkeypatch):
    draft = _make_orphan_draft()
    suspicious_payload = _technique_payload(
        "body_contains",
        "il body deve rivelare    la versione del server nell'header di risposta HTTP",
    )

    def fake_chat(messages):
        class _R:
            class _C:
                class _M:
                    content = json.dumps(suspicious_payload)
                message = _M()
            choices = [_C()]
        return _R()

    monkeypatch.setattr(tc.llm_client_curation, "chat", fake_chat)
    monkeypatch.setattr(tc, "get_technique", lambda technique_id: None)

    result = tc._generate_yaml_draft(draft, seen_ids=set())

    assert result is None, "body_contains in prosa libera deve essere scartato dal validator di formato"
