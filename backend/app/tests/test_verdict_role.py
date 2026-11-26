from __future__ import annotations

import json
import types
import unittest
import uuid
from unittest import mock

from app import replay_harness, technique_library, verdict
from app.events import reset_event_sink, set_event_sink
from app.models import (
    CapabilityEdge,
    CapabilityNode,
    CapabilityStatus,
    CapabilityType,
    Chain,
    Technique,
    TechniquePostcondition,
    TechniquePrecondition,
    TechniqueVerification,
    VerificationType,
)
from app.tests._support import install_test_store

store = install_test_store()


_HOP_BODY = "uid=0(root) root:/root:/bin/sh\nroot:x:0:0:root:/root:/bin/sh"

_TECH_DETERMINISTIC_ID = "unit_test_verdict_body_contains"
_TECH_LLM_ID = "unit_test_verdict_llm"


def _make_technique(tech_id: str, verification: TechniqueVerification | None) -> Technique:
    return Technique(
        id=tech_id,
        name=f"Tecnica sintetica {tech_id}",
        precondition=TechniquePrecondition(
            capability_type=CapabilityType.SSRF,
            params_pattern={"url_param": "*"},
        ),
        postcondition=TechniquePostcondition(
            capability_type=CapabilityType.FILE_READ,
            params_derivation={"file": "/etc/passwd"},
        ),
        verification=verification,
    )


def _make_chain(hunt_id: str, tech_id: str) -> Chain:
    root = CapabilityNode(
        hunt_id=hunt_id,
        capability_type=CapabilityType.SSRF,
        target="http://unit.test/fetch",
        params={"url_param": "url"},
        source="auto",
    )
    target = CapabilityNode(
        hunt_id=hunt_id,
        capability_type=CapabilityType.FILE_READ,
        target="http://unit.test/fetch?url=file:///etc/passwd",
        params={"file": "/etc/passwd"},
        source="auto",
    )
    edge = CapabilityEdge(
        hunt_id=hunt_id,
        source_node_id=root.id,
        target_node_id=target.id,
        technique_id=tech_id,
    )
    return Chain(
        hunt_id=hunt_id,
        nodes=[root, target],
        edges=[edge],
        technique_ids=[tech_id],
        score=0.5,
    )


class _FakeVerdictClient:
    def __init__(self, contents: list[str] | None) -> None:
        self.contents = contents
        self.calls = 0

    def chat(self, messages, tools=None, tool_choice="auto", on_reasoning=None, **kwargs):  # noqa: ANN001
        if self.contents is None:
            raise AssertionError(
                "il client LLM del ruolo verdetto NON deve essere chiamato: "
                "la tecnica dichiara un verificatore deterministico"
            )
        content = self.contents[min(self.calls, len(self.contents) - 1)]
        self.calls += 1
        return types.SimpleNamespace(
            choices=[
                types.SimpleNamespace(
                    message=types.SimpleNamespace(content=content, tool_calls=None),
                    finish_reason="stop",
                )
            ]
        )


def _fake_request(technique, source_node, oob_placeholders=None):  # noqa: ANN001
    return {
        "method": "GET",
        "url": "http://unit.test/fetch?url=file:///etc/passwd",
        "headers": {},
        "body": "",
    }


def _fake_send(method, url, headers=None, body=None):  # noqa: ANN001
    return {"ok": True, "status_code": 200, "body": _HOP_BODY, "headers": {}}


class VerdictRoleTest(unittest.TestCase):
    def setUp(self) -> None:
        global store
        store = install_test_store()
        self.hunt_id = f"unit_verdict_{uuid.uuid4().hex[:10]}"
        self.events: list[dict] = []
        self.token = set_event_sink(self.events.append)

    def tearDown(self) -> None:
        reset_event_sink(self.token)
        for tech_id in (_TECH_DETERMINISTIC_ID, _TECH_LLM_ID):
            technique_library._TECHNIQUES.pop(tech_id, None)

    def _events_of(self, event_type: str) -> list[dict]:
        return [e for e in self.events if e.get("type") == event_type]

    def _run_chain(self, chain: Chain, fake_client: _FakeVerdictClient) -> object:
        with mock.patch.object(replay_harness, "is_host_in_scope", lambda host: True), \
             mock.patch.object(
                 replay_harness.payload_instantiation, "instantiate_payload", _fake_request
             ), \
             mock.patch.object(replay_harness.offensive, "send_crafted_request", _fake_send), \
             mock.patch.dict(verdict._MICRO_JUDGE_CLIENTS, {"verdetto": fake_client}):
            return replay_harness.execute_chain(chain)

    def test_deterministic_verifier_zero_llm(self) -> None:
        technique_library._TECHNIQUES[_TECH_DETERMINISTIC_ID] = _make_technique(
            _TECH_DETERMINISTIC_ID,
            TechniqueVerification(type=VerificationType.BODY_CONTAINS, expected="root:x:0:0"),
        )
        chain = _make_chain(self.hunt_id, _TECH_DETERMINISTIC_ID)
        result = self._run_chain(chain, _FakeVerdictClient(contents=None))

        self.assertTrue(result.completed)
        self.assertEqual(len(result.entries), 1)
        self.assertEqual(
            result.entries[0].verification_outcome.value, "success"
        )

        det_events = self._events_of("verdict_by_deterministic_verifier")
        self.assertEqual(len(det_events), 1)
        self.assertTrue(det_events[0]["passed"])
        self.assertEqual(det_events[0]["verification_type"], "body_contains")

        self.assertEqual(self._events_of("llm_call_start"), [])
        self.assertEqual(self._events_of("llm_call_end"), [])

        confirmed = self._events_of("node_confirmed")
        self.assertEqual(len(confirmed), 1)
        self.assertEqual(confirmed[0]["verifier"], "deterministic")
        self.assertEqual(confirmed[0]["node_id"], chain.nodes[1].id)

        stored = store.get_capability_node(chain.nodes[1].id)
        self.assertIsNotNone(stored)
        self.assertEqual(stored.status, CapabilityStatus.CONFIRMED)
        self.assertIn("root:x:0:0", stored.evidence)

    def test_llm_verdict_non_verbatim_quote_is_rejected(self) -> None:
        technique_library._TECHNIQUES[_TECH_LLM_ID] = _make_technique(_TECH_LLM_ID, None)
        chain = _make_chain(self.hunt_id, _TECH_LLM_ID)

        invented_quote = "il file /etc/passwd e' stato letto (parafrasi del modello)"
        fake = _FakeVerdictClient(
            contents=[
                json.dumps(
                    {
                        "verdict": "confirmed",
                        "evidence_quote": invented_quote,
                        "ground_truth_note": "la risposta contiene /etc/passwd",
                    }
                )
            ]
        )
        result = self._run_chain(chain, fake)

        self.assertEqual(fake.calls, 1)

        rejected = self._events_of("evidence_quote_rejected")
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0]["evidence_quote"], invented_quote)
        discarded = self._events_of("node_discarded")
        self.assertEqual(len(discarded), 1)
        self.assertEqual(self._events_of("node_confirmed"), [])

        self.assertFalse(result.completed)
        self.assertEqual(result.stop_reason, "verification_failed")
        self.assertEqual(result.entries[0].verification_outcome.value, "failure")
        stored = store.get_capability_node(chain.nodes[1].id)
        self.assertTrue(stored is None or stored.status != CapabilityStatus.CONFIRMED)

    def test_llm_verdict_verbatim_quote_confirms(self) -> None:
        technique_library._TECHNIQUES[_TECH_LLM_ID] = _make_technique(_TECH_LLM_ID, None)
        chain = _make_chain(self.hunt_id, _TECH_LLM_ID)

        verbatim_quote = "root:x:0:0:root:/root:/bin/sh"
        fake = _FakeVerdictClient(
            contents=[
                json.dumps(
                    {
                        "verdict": "confirmed",
                        "evidence_quote": verbatim_quote,
                        "ground_truth_note": "la risposta contiene la riga di /etc/passwd",
                    }
                )
            ]
        )
        result = self._run_chain(chain, fake)

        self.assertEqual(fake.calls, 1)
        self.assertEqual(self._events_of("evidence_quote_rejected"), [])
        confirmed = self._events_of("node_confirmed")
        self.assertEqual(len(confirmed), 1)
        self.assertEqual(confirmed[0]["verifier"], "llm")
        self.assertEqual(confirmed[0]["evidence_quote"], verbatim_quote)

        self.assertTrue(result.completed)
        stored = store.get_capability_node(chain.nodes[1].id)
        self.assertIsNotNone(stored)
        self.assertEqual(stored.status, CapabilityStatus.CONFIRMED)

    def test_llm_verdict_uninterpretable_output_fails_closed(self) -> None:
        technique_library._TECHNIQUES[_TECH_LLM_ID] = _make_technique(_TECH_LLM_ID, None)
        chain = _make_chain(self.hunt_id, _TECH_LLM_ID)

        fake = _FakeVerdictClient(
            contents=[
                "questo non è un JSON",
                json.dumps({"verdict": "forse", "evidence_quote": "", "ground_truth_note": ""}),
            ]
        )
        result = self._run_chain(chain, fake)

        self.assertFalse(result.completed)
        self.assertEqual(result.stop_reason, "verification_failed")
        self.assertEqual(self._events_of("node_confirmed"), [])
        discarded = self._events_of("node_discarded")
        self.assertEqual(len(discarded), 1)
        self.assertEqual(discarded[0]["verifier"], "llm")

    def test_store_guards_block_status_writes_outside_verdict_path(self) -> None:
        node = CapabilityNode(
            hunt_id=self.hunt_id,
            capability_type=CapabilityType.FILE_READ,
            target="http://unit.test/secret",
        )
        inserted = store.add_capability_node(node)
        self.assertEqual(inserted.status, CapabilityStatus.OPEN)

        with self.assertRaises(ValueError):
            store.update_capability_node(node.id, status=CapabilityStatus.CONFIRMED)
        with self.assertRaises(ValueError):
            store.update_capability_node(node.id, status=CapabilityStatus.DEAD_END)
        updated = store.update_capability_node(node.id, status=CapabilityStatus.TESTING)
        self.assertEqual(updated.status, CapabilityStatus.TESTING)

        terminal = CapabilityNode(
            hunt_id=self.hunt_id,
            capability_type=CapabilityType.FILE_READ,
            target="http://unit.test/other",
            status=CapabilityStatus.CONFIRMED,
        )
        with self.assertRaises(ValueError):
            store.add_capability_node(terminal)

        verdict_node = store.apply_verdict_node_status(
            store.get_capability_node(node.id).model_copy(deep=True),
            CapabilityStatus.CONFIRMED,
            "[test] evidenza del verdetto",
        )
        self.assertEqual(verdict_node.status, CapabilityStatus.CONFIRMED)
        self.assertIn("[test] evidenza del verdetto", verdict_node.evidence)
        with self.assertRaises(ValueError):
            store.apply_verdict_node_status(
                store.get_capability_node(node.id).model_copy(deep=True),
                CapabilityStatus.OPEN,
            )

        overridden = store.override_capability_node_status_operator(
            node.id, CapabilityStatus.DEAD_END, reason="[test] override operatore"
        )
        self.assertIsNotNone(overridden)
        self.assertEqual(overridden.status, CapabilityStatus.DEAD_END)


if __name__ == "__main__":
    unittest.main()
