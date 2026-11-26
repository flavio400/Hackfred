from __future__ import annotations

import unittest
import uuid
from unittest import mock

from app import hunt_agent, payload_instantiation, planner, replay_harness, technique_library, verdict
from app.events import reset_event_sink, set_event_sink
from app.llm_client import hunt_llm_call_counts
from app.models import (
    AnalysisSignal,
    ChainBudget,
    ChainStatus,
    HuntRun,
    CapabilityStatus,
    Technique,
    TechniquePostcondition,
    TechniquePayloadTemplate,
    TechniquePrecondition,
    TechniqueVerification,
    UploadedFile,
    VerificationType,
)
from app.tests._support import install_test_store

store = install_test_store()
from app.tools import offensive


def _make_test_technique(tech_id: str) -> Technique:
    return Technique(
        id=tech_id,
        name="E2E: sqli_error probe deterministico",
        precondition=TechniquePrecondition(
            capability_type="sqli_error",
            params_pattern={},
        ),
        postcondition=TechniquePostcondition(
            capability_type="rce",
            params_derivation={"vector": "sqli_error", "origin_target": "{target}"},
        ),
        payload_template=TechniquePayloadTemplate(
            method="GET",
            target_hint="{target}?id=1' OR '1'='1",
            description="probe error-based SQLi dal seed di analisi statica",
        ),
        verification=TechniqueVerification(
            type=VerificationType.BODY_CONTAINS,
            expected="SQL syntax error",
        ),
        confidence_baseline=5,
        notes="tecnica di test end-to-end PROMPT 4, verificatore deterministico",
    )


class EndToEndPipelineTest(unittest.TestCase):

    def setUp(self) -> None:
        global store
        store = install_test_store()
        self.run_id = uuid.uuid4().hex[:8]
        self.target = f"https://e2e-prompt4-{self.run_id}.example.com/item?id=1"

        self.technique = _make_test_technique(f"e2e_p4_sqli_error_probe_{self.run_id}")

        self.events: list[dict] = []
        self.event_token = set_event_sink(self.events.append)

        def _fake_instantiate_payload(technique, source_node, *args, **kwargs):
            self.assertIsNotNone(source_node)
            return {
                "method": "GET",
                "url": source_node.target,
                "headers": {"X-E2E-Prompt4": self.run_id},
                "body": "",
            }

        def _fake_send_crafted_request(*, method, url, headers, body):
            return {
                "ok": True,
                "status_code": 500,
                "body": "Warning: SQL syntax error in query near 'OR' at line 1",
                "headers": {"Content-Type": "text/html"},
            }

        self.patchers = [
            mock.patch.object(
                planner, "match_techniques", side_effect=lambda node: [self.technique]
            ),
            mock.patch.object(
                payload_instantiation,
                "instantiate_payload",
                side_effect=_fake_instantiate_payload,
            ),
            mock.patch.object(
                offensive, "send_crafted_request", side_effect=_fake_send_crafted_request
            ),
            mock.patch.object(
                replay_harness, "is_host_in_scope", side_effect=lambda host: True
            ),
        ]
        self._orig_get_technique = technique_library.get_technique

        def _fake_get_technique(tech_id):
            if tech_id == self.technique.id:
                return self.technique
            return self._orig_get_technique(tech_id)

        self.patchers.append(
            mock.patch.object(technique_library, "get_technique", side_effect=_fake_get_technique)
        )
        for p in self.patchers:
            p.start()
            self.addCleanup(p.stop)

        def _no_llm(*args, **kwargs):
            raise AssertionError(
                "chiamata LLM inattesa nella pipeline end-to-end PROMPT 4: "
                f"{args[:1]} - il percorso doveva essere 100% deterministico"
            )

        self._orig_hunt_chat = hunt_agent.llm_client_hunt.chat
        self._orig_verdict_chat = verdict.llm_client_verdict.chat
        hunt_agent.llm_client_hunt.chat = _no_llm
        verdict.llm_client_verdict.chat = _no_llm
        self.addCleanup(setattr, hunt_agent.llm_client_hunt, "chat", self._orig_hunt_chat)
        self.addCleanup(setattr, verdict.llm_client_verdict, "chat", self._orig_verdict_chat)


    def tearDown(self) -> None:
        reset_event_sink(self.event_token)
        for chain_id in list(getattr(self, "_chain_ids", [])):
            store.remove_from_chain_execution_queue(chain_id)

    def test_full_pipeline_no_llm(self) -> None:
        uf = UploadedFile(
            filename=f"e2e_dump_{self.run_id}.txt",
            path=f"/tmp/e2e_dump_{self.run_id}.txt",
            size=128,
            content_type="text/plain",
            kind="http_dump",
        )
        uf.analysis_summary = (
            "Dump HTTP analizzato: il parametro id del path /item restituisce "
            "un errore SQL quando riceve un apice (SQLi error-based)."
        )
        uf.analysis_signals = [
            AnalysisSignal(
                target=self.target,
                vector_type="sqli_error",
                endpoint="/item",
                param="id",
                evidence_ref="request#0",
                suggested_test="GET /item?id=1' OR '1'='1 e cerca l'errore SQL nel body",
            ).model_dump()
        ]
        store.add_file(uf)

        hunt = HuntRun(origin="file", origin_ref=uf.id, target=uf.filename)
        store.add_hunt(hunt)
        seeded = hunt_agent._seed_capability_nodes_from_signals(hunt, uf.analysis_signals)
        self.assertTrue(seeded, "il seed doveva creare almeno un CapabilityNode")
        seed_node = seeded[0]
        self.assertEqual(seed_node.capability_type.value, "sqli_error")
        self.assertEqual(seed_node.status, CapabilityStatus.OPEN)

        candidates = planner.find_chains(hunt.id)
        self.assertTrue(candidates, "il planner doveva trovare la chain dalla tecnica di test")
        chains = store.list_chains(hunt_id=hunt.id, status=ChainStatus.PROPOSED)
        self.assertTrue(chains, "la chain doveva essere persistita come PROPOSED")
        chain = chains[0]
        self._chain_ids = [chain.id]
        self.assertGreaterEqual(len(chain.edges), 1)
        self.assertEqual(chain.edges[0].technique_id, self.technique.id)

        budget = ChainBudget(max_requests=5, max_duration_seconds=60.0)
        approved = store.update_chain_status(chain.id, ChainStatus.APPROVED, budget=budget)
        self.assertIsNotNone(approved)
        self.assertEqual(approved.status, ChainStatus.APPROVED)
        store.enqueue_chain_for_execution(chain.id)

        chain = store.get_chain(chain.id)
        self.assertIsNotNone(chain)
        result = replay_harness.execute_chain(chain)
        self.assertTrue(result.completed, f"chain non completata: {result.stop_reason} {result.break_detail}")
        self.assertEqual(result.hop_count, len(chain.edges))
        self.assertIsNone(result.stop_reason)

        nodes = store.list_capability_nodes(hunt_id=hunt.id)
        confirmed = [n for n in nodes if n.status == CapabilityStatus.CONFIRMED]
        self.assertTrue(confirmed, "almeno un nodo doveva risultare CONFIRMED dopo il replay")
        self.assertEqual(confirmed[0].capability_type.value, "rce")
        self.assertIn("verdetto", confirmed[0].evidence.lower())

        entries = store.list_replay_log_for_chain(chain.id)
        self.assertTrue(entries, "almeno una ReplayLogEntry doveva essere scritta")
        self.assertTrue(entries[-1].response.get("ok"))

        final_chain = store.get_chain(chain.id)
        self.assertEqual(final_chain.status, ChainStatus.CONFIRMED)

        event_types = [e.get("type") for e in self.events]
        self.assertIn("verdict_by_deterministic_verifier", event_types)
        self.assertIn("node_confirmed", event_types)
        self.assertNotIn("hunt_test_batch_proposed_auto_coverage", event_types)
        for e in self.events:
            self.assertNotEqual(e.get("origin"), "auto_coverage")

        self.assertEqual(hunt_llm_call_counts(hunt.id), {})
        self.assertEqual(sum(hunt_llm_call_counts(hunt.id).values()), 0)


class PromptScPartsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.run_id = uuid.uuid4().hex[:8]

    def test_flag_default_user_agent(self) -> None:
        from app.config import settings
        import sys as _sys
        from pathlib import Path as _Path
        _rr = str(_Path(__file__).resolve().parent.parent.parent)
        if _rr not in _sys.path:
            _sys.path.insert(0, _rr)
        from mcp import default as recon

        cmd: list[str] = []
        recon._flag(cmd, "--user-agent", None)
        self.assertEqual(cmd, ["--user-agent", settings.default_user_agent])

        cmd = []
        recon._flag(cmd, "-ua", None)
        self.assertEqual(cmd, ["-ua", settings.default_user_agent])

        cmd = []
        recon._flag(cmd, "--user-agent", "ExplicitUA/1.0")
        self.assertEqual(cmd, ["--user-agent", "ExplicitUA/1.0"])

        cmd = []
        recon._flag(cmd, "-u", None)
        self.assertEqual(cmd, [])

        headers = recon._identity_headers([f"https://ua-{self.run_id}.example.test/"], None, None)
        self.assertTrue(any(h.lower().startswith("user-agent: ") for h in headers))
        self.assertFalse(any(h.lower().startswith("cookie:") for h in headers))

        merged = recon._merge_header(["User-Agent: Mine/1.0"], "User-Agent", settings.default_user_agent)
        self.assertEqual(merged, ["User-Agent: Mine/1.0"])

    def test_identity_resolution_and_redaction(self) -> None:
        ident = store.add_known_identity(
            name=f"sc-test-{self.run_id}",
            cookies={"sessionid": "SUPERSECRETVALUE1234567890"},
            domain=f"sc-{self.run_id}.example.com",
            default=True,
        )
        try:
            resolved = store.resolve_identity_for_target(
                f"https://sc-{self.run_id}.example.com/login"
            )
            self.assertIsNotNone(resolved)
            self.assertEqual(resolved["id"], ident["id"])

            resolved = store.resolve_identity_for_target(
                f"https://api.sc-{self.run_id}.example.com/x"
            )
            self.assertIsNotNone(resolved)

            self.assertIsNone(
                store.resolve_identity_for_target("https://notsc.example.com/")
            )
            self.assertIsNone(
                store.resolve_identity_for_target(
                    f"https://sc-{self.run_id}.example.com.evil.test/"
                )
            )

            store.remove_known_identity(ident["id"])
            ident_path = store.add_known_identity(
                name=f"sc-path-{self.run_id}",
                cookies={"sid": "X" * 20},
                domain=f"sc-{self.run_id}.example.com/app",
            )
            self.assertIsNone(
                store.resolve_identity_for_target(f"https://sc-{self.run_id}.example.com/other")
            )
            self.assertIsNotNone(
                store.resolve_identity_for_target(f"https://sc-{self.run_id}.example.com/app/area")
            )
            store.remove_known_identity(ident_path["id"])

            redacted = store.redact_identity(ident)
            self.assertNotIn("SUPERSECRETVALUE1234567890", str(redacted))
            self.assertIn("sessionid", str(redacted["cookie_names"]))

            hunt_id = f"sc_hunt_{self.run_id}"
            store.set_identity_injection_for_hunt(hunt_id, True)
            self.assertTrue(store.identity_injection_allowed_for_hunt(hunt_id))
            store.set_identity_injection_for_hunt(hunt_id, False)
            self.assertFalse(store.identity_injection_allowed_for_hunt(hunt_id))
            store.set_identity_injection_for_hunt(hunt_id, True)
            self.assertTrue(store.identity_injection_allowed_for_hunt(hunt_id))
        finally:
            store.remove_known_identity(ident["id"])

    def test_compact_for_model(self) -> None:
        try:
            from app.tools.http_analysis import compact_for_model
        except ImportError:
            from app.http_analysis import compact_for_model

        big_body = "A" * 50000
        requests = [
            {"method": "GET", "url": "https://x.test/static/app.css",
             "headers": {"Accept": "text/css"}, "body": "",
             "response": {"status_code": 200, "headers": {"Content-Type": "text/css"},
                          "headers_multi": [], "body": "body{color:red}"}},
            {"method": "GET", "url": "https://x.test/logo.png",
             "headers": {}, "body": "",
             "response": {"status_code": 304, "headers": {}, "headers_multi": [], "body": ""}},
            {"method": "GET", "url": "https://x.test/item?id=1' OR '1'='1",
             "headers": {"User-Agent": "UA"}, "body": "",
             "response": {"status_code": 500, "headers": {"Content-Type": "text/html"},
                          "headers_multi": [], "body": "Warning: SQL syntax error " + big_body}},
            {"method": "GET", "url": "https://x.test/page?utm_source=nl&id=7",
             "headers": {"Accept-Encoding": "gzip"}, "body": "",
             "response": {"status_code": 200, "headers": {"Content-Type": "text/html"},
                          "headers_multi": [], "body": big_body}},
        ]
        counters: dict = {}
        compacted = compact_for_model(requests, counters=counters)

        urls = [c["url"] for c in compacted]
        self.assertNotIn("https://x.test/static/app.css", urls)
        self.assertNotIn("https://x.test/logo.png", urls)
        self.assertEqual(len(compacted), 2)
        self.assertEqual(counters["dropped_static_asset"], 2)
        self.assertEqual(counters["kept"], 2)
        self.assertEqual(counters["kept_static_with_signals"], 0)

        sqli_entry = next(c for c in compacted if "item" in c["url"])
        self.assertTrue(any(s["type"] == "sqli_candidate" for s in sqli_entry["signals"]))
        self.assertIn("SQL syntax error", sqli_entry["response"]["body"])
        self.assertNotIn("[troncato", sqli_entry["response"]["body"])

        plain_entry = next(c for c in compacted if "page?" in c["url"])
        self.assertIn("[troncato, len 50000]", plain_entry["response"]["body"])
        self.assertEqual(counters["bodies_truncated"], 1)

        self.assertEqual([c["id"] for c in compacted], ["req_00002", "req_00003"])
        self.assertEqual([c["_orig_index"] for c in compacted], [2, 3])


if __name__ == "__main__":
    unittest.main()
