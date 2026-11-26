

from __future__ import annotations

import types
import unittest
import uuid
from unittest import mock

from app import hunt_agent
from app.config import settings
from app.events import reset_event_sink, set_event_sink
from app.models import (
    ChatMessage,
    HuntRun,
    HuntStatus,
    Operation,
    OperationStatus,
    UploadedFile,
)
from app.tests._support import install_test_store

store = install_test_store()
from app.tools.registry import TOOLS_BY_NAME


def _fake_tc(name: str, args: dict | None = None) -> types.SimpleNamespace:
    return types.SimpleNamespace(
        id=f"call_{uuid.uuid4().hex[:12]}",
        function=types.SimpleNamespace(name=name, arguments=args or {}),
    )


class _Sink:
    def __init__(self) -> None:
        self.events: list[dict] = []

    def __call__(self, event: dict) -> None:
        self.events.append(event)

    def of_type(self, type_: str) -> list[dict]:
        return [e for e in self.events if e.get("type") == type_]


class _HuntUploadedFile(UploadedFile):
    hunt_id: str = ""


class HuntOffensiveRoleTest(unittest.TestCase):
    def setUp(self) -> None:
        global store
        store = install_test_store()
        self._cleanup_hunt_ids: list[str] = []
        self._cleanup_file_ids: list[str] = []
        self._cleanup_op_ids: list[str] = []
        self.sink = _Sink()
        self._event_token = set_event_sink(self.sink)
        # I tool di ricognizione vivono ora nell'MCP di default.
        from app.mcp_loader import autoload_default
        autoload_default()

    def tearDown(self) -> None:
        reset_event_sink(self._event_token)
        for hunt_id in self._cleanup_hunt_ids:
            hunt_agent._LAST_PENDING_ANALYSIS_SIGNAL.pop(hunt_id, None)


    def _new_hunt(self) -> HuntRun:
        marker = uuid.uuid4().hex[:8]
        hunt = HuntRun(
            origin="url",
            origin_ref=f"https://target-{marker}.example.com",
            target=f"https://target-{marker}.example.com",
        )
        store.add_hunt(hunt)
        self._cleanup_hunt_ids.append(hunt.id)
        return hunt


    def test_1_schema_esposto_al_modello_di_hunt(self) -> None:
        schema = hunt_agent._hunt_tools_schema(hunt_agent._HUNT_TOOL_CATEGORIES)
        names = {s.get("function", {}).get("name") for s in schema}

        self.assertIn("parse_uploaded_file", names)
        self.assertIn("get_request_detail", names)
        self.assertIn("run_httpx_probe", names)
        self.assertIn("send_crafted_request", names)

        self.assertNotIn("analyze_http_dump", names)
        self.assertNotIn("analyze_js_library", names)
        self.assertNotIn("update_capability_node", names)
        self.assertNotIn("update_capability_node", TOOLS_BY_NAME)

        self.assertEqual(settings.llm_hunt_num_ctx, 24576)
        self.assertTrue(hunt_agent.HUNT_SYSTEM_PROMPT.startswith("Reasoning: low"))
        self.assertIn("ESECUTORE OFFENSIVO", hunt_agent.HUNT_SYSTEM_PROMPT)
        self.assertNotIn("update_capability_node", hunt_agent.HUNT_SYSTEM_PROMPT)


    def test_2_tool_offensivo_gated_con_audit(self) -> None:
        hunt = self._new_hunt()
        tc = _fake_tc("send_crafted_request", {"url": hunt.target, "method": "GET"})
        created_op_ids: list[str] = []

        def fake_dispatch(tool_name, args, tool_call_id=None):
            op = Operation(
                tool_name=tool_name,
                category="offensive",
                args=args,
                description="fake offensivo (test ruolo ridotto)",
                tool_call_id=tool_call_id,
            )
            store.add_operation(op)
            created_op_ids.append(op.id)
            return {"operation_id": op.id, "status": "pending"}

        with mock.patch.object(
            hunt_agent, "dispatch_tool_call", fake_dispatch
        ):
            result, waiting = hunt_agent._dispatch_single_tool_call(hunt, tc, tc.function.arguments)

        self._cleanup_op_ids.extend(created_op_ids)
        self.assertIsNone(result)
        self.assertTrue(waiting)
        self.assertEqual(hunt.status, HuntStatus.AWAITING_OPERATION)
        self.assertEqual(len(created_op_ids), 1)
        op = store.get_operation(created_op_ids[0])
        self.assertEqual(op.status, OperationStatus.PENDING)
        self.assertEqual(op.hunt_id, hunt.id)
        self.assertEqual(hunt.pending_operation_ids, [op.id])

        audit = self.sink.of_type("gated_tool_invoked_from_hunt")
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0]["hunt_id"], hunt.id)
        self.assertEqual(audit[0]["tool_name"], "send_crafted_request")
        self.assertEqual(audit[0]["tool_call_id"], tc.id)
        self.assertIn("ts", audit[0])


    def test_3_tool_analisi_sincrono_dal_loop(self) -> None:
        hunt = self._new_hunt()
        tc = _fake_tc("parse_uploaded_file", {"file_id": "file_x"})

        def fake_dispatch(tool_name, args, tool_call_id=None):
            self.assertEqual(tool_name, "parse_uploaded_file")
            return {"file_id": "file_x", "endpoints": 3, "requests": 12}

        with mock.patch.object(
            hunt_agent, "dispatch_tool_call", fake_dispatch
        ):
            result, waiting = hunt_agent._dispatch_single_tool_call(hunt, tc, tc.function.arguments)

        self.assertIsNotNone(result)
        self.assertFalse(waiting)
        self.assertEqual(result["endpoints"], 3)
        self.assertEqual(self.sink.of_type("gated_tool_invoked_from_hunt"), [])
        self.assertEqual(
            [o for o in store.list_operations() if o.hunt_id == hunt.id], []
        )
        self.assertEqual(store.list_capability_nodes(hunt_id=hunt.id), [])


    def test_4_testo_libero_non_produce_nodi(self) -> None:
        hunt = self._new_hunt()
        self.assertEqual(store.list_capability_nodes(hunt_id=hunt.id), [])

        store.add_hunt_message(
            hunt.id,
            ChatMessage(
                role="assistant",
                content=(
                    "Ho osservato un possibile IDOR su /api/orders/{id}: "
                    "cambiando id=42 in id=43 la risposta contiene dati di "
                    "un altro utente. Confidence 5, registro il nodo."
                ),
            ),
        )

        self.assertEqual(store.list_capability_nodes(hunt_id=hunt.id), [])
        self.assertNotIn("update_capability_node", TOOLS_BY_NAME)


    def test_5_gruppo_e_disarmato_solo_evento_informativo(self) -> None:
        hunt = self._new_hunt()

        self.assertFalse(hasattr(hunt_agent, "run_analysis_subagent"))
        self.assertFalse(hasattr(hunt_agent, "run_js_analysis_subagent"))

        for i in range(max(3, settings.hunt_pending_analysis_batch_size)):
            uf = _HuntUploadedFile(
                filename=f"dump_{i}.xml",
                path=f"/tmp/dump_{i}.xml",
                size=100,
                content_type="application/xml",
                kind="http_dump",
                hunt_id=hunt.id,
            )
            store.add_file(uf)
            hunt.attached_file_ids.append(uf.id)
            self._cleanup_file_ids.append(uf.id)

        hunt_agent._maybe_run_pending_capability_analysis(hunt)

        proposals = self.sink.of_type("hunt_pending_analysis_proposal")
        self.assertEqual(len(proposals), 1)
        self.assertEqual(proposals[0]["hunt_id"], hunt.id)
        self.assertEqual(len(proposals[0]["files"]), 3)
        self.assertEqual(
            [o for o in store.list_operations() if o.hunt_id == hunt.id], []
        )
        self.assertEqual(store.list_capability_nodes(hunt_id=hunt.id), [])
        for fid in self._cleanup_file_ids:
            self.assertEqual(store.get_file(fid).analysis_summary, "")

        history = store.hunt_history_as_openai(hunt.id)
        reminder = next(
            (
                m
                for m in history
                if m.get("role") == "user" and "non ancora analizzati" in m.get("content", "")
            ),
            None,
        )
        self.assertIsNotNone(reminder)
        self.assertNotIn("update_capability_node", reminder["content"])

        hunt_agent._maybe_run_pending_capability_analysis(hunt)
        self.assertEqual(len(self.sink.of_type("hunt_pending_analysis_proposal")), 1)


if __name__ == "__main__":
    unittest.main()
