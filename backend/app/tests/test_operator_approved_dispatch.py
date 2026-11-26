
from __future__ import annotations

import threading
import unittest
import uuid

from app import authorization, hunt_agent
from app.hunt_context import reset_current_hunt_id, set_current_hunt_id
from app.models import (
    HuntRun,
    HuntStatus,
    ScopeTarget,
    TestBatchCandidate,
    TestBatchCandidateStatus,
)
from app.tests._support import install_test_store

store = install_test_store()


def _new_hunt() -> HuntRun:
    marker = uuid.uuid4().hex[:8]
    hunt = HuntRun(
        origin="url",
        origin_ref=f"https://target-{marker}.example.com",
        target=f"https://target-{marker}.example.com",
        status=HuntStatus.AWAITING_BATCH_APPROVAL,
    )
    store.add_hunt(hunt)
    store.add_scope_target(ScopeTarget(pattern=f"target-{marker}.example.com"))
    return hunt


def _dispatch(url: str, *, hunt_id: str | None, approved: bool) -> tuple[dict, str]:
    tc_id = f"tc_{uuid.uuid4().hex[:12]}"
    hunt_token = set_current_hunt_id(hunt_id) if hunt_id else None
    approved_token = (
        authorization.mark_operator_approved_dispatch() if approved else None
    )
    try:
        result = authorization.dispatch_tool_call(
            "send_crafted_request",
            {"url": url, "method": "GET"},
            tool_call_id=tc_id,
        )
    finally:
        if approved_token is not None:
            authorization.reset_operator_approved_dispatch(approved_token)
        if hunt_token is not None:
            reset_current_hunt_id(hunt_token)
    return result, tc_id


class OperatorApprovedDispatchTest(unittest.TestCase):
    def setUp(self) -> None:
        global store
        store = install_test_store()
        authorization.store = store
        hunt_agent.store = store
        store.current_turn_intent = "analysis_only"
        self.hunt = _new_hunt()

    def _url(self) -> str:
        return f"{self.hunt.target}/login"

    def test_approved_dispatch_bypasses_analysis_only(self) -> None:
        result, tc_id = _dispatch(self._url(), hunt_id=self.hunt.id, approved=True)

        self.assertNotEqual(result.get("status"), "blocked_analysis_only")
        op = store.find_operation_by_tool_call_id(tc_id)
        self.assertIsNotNone(op)
        self.assertEqual(op.hunt_id, self.hunt.id)

    def test_unapproved_hunt_dispatch_still_blocked(self) -> None:
        result, tc_id = _dispatch(self._url(), hunt_id=self.hunt.id, approved=False)
        self.assertEqual(result.get("status"), "blocked_not_allowed_in_hunt")
        self.assertIsNone(store.find_operation_by_tool_call_id(tc_id))

    def test_unapproved_chat_dispatch_still_analysis_only(self) -> None:
        result, tc_id = _dispatch(self._url(), hunt_id=None, approved=False)
        self.assertEqual(result.get("status"), "blocked_analysis_only")
        self.assertIsNone(store.find_operation_by_tool_call_id(tc_id))

    def test_approved_dispatch_still_enforces_scope(self) -> None:
        result, tc_id = _dispatch(
            "https://out-of-scope.invalid/login",
            hunt_id=self.hunt.id,
            approved=True,
        )
        self.assertEqual(result.get("status"), "blocked_out_of_scope")
        self.assertIsNone(store.find_operation_by_tool_call_id(tc_id))

    def test_approve_candidate_from_fresh_thread_creates_operation(self) -> None:
        cand = TestBatchCandidate(
            hunt_id=self.hunt.id,
            target=self.hunt.target,
            tool_name="send_crafted_request",
            args={"url": self.hunt.target, "method": "GET"},
            rationale="regressione blocked_analysis_only",
        )
        store.add_test_batch_candidate(cand)
        self.hunt.pending_test_batch = {
            "tool_call_id": "tc_batch_regression",
            "candidate_ids": [cand.id],
            "rejected": [],
        }
        store.update_hunt(self.hunt)

        outcome: dict = {}

        def _worker() -> None:
            outcome["intent_seen"] = store.current_turn_intent
            fresh, _segment = hunt_agent.approve_test_batch_candidate(
                self.hunt.id, cand.id
            )
            outcome["candidate"] = fresh

        thread = threading.Thread(target=_worker)
        thread.start()
        thread.join(timeout=30)

        self.assertFalse(thread.is_alive())
        self.assertEqual(outcome["intent_seen"], "analysis_only")
        fresh = outcome["candidate"]
        self.assertEqual(fresh.status, TestBatchCandidateStatus.APPROVED)
        self.assertIsNotNone(fresh.operation_id)
        op = store.get_operation(fresh.operation_id or "")
        self.assertIsNotNone(op)
        self.assertEqual(op.hunt_id, self.hunt.id)

    def test_turn_intent_is_isolated_between_threads(self) -> None:
        store.current_turn_intent = "active_allowed"
        seen: dict = {}

        def _worker() -> None:
            seen["before"] = store.current_turn_intent
            store.current_turn_intent = "analysis_only"
            seen["after"] = store.current_turn_intent

        thread = threading.Thread(target=_worker)
        thread.start()
        thread.join(timeout=30)

        self.assertEqual(seen["before"], "analysis_only")
        self.assertEqual(seen["after"], "analysis_only")
        self.assertEqual(store.current_turn_intent, "active_allowed")


if __name__ == "__main__":
    unittest.main()
