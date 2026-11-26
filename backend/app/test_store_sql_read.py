
from __future__ import annotations

import os
import tempfile
import unittest
import uuid

os.environ.setdefault(
    "DB_PATH",
    os.path.join(tempfile.mkdtemp(prefix="hf_store_sql_"), "assistant.db"),
)

from app.models import (  # noqa: E402
    CapabilityNode,
    CapabilityStatus,
    CapabilityType,
    Chain,
    ChatMessage,
    HuntRun,
    Operation,
    OperationStatus,
    ReplayLogEntry,
    ScopeTarget,
    SiteAsset,
)
from app.tests._support import install_test_store  # noqa: E402

store = install_test_store()


class StoreSqlReadTest(unittest.TestCase):
    def setUp(self) -> None:
        self.run_id = uuid.uuid4().hex[:10]
        self.hunt = store.add_hunt(
            HuntRun(
                origin="url",
                origin_ref=f"http://sql-read-{self.run_id}.test/",
                target=f"http://sql-read-{self.run_id}.test/",
            )
        )
        self.hunt_id = self.hunt.id

    def _node(
        self,
        *,
        cap_type: CapabilityType,
        observed_at: float,
        status: CapabilityStatus = CapabilityStatus.OPEN,
    ) -> CapabilityNode:
        return CapabilityNode(
            hunt_id=self.hunt_id,
            capability_type=cap_type,
            target=f"http://sql-read-{self.run_id}.test/{uuid.uuid4().hex[:10]}",
            params={"p": "v"},
            evidence="e",
            confidence=3,
            source="manual",
            observed_at=observed_at,
            status=status,
        )

    @staticmethod
    def _put(obj) -> None:
        if isinstance(obj, CapabilityNode):
            store.add_capability_node(obj)
        elif isinstance(obj, Chain):
            store.add_chain(obj)
        elif isinstance(obj, Operation):
            store.add_operation(obj)
        elif isinstance(obj, ReplayLogEntry):
            store.append_replay_log_entry(obj)
        elif isinstance(obj, ScopeTarget):
            store.add_scope_target(obj)
        else:
            raise TypeError(f"_put: tipo non gestito {type(obj).__name__}")

    def test_capability_nodes_filters_are_sql_and_order_is_stable(self) -> None:
        t = 1_700_000_000.0
        a = self._node(cap_type=CapabilityType.SSRF, observed_at=t)
        b = self._node(cap_type=CapabilityType.FILE_READ, observed_at=t)
        c = self._node(
            cap_type=CapabilityType.SSRF,
            observed_at=t,
            status=CapabilityStatus.TESTING,
        )
        d = self._node(cap_type=CapabilityType.SSRF, observed_at=t + 10)
        for node in (a, b, c, d):
            self._put(node)

        got = [n.id for n in store.list_capability_nodes(hunt_id=self.hunt_id)]
        self.assertEqual(got, [d.id, a.id, b.id, c.id])

        got = [
            n.id
            for n in store.list_capability_nodes(
                hunt_id=self.hunt_id, capability_type=CapabilityType.SSRF
            )
        ]
        self.assertEqual(got, [d.id, a.id, c.id])

        got = [
            n.id
            for n in store.list_capability_nodes(
                hunt_id=self.hunt_id, status=CapabilityStatus.TESTING
            )
        ]
        self.assertEqual(got, [c.id])

        self.assertEqual(
            store.list_capability_nodes(
                hunt_id=self.hunt_id,
                capability_type=CapabilityType.RCE,
                status=CapabilityStatus.CONFIRMED,
            ),
            [],
        )
        self.assertEqual(store.list_capability_nodes(hunt_id="hunt_inesistente"), [])

    def test_chains_order_and_signature_lookup(self) -> None:
        t = 2.0
        root = self._node(cap_type=CapabilityType.SSRF, observed_at=t)

        def chain(tech: str, score: float) -> Chain:
            return Chain(
                hunt_id=self.hunt_id,
                nodes=[root],
                edges=[],
                technique_ids=[tech],
                score=score,
                created_at=t,
            )

        low = chain("tech_low", 1.0)
        high = chain("tech_high", 9.0)
        tie1 = chain("tech_tie1", 5.0)
        tie2 = chain("tech_tie2", 5.0)
        for item in (low, high, tie1, tie2):
            self._put(item)

        got = [c.id for c in store.list_chains(hunt_id=self.hunt_id)]
        self.assertEqual(got, [high.id, tie1.id, tie2.id, low.id])

        found = store.find_chain_by_signature(self.hunt_id, root.id, ["tech_high"])
        self.assertIsNotNone(found)
        self.assertEqual(found.id, high.id)
        self.assertIsNone(
            store.find_chain_by_signature(self.hunt_id, root.id, ["nope"])
        )

    def test_operations_and_history_ordering(self) -> None:
        t = 3.0
        ops = [
            Operation(
                tool_name=f"t{i}",
                category="recon",
                args={},
                description="d",
                created_at=t + i,
            )
            for i in range(3)
        ]
        ops[1].status = OperationStatus.PENDING
        ops[0].status = OperationStatus.DONE
        ops[2].status = OperationStatus.DONE
        for op in ops:
            self._put(op)

        own_ids = {op.id for op in ops}
        self.assertEqual(
            [o.id for o in store.list_operations() if o.id in own_ids],
            [ops[2].id, ops[1].id, ops[0].id],
        )
        self.assertEqual(
            [o.id for o in store.pending_operations() if o.id in own_ids],
            [ops[1].id],
        )

        store.add_message(ChatMessage(role="user", content="uno"))
        store.add_message(ChatMessage(role="assistant", content="due"))
        self.assertEqual(
            [m["content"] for m in store.history_as_openai()][-2:],
            ["uno", "due"],
        )
        self.assertEqual([m.content for m in store.list_messages()][-2:], ["uno", "due"])

    def test_sitemap_and_replay_log_accessors(self) -> None:
        key = f"host-{self.run_id}.test|80|/"
        asset = store.upsert_sitemap_asset(
            host=f"host-{self.run_id}.test", path="/", port=80
        )
        self.assertEqual(store.get_sitemap_asset(key).id, asset.id)
        self.assertIn(asset.id, [a.id for a in store.iter_sitemap_assets()])
        self.assertIsNone(store.get_sitemap_asset("chiave-inesistente"))

        t = 4.0
        chain = Chain(
            hunt_id=self.hunt_id,
            nodes=[self._node(cap_type=CapabilityType.SSRF, observed_at=t)],
            edges=[],
            technique_ids=["replay"],
            score=1.0,
            created_at=t,
        )
        self._put(chain)
        e2 = ReplayLogEntry(chain_id=chain.id, hop_index=1, timestamp=t + 2)
        e1 = ReplayLogEntry(chain_id=chain.id, hop_index=0, timestamp=t + 5)
        e0 = ReplayLogEntry(chain_id=chain.id, hop_index=0, timestamp=t + 1)
        for entry in (e2, e1, e0):
            self._put(entry)
        self.assertEqual(
            [e.id for e in store.list_replay_log_for_chain(chain.id)],
            [e0.id, e1.id, e2.id],
        )

    def test_scope_and_known_identities_order(self) -> None:
        t = 5.0
        scopes = [
            ScopeTarget(pattern=f"https://s{i}-{self.run_id}.test", created_at=t + i)
            for i in range(3)
        ]
        for scope in reversed(scopes):
            self._put(scope)
        own_ids = {s.id for s in scopes}
        listed = [s.id for s in store.list_scope_targets() if s.id in own_ids]
        self.assertEqual(listed, [s.id for s in scopes])

        a = store.add_known_identity(name=f"zeta-{self.run_id}")
        b = store.add_known_identity(name=f"alpha-{self.run_id}")
        names = [i["name"] for i in store.list_known_identities()]
        self.assertLess(names.index(b["name"]), names.index(a["name"]))
        try:
            self.assertEqual(
                store.get_known_identity_by_name(f"  ALPHA-{self.run_id}  ")["id"],
                b["id"],
            )
        finally:
            store.remove_known_identity(a["id"])
            store.remove_known_identity(b["id"])


if __name__ == "__main__":
    unittest.main()
