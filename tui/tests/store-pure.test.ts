import { describe, expect, test } from "bun:test";
import { computeCounters, wsTriggersRefresh, approvalsTotalPure } from "../src/store/pure";

describe("wsTriggersRefresh", () => {
  test("trigger noti", () => {
    expect(wsTriggersRefresh("chain_proposed")).toBe(true);
    expect(wsTriggersRefresh("foo")).toBe(false);
  });
});

describe("computeCounters", () => {
  test("calcola da fetch", () => {
    const prev = { opsPending: 0, huntsRunning: 0, matrixPending: 0, batchPending: 0, chainsProposed: 0, chainsActive: 0, batchesActive: 0, pipelinePending: 0, approvals: 0, error: false, chainsProposedOk: true, updatedAt: 0 };
    const next = computeCounters({
      ops: { operations: [{ status: "pending" }, { status: "done" }] },
      hunts: { hunts: [{ status: "running", pending_access_matrix: true, pending_test_batch: true }] },
      proposed: { chains: [1, 2] },
      executing: { chains: [{ id: 1 }] },
      approved: { chains: [{ id: 2 }] },
      batches: { batches: [{ aggregate_status: "executing" }] },
      pipelines: { approvals: [1] },
      proposedOk: true,
    }, prev, 1000);
    expect(next.opsPending).toBe(1);
    expect(next.huntsRunning).toBe(1);
    expect(next.matrixPending).toBe(1);
    expect(next.batchPending).toBe(1);
    expect(next.chainsProposed).toBe(2);
    expect(next.chainsActive).toBe(2);
    expect(next.batchesActive).toBe(1);
    expect(next.pipelinePending).toBe(1);
    expect(next.approvals).toBe(1 + 1 + 1 + 2 + 1);
    expect(next.updatedAt).toBe(1000);
  });
  test("fallback prev su null", () => {
    const prev = { opsPending: 5, huntsRunning: 0, matrixPending: 0, batchPending: 0, chainsProposed: 0, chainsActive: 0, batchesActive: 0, pipelinePending: 0, approvals: 5, error: false, chainsProposedOk: true, updatedAt: 1 };
    const next = computeCounters({}, prev, 2);
    expect(next.opsPending).toBe(5);
  });
});

describe("approvalsTotalPure", () => {
  test("somma", () => {
    expect(approvalsTotalPure({ opsPending: 2, matrixPending: 1, batchPending: 0, chainsProposed: 3, pipelinePending: 1 })).toBe(7);
  });
});