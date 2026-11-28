// Funzioni pure del store centrale (testabili con bun test).

export const WS_TRIGGERS = new Set([
  "mass_analysis_progress",
  "operation_update",
  "hunt_list_update",
  "hunt_access_matrix_update",
  "hunt_test_batch_item_update",
  "chain_proposed",
  "chain_status",
  "pipeline_approval_required",
  "pipeline_step_approved",
  "pipeline_step_denied",
  "pipeline_done",
]);

export function wsTriggersRefresh(type: string): boolean {
  return WS_TRIGGERS.has(type);
}

export interface RawCountersInput {
  ops?: { operations?: any[] } | null;
  hunts?: { hunts?: any[] } | null;
  proposed?: { chains?: any[] } | null;
  executing?: { chains?: any[] } | null;
  approved?: { chains?: any[] } | null;
  batches?: { batches?: any[] } | null;
  pipelines?: { approvals?: any[] } | null;
  proposedOk?: boolean;
  error?: boolean;
}

export interface CountersLike {
  opsPending: number;
  huntsRunning: number;
  matrixPending: number;
  batchPending: number;
  chainsProposed: number;
  chainsActive: number;
  batchesActive: number;
  pipelinePending: number;
  approvals: number;
  error: boolean;
  chainsProposedOk: boolean;
  updatedAt: number;
}

export function approvalsTotalPure(c: {
  opsPending: number; matrixPending: number; batchPending: number;
  chainsProposed: number; pipelinePending: number;
}): number {
  return (c.opsPending || 0) + (c.matrixPending || 0) + (c.batchPending || 0) +
    (c.chainsProposed || 0) + (c.pipelinePending || 0);
}

export function computeCounters(input: RawCountersInput, prev: CountersLike, now = Date.now()): CountersLike {
  const o = input.ops ?? null;
  const h = input.hunts ?? null;
  const p = input.proposed ?? null;
  const e = input.executing ?? null;
  const a = input.approved ?? null;
  const b = input.batches ?? null;
  const pp = input.pipelines ?? null;

  const active = new Set<string>();
  if (e || a) [...(e?.chains || []), ...(a?.chains || [])].forEach((c: any) => active.add(String(c.id)));

  const opsPending = o ? (o.operations || []).filter((x: any) => x.status === "pending").length : prev.opsPending;
  const huntsRunning = h ? (h.hunts || []).filter((x: any) => x.status === "running").length : prev.huntsRunning;
  const matrixPending = h ? (h.hunts || []).filter((x: any) => !!x.pending_access_matrix).length : prev.matrixPending;
  const batchPending = h ? (h.hunts || []).filter((x: any) => !!x.pending_test_batch).length : prev.batchPending;
  const chainsProposed = p ? (p.chains || []).length : prev.chainsProposed;
  const chainsActive = e || a ? active.size : prev.chainsActive;
  const batchesActive = b
    ? (b.batches || []).filter((x: any) => x.aggregate_status === "executing" || x.aggregate_status === "approved").length
    : prev.batchesActive;
  const pipelinePending = pp ? (pp.approvals || []).length : prev.pipelinePending;

  const error = input.error !== undefined ? input.error : prev.error;

  const next = {
    opsPending, huntsRunning, matrixPending, batchPending, chainsProposed,
    chainsActive, batchesActive, pipelinePending,
    approvals: 0, error, chainsProposedOk: input.proposedOk ?? prev.chainsProposedOk,
    updatedAt: now,
  };
  next.approvals = approvalsTotalPure(next);
  return next;
}

export function shouldRefreshCountersOnWs(type: string): boolean {
  return wsTriggersRefresh(type);
}