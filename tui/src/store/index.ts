import { useEffect, useState } from "react";
import { api, wsClient } from "../lib/api";
import { approvalsTotalPure, computeCounters, WS_TRIGGERS, shouldRefreshCountersOnWs, type RawCountersInput } from "./pure";

export interface StoreState {
  ops: any[];
  hunts: any[];
  chainsProposed: any[];
  chainsExecuting: any[];
  chainsApproved: any[];
  batches: any[];
  pipelineApprovals: any[];
  counters: {
    opsPending: number; huntsRunning: number; matrixPending: number; batchPending: number;
    chainsProposed: number; chainsActive: number; batchesActive: number; pipelinePending: number;
    approvals: number; error: boolean; chainsProposedOk: boolean; updatedAt: number;
  };
  loading: boolean;
  error: string | null;
  updatedAt: number;
}

const EMPTY_COUNTERS: StoreState["counters"] = {
  opsPending: 0, huntsRunning: 0, matrixPending: 0, batchPending: 0,
  chainsProposed: 0, chainsActive: 0, batchesActive: 0, pipelinePending: 0,
  approvals: 0, error: false, chainsProposedOk: true, updatedAt: 0,
};

let state: StoreState = {
  ops: [], hunts: [], chainsProposed: [], chainsExecuting: [], chainsApproved: [],
  batches: [], pipelineApprovals: [], counters: EMPTY_COUNTERS, loading: false,
  error: null, updatedAt: 0,
};

const subs = new Set<() => void>();
let timer: ReturnType<typeof setInterval> | null = null;
let offWs: (() => void) | null = null;
let debounce: ReturnType<typeof setTimeout> | null = null;
let inflight = false;

function emit() { subs.forEach((fn) => fn()); }

async function load() {
  if (inflight || !api.authenticated) return;
  inflight = true;
  state = { ...state, loading: true };
  emit();
  try {
    const [ops, hunts, prop, exe, app, bat, pipe] = await Promise.allSettled([
      api.get<{ operations?: any[] }>("/operations"),
      api.get<{ hunts?: any[] }>("/hunts"),
      api.get<{ chains?: any[] }>("/chains?status=proposed"),
      api.get<{ chains?: any[] }>("/chains?status=executing"),
      api.get<{ chains?: any[] }>("/chains?status=approved"),
      api.get<{ batches?: any[] }>("/batches"),
      api.get<{ approvals?: any[] }>("/pipeline-approvals"),
    ]);
    const ok = (r: PromiseSettledResult<any>) => r.status === "fulfilled" ? r.value : null;
    const o = ok(ops), h = ok(hunts), p = ok(prop), e = ok(exe), a = ok(app), b = ok(bat), pp = ok(pipe);
    const failed = [ops, hunts, exe, app, bat, pipe].some((r) => r.status === "rejected");

    const nextCounters = computeCounters({
      ops: o, hunts: h, proposed: p, executing: e, approved: a, batches: b,
      pipelines: pp, proposedOk: prop.status === "fulfilled", error: failed,
    }, state.counters);

    state = {
      ops: o?.operations || state.ops,
      hunts: h?.hunts || state.hunts,
      chainsProposed: p?.chains || state.chainsProposed,
      chainsExecuting: e?.chains || state.chainsExecuting,
      chainsApproved: a?.chains || state.chainsApproved,
      batches: b?.batches || state.batches,
      pipelineApprovals: pp?.approvals || state.pipelineApprovals,
      counters: nextCounters,
      loading: false,
      error: failed ? "alcune richieste fallite" : null,
      updatedAt: Date.now(),
    };
    emit();
  } catch (e: any) {
    state = { ...state, loading: false, error: e?.message || String(e) };
    emit();
  } finally {
    inflight = false;
  }
}

function start() {
  void load();
  timer = setInterval(() => void load(), 5000);
  offWs = wsClient.on((ev) => {
    if (!WS_TRIGGERS.has(ev.type) || debounce) return;
    debounce = setTimeout(() => { debounce = null; void load(); }, 400);
  });
}

function stop() {
  if (timer) clearInterval(timer);
  timer = null;
  offWs?.();
  offWs = null;
  if (debounce) clearTimeout(debounce);
  debounce = null;
}

export function refreshStore() { void load(); }

export function useStore<T>(selector: (s: StoreState) => T): T {
  const [val, setVal] = useState<T>(() => selector(state));
  useEffect(() => {
    const fn = () => setVal(selector(state));
    subs.add(fn);
    if (subs.size === 1) start();
    // sync in case state changed between render and effect
    setVal(selector(state));
    return () => {
      subs.delete(fn);
      if (subs.size === 0) stop();
    };
  }, [selector]);
  return val;
}

export function getStoreState(): StoreState { return state; }

// Test helpers
export function __resetStoreForTests() {
  state = {
    ops: [], hunts: [], chainsProposed: [], chainsExecuting: [], chainsApproved: [],
    batches: [], pipelineApprovals: [], counters: { ...EMPTY_COUNTERS }, loading: false,
    error: null, updatedAt: 0,
  };
}
