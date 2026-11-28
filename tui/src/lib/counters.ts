import { useEffect, useState } from "react";
import { api, wsClient } from "./api";
import { approvalsTotal } from "../ui/pure";

export interface Counters {
  opsPending: number; // operazioni in attesa di approvazione
  huntsRunning: number; // hunt in corso
  matrixPending: number; // hunt con access-matrix pendente
  batchPending: number; // hunt con test-batch pendente
  chainsProposed: number; // chain proposte
  chainsActive: number; // chain in esecuzione/approvate
  batchesActive: number; // batch in esecuzione/approvati
  pipelinePending: number; // pipeline in attesa di approvazione
  approvals: number; // somma di ciò che attende un umano
  error: boolean; // almeno una richiesta è fallita (valori precedenti mantenuti)
  chainsProposedOk: boolean; // l'endpoint /chains?status=proposed risponde
  updatedAt: number;
}

const EMPTY: Counters = {
  opsPending: 0, huntsRunning: 0, matrixPending: 0, batchPending: 0,
  chainsProposed: 0, chainsActive: 0, batchesActive: 0, pipelinePending: 0,
  approvals: 0, error: false, chainsProposedOk: true, updatedAt: 0,
};

let state: Counters = EMPTY;
const subs = new Set<() => void>();
let timer: ReturnType<typeof setInterval> | null = null;
let offWs: (() => void) | null = null;
let debounce: ReturnType<typeof setTimeout> | null = null;
let inflight = false;

const WS_TRIGGERS = new Set([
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

function ok<T>(r: PromiseSettledResult<T>): T | null {
  return r.status === "fulfilled" ? r.value : null;
}

async function load() {
  if (inflight || !api.authenticated) return;
  inflight = true;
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
    const o = ok(ops), h = ok(hunts), p = ok(prop), e = ok(exe), a = ok(app), b = ok(bat), pp = ok(pipe);
    const prev = state;
    const active = new Set<string>();
    if (e || a) [...(e?.chains || []), ...(a?.chains || [])].forEach((c) => active.add(String(c.id)));
    const next: Counters = {
      opsPending: o ? (o.operations || []).filter((x) => x.status === "pending").length : prev.opsPending,
      huntsRunning: h ? (h.hunts || []).filter((x) => x.status === "running").length : prev.huntsRunning,
      matrixPending: h ? (h.hunts || []).filter((x) => !!x.pending_access_matrix).length : prev.matrixPending,
      batchPending: h ? (h.hunts || []).filter((x) => !!x.pending_test_batch).length : prev.batchPending,
      chainsProposed: p ? (p.chains || []).length : prev.chainsProposed,
      chainsActive: e || a ? active.size : prev.chainsActive,
      batchesActive: b
        ? (b.batches || []).filter((x) => x.aggregate_status === "executing" || x.aggregate_status === "approved").length
        : prev.batchesActive,
      pipelinePending: pp ? (pp.approvals || []).length : prev.pipelinePending,
      approvals: 0,
      error: [ops, hunts, exe, app, bat, pipe].some((r) => r.status === "rejected"),
      chainsProposedOk: prop.status === "fulfilled",
      updatedAt: Date.now(),
    };
    next.approvals = approvalsTotal(next);
    state = next;
    subs.forEach((fn) => fn());
  } catch {
    // mai rompere la UI
  } finally {
    inflight = false;
  }
}

/** Aggiorna subito (es. dopo un'azione di approvazione). */
export function refreshCounters() {
  void load();
}

function start() {
  void load();
  timer = setInterval(() => void load(), 5000);
  offWs = wsClient.on((ev) => {
    if (!WS_TRIGGERS.has(ev.type) || debounce) return;
    debounce = setTimeout(() => {
      debounce = null;
      void load();
    }, 400);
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

/** Contatori condivisi: un solo polling (5 s + eventi ws) a prescindere da quanti componenti li usano. */
export function useGlobalCounters(): Counters {
  const [, force] = useState(0);
  useEffect(() => {
    const fn = () => force((n) => n + 1);
    subs.add(fn);
    if (subs.size === 1) start();
    return () => {
      subs.delete(fn);
      if (subs.size === 0) stop();
    };
  }, []);
  return state;
}
