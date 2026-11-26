
import { wsClient, type WsEvent } from "./api";

export const SWARM_ROLES: Record<string, string> = {
  verdetto: "Verdetto (direttore 20B)",
  triage_recon: "Triage recon",
  segnale_dump: "Segnale dump",
  istanza_payload: "Istanza payload",
  sintesi_checkpoint: "Sintesi checkpoint",
  ranking_candidati: "Ranking candidati",
};

const HISTORY_MAX = 20;

export interface SwarmTask {
  instance_id: string;
  started_ts: number;
  ensemble_n: number;
  model: string;
}
export interface SwarmHist {
  instance_id: string;
  ts: number;
  ok: boolean;
  outcome: string;
  elapsed?: number;
  escalated: boolean;
}
export interface RoleState {
  active: Map<string, SwarmTask>;
  history: SwarmHist[];
  started: number;
  errors: number;
  rejected: number;
  escalations: number;
}
export interface Escalation {
  ts: number;
  from_role: string;
  instance_id: string;
  agreement?: number;
}

export const swarmState: Record<string, RoleState> = {};
for (const r of Object.keys(SWARM_ROLES)) {
  swarmState[r] = { active: new Map(), history: [], started: 0, errors: 0, rejected: 0, escalations: 0 };
}
export let lastEscalation: Escalation | null = null;

const listeners = new Set<() => void>();
let version = 0;
export function subscribeSwarm(fn: () => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}
export function swarmVersion(): number {
  return version;
}
function emit() {
  version++;
  for (const fn of listeners) fn();
}

export function swarmTotals() {
  let active = 0,
    escalations = 0,
    rejected = 0,
    ended = 0;
  for (const r of Object.keys(SWARM_ROLES)) {
    const st = swarmState[r];
    active += st.active.size;
    escalations += st.escalations;
    rejected += st.rejected;
    ended += st.history.length;
  }
  return { active, escalations, rejected, ended };
}

export function resetSwarm() {
  for (const r of Object.keys(SWARM_ROLES)) {
    const st = swarmState[r];
    st.active.clear();
    st.history.length = 0;
    st.started = 0;
    st.errors = 0;
    st.rejected = 0;
    st.escalations = 0;
  }
  lastEscalation = null;
  emit();
}

function record(data: WsEvent) {
  const role = typeof data.role === "string" ? data.role : null;
  if (!role || !SWARM_ROLES[role]) return;
  if (!String(data.type || "").startsWith("micro_judge_")) return;
  const st = swarmState[role];
  const iid = data.instance_id || "?";
  const ts = typeof data.ts === "number" ? data.ts : Date.now() / 1000;

  if (data.type === "micro_judge_start") {
    st.started++;
    st.active.set(iid, { instance_id: iid, started_ts: ts, ensemble_n: data.ensemble_n || 1, model: data.model || "" });
  } else if (data.type === "micro_judge_end") {
    st.active.delete(iid);
    const outcome = typeof data.validator_outcome === "string" ? data.validator_outcome : "";
    const accepted = outcome === "accepted" || outcome === "majority" || outcome === "arbiter:accepted";
    if (!accepted) st.rejected++;
    if (data.escalated) {
      st.escalations++;
      lastEscalation = { ts, from_role: role, instance_id: iid, agreement: data.agreement };
    }
    st.history.unshift({ instance_id: iid, ts, ok: !!data.ok, outcome, elapsed: data.elapsed_seconds, escalated: !!data.escalated });
    st.history.length = Math.min(st.history.length, HISTORY_MAX);
  } else if (data.type === "micro_judge_error") {
    st.errors++;
    st.active.delete(iid);
    st.history.unshift({
      instance_id: iid,
      ts,
      ok: false,
      outcome: `errore (${data.error_type || "?"})`,
      elapsed: data.elapsed_seconds,
      escalated: false,
    });
    st.history.length = Math.min(st.history.length, HISTORY_MAX);
  } else if (data.type === "micro_judge_escalated") {
    st.escalations++;
    lastEscalation = { ts, from_role: role, instance_id: iid, agreement: data.agreement };
  }
  emit();
}

let started = false;
export function startSwarmStore() {
  if (started) return;
  started = true;
  wsClient.on((ev) => {
    if (ev.type === "memory_cleared") {
      resetSwarm();
      return;
    }
    record(ev);
  });
}
