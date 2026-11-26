
import { useEffect, useState } from "react";
import { api, apiErrorText } from "./api";
import { emitBus } from "./bus";
import { showToast } from "./toast";
import { confirmYN } from "../components/Modal";

export type RunPhase = "idle" | "starting" | "running" | "finished";
export type FeedbackKind = "info" | "ok" | "err";

export interface ManualRunState {
  phase: RunPhase;
  runId: string | null;
  tool: string | null;
  startedAt: number | null; // epoch secondi (come started_at del backend)
  stopping: boolean;
  feedback: string;
  feedbackKind: FeedbackKind;
  output: string | null; // JSON.stringify(result, null, 2)
}

const IDLE: ManualRunState = {
  phase: "idle", runId: null, tool: null, startedAt: null, stopping: false,
  feedback: "", feedbackKind: "info", output: null,
};

let state: ManualRunState = IDLE;
let epoch = 0; // invalida i poll di un run sostituito/ripulito
const listeners = new Set<() => void>();

function set(patch: Partial<ManualRunState>) {
  state = { ...state, ...patch };
  listeners.forEach((fn) => fn());
}

export function getManualRun(): ManualRunState {
  return state;
}

export function useManualRun(): ManualRunState {
  const [, force] = useState(0);
  useEffect(() => {
    const fn = () => force((n) => n + 1);
    listeners.add(fn);
    return () => {
      listeners.delete(fn);
    };
  }, []);
  return state;
}

export function manualRunBusy(): boolean {
  return state.phase === "starting" || state.phase === "running";
}

export function clearManualRun() {
  if (manualRunBusy()) {
    showToast("Scan in corso: fermalo prima con Ctrl+X", "warning", 2500);
    return;
  }
  epoch++;
  state = IDLE;
  listeners.forEach((fn) => fn());
}

const POLL_MS = 1500;
const POLL_DEADLINE_MS = 1000 * 60 * 40; // come il web: 40 minuti

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function startManualRun(tool: string, params: Record<string, any>): Promise<void> {
  if (manualRunBusy()) {
    showToast("Un altro scan manuale è ancora in corso", "warning", 2500);
    return;
  }
  const my = ++epoch;
  set({ ...IDLE, phase: "starting", tool, feedback: "Avvio in corso...", feedbackKind: "info" });
  let id: string;
  try {
    const rec = await api.post<{ id: string }>("/operations/manual", { tool, params });
    id = rec.id;
  } catch (e) {
    if (my !== epoch) return;
    set({ phase: "idle", feedback: "Errore: " + apiErrorText(e), feedbackKind: "err" });
    return;
  }
  emitBus("ops:refresh");
  set({ phase: "running", runId: id, startedAt: Date.now() / 1000, feedback: `In esecuzione (id: ${id})...` });
  await poll(id, my);
}

async function poll(runId: string, my: number) {
  const deadline = Date.now() + POLL_DEADLINE_MS;
  while (Date.now() < deadline) {
    if (my !== epoch) return;
    let data: any;
    try {
      data = await api.get(`/operations/manual/${runId}`);
    } catch (e) {
      if (my !== epoch) return;
      set({ phase: "finished", feedback: "Errore nel recupero dello stato: " + apiErrorText(e), feedbackKind: "err" });
      return;
    }
    if (my !== epoch) return;
    if (data.status === "running") {
      const secs = Math.round(Date.now() / 1000 - (data.started_at ?? Date.now() / 1000));
      set({ startedAt: data.started_at ?? state.startedAt, feedback: `In esecuzione da ${secs}s (id: ${runId})...`, feedbackKind: "info" });
    } else {
      const cancelled = data.status === "cancelled";
      const ok = !cancelled && !!(data.result && data.result.ok !== false);
      const label = cancelled ? "Fermato" : data.status === "done" ? "Completato" : "Errore";
      set({
        phase: "finished",
        stopping: false,
        feedback: `${label} (id: ${runId})`,
        feedbackKind: ok ? "ok" : "err",
        output: JSON.stringify(data.result, null, 2) ?? "null",
      });
      if (!cancelled) showToast(`${data.tool}: ${label.toLowerCase()}`, ok ? "success" : "error", 3200);
      emitBus("ops:refresh");
      return;
    }
    await sleep(POLL_MS);
  }
  if (my !== epoch) return;
  set({
    phase: "finished",
    feedback: `Polling scaduto per id ${runId}: il comando potrebbe essere ancora in esecuzione sul backend.`,
    feedbackKind: "err",
  });
}

export async function stopManualRun(): Promise<void> {
  const s = state;
  if (s.phase !== "running" || !s.runId || s.stopping) return;
  const runId = s.runId;
  const ok = await confirmYN("Fermare lo scan manuale?", [`${s.tool} · ${runId}`, "Il processo verrà terminato."], true);
  if (!ok || state.runId !== runId || state.phase !== "running") return;
  set({ stopping: true });
  try {
    await api.post(`/operations/manual/${runId}/cancel`);
    if (state.runId === runId) set({ feedback: `Interruzione richiesta (id: ${runId})...`, feedbackKind: "info" });
  } catch (e) {
    if (state.runId === runId) set({ stopping: false, feedback: "Errore nello stop: " + apiErrorText(e), feedbackKind: "err" });
  }
}
