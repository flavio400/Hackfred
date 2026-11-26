import { useEffect, useState } from "react";
import { wsClient } from "./api";
import { onBus } from "./bus";

// Store a livello di modulo per il reasoning mostrato in TUI.
// - ORCHESTRATORE/chat: eventi "agent_reasoning" (+ reasoning dei sub-agenti
//   arrivato come "agent_event" con kind="subagent_reasoning");
// - HUNT: eventi "hunt_reasoning", taggati per hunt_id.
// Prima la TUI ascoltava SOLO "agent_reasoning": nessun pannello mostrava il
// reasoning delle hunt (gli eventi erano addirittura ignorati in

export type ReasoningStatus = "idle" | "running" | "done";
export interface ReasoningState {
  text: string;
  status: ReasoningStatus;
}

const MAX_CHARS = 4000;
const EMPTY: ReasoningState = { text: "", status: "idle" };

function append(prev: ReasoningState, chunk: string): ReasoningState {
  if (!chunk) return prev;
  return { text: (prev.text + chunk).slice(-MAX_CHARS), status: "running" };
}

let orchestrator: ReasoningState = { ...EMPTY };
const orchestratorListeners = new Set<() => void>();
const setOrchestrator = (next: ReasoningState) => {
  orchestrator = next;
  orchestratorListeners.forEach((fn) => fn());
};

let lastSource: string | null = null;

function appendOrchestrator(raw: string, source: string | null = null) {
  let chunk = raw;
  if (source && source !== lastSource) {
    lastSource = source;
    chunk = `\n\n── ${source} ──\n${raw}`;
  }
  if (!chunk) return;
  setOrchestrator(append(orchestrator, chunk));
}

// --- hunt (una cronologia di reasoning per hunt_id) -----------------------
const huntStates = new Map<string, ReasoningState>();
const huntListeners = new Set<() => void>();
const setHunt = (huntId: string, next: ReasoningState) => {
  huntStates.set(huntId, next);
  huntListeners.forEach((fn) => fn());
};

const HUNT_END_EVENTS = new Set([
  "hunt_done",
  "hunt_error",
  "hunt_paused",
  "hunt_stopped",
]);

export function applyReasoningEvent(ev: { type: string; [k: string]: any }): void {
  switch (ev.type) {
    case "agent_reasoning":
      if (typeof ev.text === "string" && ev.text) appendOrchestrator(ev.text);
      return;

    case "agent_event": {
      // {type:"agent_event", **event}): il reasoning era completamente
      if (ev.kind === "subagent_start") {
        const label = `${ev.agent ?? "sub-agente"}${ev.model ? ` · ${ev.model}` : ""}`;
        appendOrchestrator("", label);
        return;
      }
      if (ev.kind === "subagent_reasoning" && typeof ev.text === "string") {
        appendOrchestrator(ev.text);
        return;
      }
      return;
    }

    case "chat_update":
      if (orchestrator.status === "running") {
        setOrchestrator({ ...orchestrator, status: "done" });
      }
      return;

    case "hunt_reasoning": {
      const huntId = typeof ev.hunt_id === "string" ? ev.hunt_id : "";
      if (!huntId || typeof ev.text !== "string") return;
      const prev = huntStates.get(huntId) ?? EMPTY;
      setHunt(huntId, append(prev, ev.text));
      return;
    }
  }

  if (typeof ev.type === "string" && ev.type.startsWith("hunt_") && typeof ev.hunt_id === "string") {
    const prev = huntStates.get(ev.hunt_id) ?? EMPTY;
    if (ev.type === "hunt_start" || ev.type === "hunt_resume") {
      setHunt(ev.hunt_id, { ...prev, status: "running" });
    } else if (HUNT_END_EVENTS.has(ev.type) && prev.status === "running") {
      setHunt(ev.hunt_id, { ...prev, status: "done" });
    }
  }
}

// Unica registrazione websocket: tutto il parsing sta in applyReasoningEvent.
wsClient.on((ev) => applyReasoningEvent(ev));

onBus("reasoning:clear-orchestrator", () => {
  lastSource = null;
  setOrchestrator({ ...EMPTY });
});

function useStore(listeners: Set<() => void>): void {
  const [, force] = useState(0);
  useEffect(() => {
    const fn = () => force((n) => n + 1);
    listeners.add(fn);
    return () => {
      listeners.delete(fn);
    };
  }, [listeners]);
}

export function useReasoning(): ReasoningState {
  useStore(orchestratorListeners);
  return orchestrator;
}

export function useHuntReasoning(huntId: string | null | undefined): ReasoningState {
  useStore(huntListeners);
  if (!huntId) return EMPTY;
  return huntStates.get(huntId) ?? EMPTY;
}

// sub-agenti e hunt. Prima il reasoning delle hunt stava nella tab Fase 1,
export function buildChatReasoning(): ReasoningState {
  const sections: string[] = [];
  if (orchestrator.text.trim()) sections.push(`[orchestratore] ${orchestrator.text}`);
  for (const [id, s] of huntStates) {
    if (s.text.trim()) sections.push(`[hunt ${id}] ${s.text}`);
  }

  const hunts = [...huntStates.values()];
  let status: ReasoningStatus = "idle";
  if (orchestrator.status === "running" || hunts.some((s) => s.status === "running")) {
    status = "running";
  } else if (orchestrator.status === "done" || hunts.some((s) => s.status === "done")) {
    status = "done";
  }

  return { text: sections.join("\n").slice(-MAX_CHARS), status };
}

export function useChatReasoning(): ReasoningState {
  useStore(orchestratorListeners);
  useStore(huntListeners);
  return buildChatReasoning();
}

export function getReasoningSnapshot() {
  return {
    orchestrator: { ...orchestrator },
    hunts: Object.fromEntries([...huntStates].map(([id, s]) => [id, { ...s }])),
  };
}
