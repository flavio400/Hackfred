
import { useEffect, useState } from "react";
import { api } from "./api";
import { showToast } from "./toast";

let followedId: string | null = null;
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((fn) => fn());

export function followChain(id: string | null) {
  followedId = id;
  emit();
}
export function getFollowedChain(): string | null {
  return followedId;
}
export function useFollowedChain(): string | null {
  const [, force] = useState(0);
  useEffect(() => {
    const fn = () => force((n) => n + 1);
    listeners.add(fn);
    return () => {
      listeners.delete(fn);
    };
  }, []);
  return followedId;
}

export async function stopChainRequest(id: string): Promise<boolean> {
  const data = await api.post<{ chain_id: string; stopped: boolean }>(`/chains/${id}/stop`);
  showToast(
    data.stopped ? "Kill-switch alzato per la catena" : "Nessuna esecuzione da fermare",
    data.stopped ? "success" : "info",
    2500,
  );
  return !!data.stopped;
}

export function stopMessage(stopped: boolean): string {
  return stopped
    ? "Stop richiesto: il kill-switch è alzato, la catena si fermerà al prossimo hop."
    : "Nessuna esecuzione registrata per questo id (già conclusa o mai partita).";
}

export async function stopBatchRequest(id: string): Promise<boolean> {
  const data = await api.post<{ any_stopped: boolean }>(`/batches/${id}/stop`);
  showToast(data.any_stopped ? "Stop richiesto per il batch" : "Nessuna catena del batch da fermare", data.any_stopped ? "success" : "info", 2500);
  return !!data.any_stopped;
}

export function chainEntryTimestamp(entry: Record<string, any>): number | null {
  for (const key of ["timestamp", "ts", "executed_at", "created_at", "observed_at"]) {
    if (typeof entry[key] === "number") return entry[key];
  }
  return null;
}
