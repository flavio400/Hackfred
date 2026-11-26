
import { wsClient, type WsEvent } from "./api";
import { showToast } from "./toast";

const MESSAGES: Record<string, (ev: WsEvent) => [string, "info" | "warning" | "success"] | null> = {
  hunt_access_matrix_proposed: (ev) => [`Access matrix proposta${ev.hunt_id ? ` (hunt ${ev.hunt_id})` : ""} — Fase 1 › Hunt, tasto m`, "warning"],
  hunt_test_batch_proposed: (ev) => [`Test-batch proposto${ev.hunt_id ? ` (hunt ${ev.hunt_id})` : ""} — Fase 1 › Hunt, tasto b`, "warning"],
  coverage_proposal_ready: () => ["Proposta di copertura pronta", "info"],
  chain_proposed: () => ["Nuova catena proposta — Fase 2", "warning"],
  node_confirmed: () => ["Nodo capability confermato", "success"],
  node_discarded: () => ["Nodo capability scartato", "info"],
  evidence_quote_rejected: () => ["Citazione di evidenza rifiutata dal validatore", "warning"],
  no_technique_match: () => ["Nessuna tecnica associata a un nodo", "info"],
  pipeline_approval_required: (ev) => [
    `Pipeline${ev.pipeline ? ` ${ev.pipeline}` : ""}: approvazione richiesta per ${ev.step || "uno step"} — tab Pipeline, tasto a`,
    "warning",
  ],
  pipeline_done: (ev) => [
    `Pipeline${ev.name ? ` ${ev.name}` : ""} ${ev.status || "completata"}`,
    ev.status === "error" ? "warning" : "success",
  ],
  pipeline_error: (ev) => [
    `Pipeline${ev.name ? ` ${ev.name}` : ""} in errore: ${ev.error || "vedi log"}`,
    "warning",
  ],
};

let started = false;
export function startNotifications() {
  if (started) return;
  started = true;
  wsClient.on((ev) => {
    const fn = MESSAGES[ev.type];
    const out = fn?.(ev);
    if (out) showToast(out[0], out[1], 4500);
  });
}
