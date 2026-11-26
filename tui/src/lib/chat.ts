
import { useEffect, useState } from "react";
import { api, ApiError, wsClient, type WsEvent } from "./api";
import { emitBus } from "./bus";
import { refreshStore } from "../store";
import { showToast } from "./toast";

export const CHAT_COMMANDS = [
  { cmd: "/analyze-all", desc: "Analizza tutte le operazioni concluse (POST /analyze/chat)." },
  { cmd: "/analyze-<id_operazione>", desc: "Analizza una singola operazione (id da Operazioni/Fase 2)." },
  { cmd: "/analyze-dump-<id_file>", desc: "Analizza un dump HTTP caricato (sub-agente dedicato)." },
  { cmd: "/analyze-js-<id_file>", desc: "Analizza una libreria JS caricata (sub-agente dedicato)." },
  { cmd: "/hunt-url-<url>", desc: "Avvia una hunt automatica da un URL target." },
  { cmd: "/hunt-from-<id_file>", desc: "Avvia una hunt da un file gia analizzato." },
  { cmd: "/hunt-from-all", desc: "Avvia una hunt da TUTTI i dati analizzati (file, capture, memoria cross-hunt)." },
  { cmd: "/hunt-continue-<id_hunt>", desc: "Riprende una hunt in pausa o in errore." },
  { cmd: "/hunt-stop-<id_hunt>", desc: "Ferma una hunt in corso." },
  { cmd: "/mass-analyze-<path>", desc: "Analizza in massa una directory." },
  { cmd: "/stop-mass-analysis-<id>", desc: "Ferma una mass analysis." },
  { cmd: "/continue-mass-analysis-<id>", desc: "Riprende una mass analysis." },
  { cmd: "/pipelines", desc: "Lista le pipeline disponibili in /pipelines." },
  { cmd: "/create-pipeline", desc: "Istruzioni per creare una nuova pipeline (tab Pipeline)." },
  { cmd: "/run-pipeline <nome> [target]", desc: "Esegue una pipeline (target opzionale)." },
  { cmd: "/set-pipeline <nome> [hunt_id]", desc: "Associa una pipeline a una hunt." },
  { cmd: "/mcp", desc: "Lista i file MCP in /mcp." },
  { cmd: "/set-mcp-<file>", desc: "Carica un MCP da /mcp/<file>." },
  { cmd: "/clear", desc: "Cancella la memoria del pentest in corso (conserva quella cross-hunt)." },
  { cmd: "/delete", desc: "Cancella TUTTA la memoria: pentest e cross-hunt (irreversibile)." },
  { cmd: "/refresh", desc: "Aggiorna tutti i dati: liste, contatori e stato delle tab." },
];

const ANALYZE_DUMP = /^\/analyze-dump-[A-Za-z0-9_]+\s*$/i;
const ANALYZE_JS = /^\/analyze-js-[A-Za-z0-9_]+\s*$/i;
const ANALYZE_CMD = /^\/analyze-(all|[A-Za-z0-9_]+)\s*$/i;
const HUNT_URL = /^\/hunt-url-\S+\s*$/i;
const HUNT_FROM_ALL = /^\/hunt-from-all\s*$/i;
const HUNT_FROM = /^\/hunt-from-[A-Za-z0-9_]+\s*$/i;
const HUNT_CONTINUE = /^\/hunt-continue-[A-Za-z0-9_]+\s*$/i;
const HUNT_STOP = /^\/hunt-stop-[A-Za-z0-9_]+\s*$/i;
const MASS_ANALYZE_PATH = /^\/mass-analyze-.+\s*$/i;
const MASS_ANALYZE_STOP = /^\/stop-mass-analysis-[A-Za-z0-9_]+\s*$/i;
const MASS_ANALYZE_CONTINUE = /^\/continue-mass-analysis-[A-Za-z0-9_]+\s*$/i;
const PIPELINES_LIST = /^\/pipelines\s*$/i;
const PIPELINE_CREATE = /^\/create-pipeline\s*$/i;
const PIPELINE_RUN = /^\/run-pipeline\s+\S+/i;
const PIPELINE_SET = /^\/set-pipeline\s+\S+/i;
const MCP_LIST = /^\/mcp\s*$/i;
const MCP_SET = /^\/set-mcp-\S+/i;

export type ChatEndpoint = "/chat" | "/analyze/chat" | "/hunts/chat";

export function chatEndpointFor(message: string): ChatEndpoint {
  const m = message.trim();
  if (ANALYZE_DUMP.test(m) || ANALYZE_JS.test(m) || ANALYZE_CMD.test(m)) return "/analyze/chat";
  if (HUNT_FROM_ALL.test(m) || HUNT_URL.test(m) || HUNT_FROM.test(m) || HUNT_CONTINUE.test(m) || HUNT_STOP.test(m) || MASS_ANALYZE_PATH.test(m) || MASS_ANALYZE_STOP.test(m) || MASS_ANALYZE_CONTINUE.test(m) || PIPELINES_LIST.test(m) || PIPELINE_CREATE.test(m) || PIPELINE_RUN.test(m) || PIPELINE_SET.test(m) || MCP_LIST.test(m) || MCP_SET.test(m)) return "/hunts/chat";
  return "/chat";
}

const HISTORY_URL_FOR: Record<ChatEndpoint, string> = {
  "/chat": "/chat/history",
  "/analyze/chat": "/analyze/chat/history",
  "/hunts/chat": "/hunts/chat/history",
};
const TITLE_FOR: Record<ChatEndpoint, string> = {
  "/chat": "Chat",
  "/analyze/chat": "Analyze",
  "/hunts/chat": "Hunt",
};
const ENDPOINTS: ChatEndpoint[] = ["/chat", "/analyze/chat", "/hunts/chat"];
const BACKGROUND_MARKER = /continua in background/i;

export interface ChatMsg {
  role: "user" | "assistant";
  content: string;
  ts: number;
  pending?: boolean;
  endpoint?: ChatEndpoint;
}
export interface ChatSession {
  id: ChatEndpoint;
  title: string;
  messages: ChatMsg[];
}


let sessions: ChatSession[] = ENDPOINTS.map((ep) => ({ id: ep, title: TITLE_FOR[ep], messages: [] }));
let activeId: ChatEndpoint = "/chat";
const hiddenUpTo: Record<string, number> = {};
let hydrated = false; // true dopo il primo caricamento riuscito dal backend
const listeners = new Set<() => void>();
let version = 0;
const emit = () => {
  version++;
  listeners.forEach((fn) => fn());
};

const analyzingFileIds = new Set<string>();
export function isFileAnalyzing(id: string): boolean {
  return analyzingFileIds.has(id);
}
export function markFileAnalyzing(id: string, on: boolean) {
  if (on) analyzingFileIds.add(id);
  else analyzingFileIds.delete(id);
  emit();
}

function sessionFor(endpoint: ChatEndpoint): ChatSession {
  return sessions.find((s) => s.id === endpoint)!;
}

function applyHistory(endpoint: ChatEndpoint, raw: Array<{ role: string; content: string; ts: number }>) {
  const session = sessionFor(endpoint);
  const sorted = (raw || []).slice().sort((a, b) => a.ts - b.ts);
  let cutoff = hiddenUpTo[endpoint] ?? 0;
  for (let i = sorted.length - 1; i >= 0; i--) {
    if (sorted[i].role === "user" && /^\/(clear|delete)\s*$/i.test((sorted[i].content || "").trim())) {
      const resetEnd = sorted[i + 1]?.role === "assistant" ? sorted[i + 1] : sorted[i];
      cutoff = Math.max(cutoff, resetEnd.ts);
      break;
    }
  }
  const fromServer: ChatMsg[] = sorted
    .filter((m) => m.ts > cutoff)
    .map((m) => ({ role: (m.role === "user" ? "user" : "assistant") as ChatMsg["role"], content: m.content, ts: m.ts, endpoint }));
  const lastServerTs = fromServer.length ? fromServer[fromServer.length - 1].ts : cutoff;
  const stillPending = session.messages.filter((m) => m.pending && m.ts >= lastServerTs);
  session.messages = [...fromServer, ...stillPending];
}

async function fetchHistory(endpoint: ChatEndpoint): Promise<void> {
  try {
    const data = await api.get<{ messages: Array<{ role: string; content: string; ts: number }> }>(
      HISTORY_URL_FOR[endpoint]
    );
    applyHistory(endpoint, data.messages || []);
  } catch {
  } finally {
    emit();
  }
}

async function hydrateAll(): Promise<void> {
  await Promise.all(ENDPOINTS.map((ep) => fetchHistory(ep)));
  hydrated = true;
  emit();
}

export function useChatStore() {
  const [, force] = useState(0);
  useEffect(() => {
    const fn = () => force((n) => n + 1);
    listeners.add(fn);
    return () => {
      listeners.delete(fn);
    };
  }, []);
  return {
    sessions,
    activeId,
    active: sessionFor(activeId),
    hydrated,
    version,
  };
}

export function switchSession(id: string) {
  if (!ENDPOINTS.includes(id as ChatEndpoint) || id === activeId) return;
  activeId = id as ChatEndpoint;
  emit();
}
export function stepSession(delta: number) {
  const i = ENDPOINTS.indexOf(activeId);
  const next = ENDPOINTS[Math.max(0, Math.min(ENDPOINTS.length - 1, i + delta))];
  if (next) switchSession(next);
}


const CMD_FILE = /^\/analyze-(?:dump|js)-([A-Za-z0-9_]+)\s*$/i;
const CMD_ANALYZE_ALL = /^\/analyze-all\s*$/i;
const CMD_HUNT_URL = /^\/hunt-url-(\S+)\s*$/i;
const CMD_HUNT_FROM_ALL = /^\/hunt-from-all\s*$/i;
const CMD_HUNT_FILE = /^\/hunt-from-([A-Za-z0-9_]+)\s*$/i;
const CMD_HUNT_OTHER = /^\/hunt-(continue|stop)-([A-Za-z0-9_]+)\s*$/i;

function notifyPhase1OfChatCommand(message: string): string | null {
  const m = message.trim();
  const f = m.match(CMD_FILE);
  if (f) {
    markFileAnalyzing(f[1], true);
    emitBus("files:refresh");
    showToast(`Analisi del file ${f[1]} avviata dalla chat — stato anche nella tab File`, "info", 4500);
    return f[1];
  }
  if (CMD_ANALYZE_ALL.test(m)) {
    showToast("Analisi di tutte le operazioni concluse avviata dalla chat — esito in /analyze e in Attivita", "info", 4500);
    return null;
  }
  if (CMD_HUNT_URL.test(m)) {
    showToast("Hunt avviata dalla chat — segui la tabella Hunt in Fase 1", "info", 4500);
    emitBus("hunts:refresh");
    return null;
  }
  if (CMD_HUNT_FROM_ALL.test(m)) {
    showToast("Hunt avviata da TUTTI i dati analizzati disponibili — segui la tabella Hunt", "info", 5000);
    emitBus("hunts:refresh");
    return null;
  }
  if (CMD_HUNT_FILE.test(m)) {
    showToast("Hunt avviata dalla chat dal file — segui la tabella Hunt in Fase 1", "info", 4500);
    emitBus("hunts:refresh");
    return null;
  }
  const h = m.match(CMD_HUNT_OTHER);
  if (h) {
    showToast(h[1] === "stop" ? "Stop della hunt richiesto dalla chat" : "Ripresa della hunt richiesta dalla chat", "info", 4500);
    emitBus("hunts:refresh");
  }
  return null;
}


export async function sendChatMessage(raw: string): Promise<void> {
  const message = raw.trim();
  if (!message) return;

  if (/^\/refresh\s*$/i.test(message)) {
    const nowTs = Date.now() / 1000;
    const endpoint = chatEndpointFor(message);
    if (activeId !== endpoint) activeId = endpoint;
    const session = sessionFor(endpoint);
    emitBus("files:refresh");
    emitBus("hunts:refresh");
    emitBus("ops:refresh");
    void refreshStore();
    showToast("Aggiornamento dati richiesto", "info", 3000);
    session.messages.push({ role: "user", content: message, ts: nowTs, endpoint });
    session.messages.push({ role: "assistant", content: "Dati aggiornati: liste e contatori ricaricati.", ts: nowTs, endpoint });
    emit();
    return;
  }

  const nowTs = Date.now() / 1000;
  const endpoint = chatEndpointFor(message);
  if (activeId !== endpoint) activeId = endpoint;
  const session = sessionFor(endpoint);

  session.messages.push({ role: "user", content: message, ts: nowTs, endpoint });
  const idx = session.messages.length;
  session.messages.push({ role: "assistant", content: "", ts: nowTs, pending: true, endpoint });
  emit();

  const fileId = endpoint === "/chat" ? null : notifyPhase1OfChatCommand(message);
  if (endpoint === "/chat") emitBus("reasoning:clear-orchestrator");

  const msg = () => session.messages[idx];
  try {
    const res = await api.post<{ reply?: string }>(endpoint, { message });
    msg().content = res?.reply ?? "";
    msg().pending = false;
    if (!BACKGROUND_MARKER.test(msg().content)) {
      void fetchHistory(endpoint);
    }
  } catch (e: any) {
    if (e instanceof ApiError) {
      msg().content = `⚠️ Errore: ${e.message}`;
      msg().pending = false;
    } else {
      msg().content = "⚠️ Connessione interrotta, ma l'operazione continua in background: il risultato comparira qui non appena pronto.";
      msg().pending = false;
      void fetchHistory(endpoint);
    }
  } finally {
    if (fileId) {
      markFileAnalyzing(fileId, false);
      emitBus("files:refresh");
    }
    emit();
  }
}

function recheckAll() {
  for (const ep of ENDPOINTS) void fetchHistory(ep);
}

// "reasoning:clear-orchestrator" svuota anche il pannello reasoning della
export function resetChatStore() {
  sessions = ENDPOINTS.map((ep) => ({ id: ep, title: TITLE_FOR[ep], messages: [] }));
  activeId = "/chat";
  hydrated = false;
  analyzingFileIds.clear();
  emit();
  emitBus("reasoning:clear-orchestrator");
  void (async () => {
    await Promise.all(
      ENDPOINTS.map(async (ep) => {
        try {
          const data = await api.get<{ messages: Array<{ ts: number }> }>(HISTORY_URL_FOR[ep]);
          const ts = (data.messages || []).reduce((m, x) => Math.max(m, x.ts || 0), 0);
          hiddenUpTo[ep] = Math.max(hiddenUpTo[ep] ?? 0, ts);
        } catch {
        }
      }),
    );
    await hydrateAll();
  })();
}

let started = false;
export function startChatStore() {
  if (started) return;
  started = true;
  void hydrateAll();
  wsClient.on((ev: WsEvent) => {
    if (ev.type === "memory_cleared") {
      resetChatStore();
      const deleted = Object.values(ev.tables || {}).reduce((n: number, v: any) => n + (typeof v === "number" ? v : 0), 0);
      const files = Object.values(ev.artifacts || {}).reduce((n: number, v: any) => n + (typeof v === "number" ? v : 0), 0);
      const detail = [deleted ? `${deleted} record` : "", files ? `${files} file` : ""].filter(Boolean).join(", ");
      showToast(
        (ev.scope === "all" ? "Cancellata tutta la memoria (pentest + cross-hunt)" : "Cancellata la memoria del pentest (cross-hunt conservata)") +
          (detail ? ` · ${detail}` : ""),
        "info",
        4500,
      );
      return;
    }
    if (ev.type === "refresh_all") {
      emitBus("files:refresh");
      emitBus("hunts:refresh");
      emitBus("ops:refresh");
      void refreshStore();
      showToast("Dati aggiornati", "info", 2500);
      void fetchHistory("/chat");
      void fetchHistory("/analyze/chat");
      void fetchHistory("/hunts/chat");
      return;
    }
    if (ev.type === "analyze_update") void fetchHistory("/analyze/chat");
    else if (ev.type === "hunt_console_update") void fetchHistory("/hunts/chat");
    else if (ev.type === "chat_update") void fetchHistory("/chat");
  });
  wsClient.onStatus((up) => {
    if (up) recheckAll();
  });
  emit();
}
