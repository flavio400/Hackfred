import { CHAT_COMMANDS } from "../lib/chat";
import { VIEWS } from "../views";

export interface ResolvedView { kind: "view"; id: string }
export interface ResolvedAgent { kind: "agent"; message: string }
export interface ResolvedChat { kind: "chat"; text: string }
export interface ResolvedAction { kind: "action"; id: string }
export type ResolvedInput = ResolvedView | ResolvedAgent | ResolvedChat | ResolvedAction;

export interface CatalogEntry { cmd: string; desc: string }

const VIEW_ENTRIES: CatalogEntry[] = VIEWS.map((v) => ({
  cmd: v.command,
  desc: `Apri la vista ${v.title}.`,
}));

const ALIAS_ENTRIES: CatalogEntry[] = [
  { cmd: "/hunt <url>", desc: "Avvia una hunt da un URL (→ /hunt-url-<url>)." },
  { cmd: "/hunt from <id|all>", desc: "Avvia una hunt da un file o da tutti i dati (→ /hunt-from-…)." },
  { cmd: "/hunt continue <id>", desc: "Riprende una hunt (→ /hunt-continue-<id>)." },
  { cmd: "/hunt stop <id>", desc: "Ferma una hunt (→ /hunt-stop-<id>)." },
  { cmd: "/analyze <all|op_id>", desc: "Analizza operazioni (→ /analyze-…)." },
  { cmd: "/analyze dump <id>", desc: "Analizza un dump HTTP (→ /analyze-dump-<id>)." },
  { cmd: "/analyze js <id>", desc: "Analizza una libreria JS (→ /analyze-js-<id>)." },
  { cmd: "/mass <path>", desc: "Analisi massiva di una directory (→ /mass-analyze-<path>); senza argomento apre la vista." },
  { cmd: "/mass stop <id>", desc: "Ferma una mass analysis (→ /stop-mass-analysis-<id>)." },
  { cmd: "/mass continue <id>", desc: "Riprende una mass analysis (→ /continue-mass-analysis-<id>)." },
];

const ACTION_ENTRIES: CatalogEntry[] = [
  { cmd: "/help", desc: "Elenco comandi e tasti (scorciatoie)." },
];

export const CATALOG_COMMANDS: CatalogEntry[] = [
  ...VIEW_ENTRIES,
  ...ALIAS_ENTRIES,
  ...ACTION_ENTRIES,
  ...CHAT_COMMANDS.map((c) => ({ cmd: c.cmd, desc: c.desc })),
];

function splitRaw(raw: string): { cmd: string; args: string[] } {
  const parts = raw.trim().split(/\s+/);
  return { cmd: (parts[0] || "").toLowerCase(), args: parts.slice(1) };
}

export function resolveInput(raw: string): ResolvedInput {
  const text = raw.trim();
  if (!text.startsWith("/")) return { kind: "chat", text: raw };
  const { cmd, args } = splitRaw(text);

  // viste esatte
  const view = VIEWS.find((v) => v.command.toLowerCase() === cmd);
  if (view && args.length === 0) return { kind: "view", id: view.id };

  // /mass senza argomento è già gestito sopra; con argomento è alias
  // azioni
  if (cmd === "/help" && args.length === 0) return { kind: "action", id: "help" };

  // alias /hunt
  if (cmd === "/hunt") {
    if (args.length === 0) return { kind: "chat", text: raw };
    const first = args[0].toLowerCase();
    if (first === "from" && args[1]) return { kind: "agent", message: `/hunt-from-${args[1]}` };
    if (first === "continue" && args[1]) return { kind: "agent", message: `/hunt-continue-${args[1]}` };
    if (first === "stop" && args[1]) return { kind: "agent", message: `/hunt-stop-${args[1]}` };
    return { kind: "agent", message: `/hunt-url-${args[0]}` };
  }

  // alias /analyze
  if (cmd === "/analyze") {
    if (args.length === 0) return { kind: "chat", text: raw };
    const first = args[0].toLowerCase();
    if (first === "dump" && args[1]) return { kind: "agent", message: `/analyze-dump-${args[1]}` };
    if (first === "js" && args[1]) return { kind: "agent", message: `/analyze-js-${args[1]}` };
    return { kind: "agent", message: `/analyze-${args[0]}` };
  }

  // alias /mass
  if (cmd === "/mass") {
    if (args.length === 0) {
      const v = VIEWS.find((x) => x.id === "mass");
      if (v) return { kind: "view", id: v.id };
    }
    const first = args[0].toLowerCase();
    if (first === "stop" && args[1]) return { kind: "agent", message: `/stop-mass-analysis-${args[1]}` };
    if (first === "continue" && args[1]) return { kind: "agent", message: `/continue-mass-analysis-${args[1]}` };
    return { kind: "agent", message: `/mass-analyze-${args.join(" ")}` };
  }

  // comandi backend noti (CHAT_COMMANDS) → passano invariati
  const known = CHAT_COMMANDS.some((c) => c.cmd.toLowerCase() === cmd);
  if (known) return { kind: "agent", message: text };

  // altrimenti testo libero (sendChatMessage gestisce)
  return { kind: "chat", text: raw };
}