import React from "react";
import { appendFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { createCliRenderer } from "@opentui/core";
import { createRoot } from "@opentui/react";
import { App } from "./App";
import { wsClient } from "./lib/api";
import { STATE_DIR } from "./lib/state";
import { setupCopyOnSelect } from "./lib/clipboard";
import { setupPaste } from "./lib/paste";

// Gli errori in una TUI sono invisibili (schermo alternativo): li scriviamo anche su file
// e, se fatali, li stampiamo dopo aver ripristinato il terminale.
const CRASH_LOG = join(STATE_DIR, "crash.log");
let renderer: Awaited<ReturnType<typeof createCliRenderer>> | null = null;
let dying = false;

function errText(err: unknown): string {
  return err instanceof Error ? err.stack || err.message : String(err);
}

function logCrash(where: string, err: unknown) {
  try {
    mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
    appendFileSync(CRASH_LOG, `[${new Date().toISOString()}] ${where}\n${errText(err)}\n\n`);
  } catch {
    // il log è best-effort
  }
}

function fatal(where: string, err: unknown) {
  if (dying) return;
  dying = true;
  logCrash(where, err);
  try {
    wsClient.stop();
    renderer?.destroy();
  } catch {
    // ignora: stiamo già uscendo
  }
  // piccolo ritardo: lascia al renderer il tempo di uscire dallo schermo alternativo
  setTimeout(() => {
    process.stderr.write(`\n[hackfred-tui] errore fatale (${where}):\n${errText(err)}\n\nLog: ${CRASH_LOG}\n`);
    process.exit(1);
  }, 50);
}

process.on("uncaughtException", (e) => fatal("eccezione non gestita", e));
process.on("unhandledRejection", (e) => logCrash("promise rifiutata senza catch", e));

try {
  renderer = await createCliRenderer({
    exitOnCtrlC: false,
    useMouse: true, // clic su sidebar, sotto-tab e righe delle liste
    exitSignals: [],
    useKittyKeyboard: { events: true },
    backgroundColor: "transparent",
  });
} catch (e) {
  fatal("avvio del renderer (libreria nativa OpenTUI / terminale)", e);
  await new Promise(() => {}); // fatal() termina il processo
}

const r = renderer!;
setupCopyOnSelect(r);
setupPaste(r);

let shuttingDown = false;
async function shutdown(code = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  try {
    wsClient.stop();
    r.destroy();
    await r.closed;
  } finally {
    process.exit(code);
  }
}

process.on("SIGINT", () => void shutdown(0));
process.on("SIGTERM", () => void shutdown(0));

try {
  createRoot(r).render(<App onQuit={() => void shutdown(0)} />);
} catch (e) {
  fatal("rendering iniziale dell'interfaccia", e);
}
