
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export const STATE_DIR = join(process.env.XDG_CONFIG_HOME || join(homedir(), ".config"), "pentest-tui");
export const STATE_PATH = join(STATE_DIR, "state.json");

let cache: Record<string, any> | null = null;

function load(): Record<string, any> {
  if (cache) return cache;
  try {
    cache = JSON.parse(readFileSync(STATE_PATH, "utf8")) || {};
  } catch {
    cache = {};
  }
  return cache!;
}

function flush() {
  try {
    mkdirSync(dirname(STATE_PATH), { recursive: true, mode: 0o700 });
    const tmp = STATE_PATH + ".tmp";
    writeFileSync(tmp, JSON.stringify(cache, null, 2), { mode: 0o600 });
    renameSync(tmp, STATE_PATH);
  } catch {
  }
}

export function getState<T>(key: string, fallback: T): T {
  const v = load()[key];
  return v === undefined ? fallback : (v as T);
}

export function setState(key: string, value: unknown) {
  load()[key] = value;
  flush();
}

export function stateFileExists(): boolean {
  return existsSync(STATE_PATH);
}
