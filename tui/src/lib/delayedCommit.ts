// Commit ritardato con undo (finestra 3s). Testabile.

export interface PendingCommit {
  id: string;
  fn: () => void | Promise<void>;
  timer: ReturnType<typeof setTimeout>;
  createdAt: number;
  delayMs: number;
}

const pending = new Map<string, PendingCommit>();
let flushOnExitRegistered = false;

export function scheduleCommit(id: string, fn: () => void | Promise<void>, delayMs = 3000): string {
  cancelCommit(id);
  const timer = setTimeout(() => {
    const p = pending.get(id);
    if (!p) return;
    pending.delete(id);
    void fn();
  }, delayMs);
  pending.set(id, { id, fn, timer, createdAt: Date.now(), delayMs });
  ensureFlush();
  return id;
}

export function cancelCommit(id: string): boolean {
  const p = pending.get(id);
  if (!p) return false;
  clearTimeout(p.timer);
  pending.delete(id);
  return true;
}

export function undoCommit(id: string): boolean {
  return cancelCommit(id);
}

export function pendingCommitIds(): string[] {
  return [...pending.keys()];
}

export function hasPending(id: string): boolean {
  return pending.has(id);
}

export async function flushCommits(): Promise<void> {
  const ids = [...pending.keys()];
  for (const id of ids) {
    const p = pending.get(id);
    if (!p) continue;
    clearTimeout(p.timer);
    pending.delete(id);
    await p.fn();
  }
}

function ensureFlush() {
  if (flushOnExitRegistered) return;
  flushOnExitRegistered = true;
  const handler = () => { void flushCommits(); };
  process.on("exit", handler);
  process.on("SIGINT", handler);
  process.on("SIGTERM", handler);
}

export function __resetDelayedCommitForTests() {
  for (const p of pending.values()) clearTimeout(p.timer);
  pending.clear();
}
