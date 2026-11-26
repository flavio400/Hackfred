import type { CliRenderer } from "@opentui/core";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { showToast } from "./toast";


function isRemoteSession(): boolean {
  return Boolean(
    process.env.SSH_CONNECTION ||
      process.env.SSH_TTY ||
      process.env.SSH_CLIENT ||
      process.env.MOSH_CONNECTION,
  );
}

function systemCommands(): string[][] {
  if (process.platform === "darwin") return [["pbcopy"]];
  if (process.platform === "win32") return [["clip"]];
  return [
    ["wl-copy"],
    ["xclip", "-selection", "clipboard"],
    ["xsel", "--clipboard", "--input"],
  ];
}

async function runCopyCommand(cmd: string[], text: string): Promise<boolean> {
  try {
    const proc = Bun.spawn(cmd, { stdin: "pipe", stdout: "ignore", stderr: "ignore" });
    try {
      proc.stdin.write(text);
      proc.stdin.end();
    } catch {
    }
    return (await proc.exited) === 0;
  } catch {
    return false;
  }
}

async function systemCopy(text: string): Promise<boolean> {
  for (const cmd of systemCommands()) {
    if (await runCopyCommand(cmd, text)) return true;
  }
  return false;
}

function osc52Sequence(text: string): string {
  const payload = Buffer.from(text, "utf8").toString("base64");
  const seq = `\x1b]52;c;${payload}\x07`;
  if (process.env.TMUX) return `\x1bPtmux;\x1b${seq}\x1b\\`;
  if (process.env.STY) return `\x1bP${seq}\x1b\\`;
  return seq;
}

function tryOsc52(renderer: CliRenderer, text: string): boolean {
  try {
    if (process.env.TMUX || process.env.STY) {
      process.stdout.write(osc52Sequence(text));
      return true;
    }
    return renderer.copyToClipboardOSC52(text);
  } catch {
    return false;
  }
}

function saveToTempFile(text: string): string | null {
  try {
    const path = join(tmpdir(), `hackfred-clipboard-${Date.now()}.txt`);
    writeFileSync(path, text, "utf8");
    return path;
  } catch {
    return null;
  }
}

export async function copyText(renderer: CliRenderer, text: string): Promise<void> {
  if (!text) return;

  const remote = isRemoteSession();
  let systemOk = false;
  let oscOk = false;

  if (!remote) {
    systemOk = await systemCopy(text);
    if (tryOsc52(renderer, text)) oscOk = true;
  } else {
    oscOk = tryOsc52(renderer, text);
    if (!oscOk) systemOk = await systemCopy(text);
  }

  if (systemOk) {
    showToast("Testo copiato negli appunti", "success", 1800);
    return;
  }
  if (oscOk) {
    showToast(
      remote
        ? "Copia inviata al terminale (OSC52): se non funziona, usa la selezione del terminale"
        : "Copia inviata al terminale (OSC52), appunti di sistema non disponibili",
      "warning",
      3200,
    );
    return;
  }

  const path = saveToTempFile(text);
  if (path) {
    showToast(`Appunti non disponibili: testo salvato in ${path}`, "error", 6000);
  } else {
    showToast("Copia negli appunti non riuscita", "error");
  }
}

export function setupCopyOnSelect(renderer: CliRenderer) {
  renderer.on("selection", (sel: { getSelectedText(): string } | null) => {
    const text = sel?.getSelectedText?.() ?? "";
    if (text.trim()) void copyText(renderer, text);
  });
}
