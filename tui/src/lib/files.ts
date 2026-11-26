import { mkdirSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { api } from "./api";

export function downloadDir(): string {
  const dir = process.env.TUI_DOWNLOAD_DIR?.trim() || join(homedir(), "Downloads", "pentest-tui");
  mkdirSync(dir, { recursive: true });
  return dir;
}

export async function downloadTo(apiPath: string, filename: string, dir = downloadDir()): Promise<string> {
  const data = await api.getBuffer(apiPath);
  mkdirSync(dir, { recursive: true });
  const target = join(dir, filename.replace(/[\\/]/g, "_"));
  writeFileSync(target, data);
  return target;
}

export function openExternal(path: string) {
  const cmd = process.platform === "darwin" ? "open" : process.platform === "win32" ? "explorer" : "xdg-open";
  Bun.spawn([cmd, path], { stdout: "ignore", stderr: "ignore", stdin: "ignore" });
}

export function tmpDir(): string {
  return join(tmpdir(), "pentest-tui");
}
