import { CHAT_COMMANDS } from "../lib/chat";

export type PromptKind = "chat" | "slash" | "verb" | "palette";

export interface ParsedPrompt {
  kind: PromptKind;
  raw: string;
  text?: string;
  command?: string;
  verb?: string;
  args?: string;
}

const VERBS = ["hunt", "stop", "go", "findings", "mission", "assets", "arsenal", "help", "status"];

export function parsePrompt(input: string): ParsedPrompt {
  const raw = input.trim();
  if (!raw) return { kind: "chat", raw, text: "" };
  if (raw.startsWith(":")) return { kind: "palette", raw, text: raw.slice(1).trim() };
  if (raw.startsWith("/")) return { kind: "slash", raw, command: raw };
  // verbi brevi
  const parts = raw.split(/\s+/);
  const head = parts[0].toLowerCase();
  if (VERBS.includes(head)) {
    return { kind: "verb", raw, verb: head, args: parts.slice(1).join(" ") };
  }
  return { kind: "chat", raw, text: raw };
}

export function autocompletePrompt(input: string): string[] {
  const raw = input.trim();
  if (raw.startsWith("/")) {
    const q = raw.toLowerCase();
    return CHAT_COMMANDS.map((c) => c.cmd).filter((c) => c.toLowerCase().startsWith(q));
  }
  if (!raw) return VERBS;
  const head = raw.split(/\s+/)[0].toLowerCase();
  if (raw.split(/\s+/).length === 1) {
    return VERBS.filter((v) => v.startsWith(head));
  }
  return [];
}

export function isSlashCommand(input: string): boolean {
  return input.trim().startsWith("/");
}
