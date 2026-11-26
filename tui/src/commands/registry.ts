import type { Hint } from "../lib/hints";

export interface CommandContext {
  area: string;
  section: string;
  [k: string]: any;
}

export interface Command {
  id: string;
  label: string;
  keys: string[];
  group: string;
  when?: (ctx: CommandContext) => boolean;
  run: (ctx: CommandContext) => void;
}

const registry: Command[] = [];

export function registerCommand(cmd: Command) { registry.push(cmd); }
export function registerCommands(cmds: Command[]) { cmds.forEach(registerCommand); }
export function allCommands(): Command[] { return registry.slice(); }
export function commandsFor(ctx: CommandContext): Command[] {
  return registry.filter((c) => (c.when ? c.when(ctx) : true));
}
export function findCommandByKey(ctx: CommandContext, key: string): Command | undefined {
  return commandsFor(ctx).find((c) => c.keys.includes(key));
}

// Hint generation from registry
export function hintsFromCommands(ctx: CommandContext): Hint[] {
  const out: Hint[] = [];
  for (const c of commandsFor(ctx)) {
    if (!c.keys.length) continue;
    out.push([c.keys[0], c.label]);
  }
  return out;
}

// Key matching helper (pure)
export function keyEventToString(ev: any): string {
  if (!ev) return "";
  const parts: string[] = [];
  if (ev.ctrl) parts.push("Ctrl");
  if (ev.meta || ev.option) parts.push("Alt");
  if (ev.shift) parts.push("Shift");
  const name = ev.name || ev.sequence || "";
  if (name) parts.push(name.length === 1 ? name : name);
  return parts.join("+");
}

export function matchesKey(ev: any, key: string): boolean {
  // normalize simple
  const k = key.toLowerCase();
  if (k === "invio" || k === "enter" || k === "return") return ev?.name === "return" || ev?.name === "enter";
  if (k === "esc" || k === "escape") return ev?.name === "escape";
  if (k === "tab") return ev?.name === "tab";
  if (k.startsWith("ctrl+")) {
    const ch = k.slice(5);
    return !!ev?.ctrl && (ev?.name === ch || ev?.sequence === ch);
  }
  if (k.startsWith("alt+")) {
    const ch = k.slice(4);
    return (ev?.meta || ev?.option) && (ev?.name === ch || ev?.sequence === ch);
  }
  // single char
  if (k.length === 1) return ev?.sequence === k || ev?.name === k;
  return false;
}
