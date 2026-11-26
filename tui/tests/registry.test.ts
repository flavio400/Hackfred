import { describe, expect, test } from "bun:test";
import { registerCommand, commandsFor, findCommandByKey, matchesKey, keyEventToString } from "../src/commands/registry";

describe("registry", () => {
  test("filtra per when", () => {
    registerCommand({ id: "a", label: "A", keys: ["a"], group: "g", when: (ctx) => ctx.area === "mission", run: () => {} });
    const ctx = { area: "mission", section: "x" };
    expect(commandsFor(ctx).some((c) => c.id === "a")).toBe(true);
    const ctx2 = { area: "findings", section: "x" };
    expect(commandsFor(ctx2).some((c) => c.id === "a")).toBe(false);
  });
  test("find by key", () => {
    registerCommand({ id: "b", label: "B", keys: ["b"], group: "g", run: () => {} });
    const ctx = { area: "mission", section: "x" };
    expect(findCommandByKey(ctx, "b")?.id).toBe("b");
  });
});

describe("matchesKey", () => {
  test("char e ctrl", () => {
    expect(matchesKey({ sequence: "a", name: "a" }, "a")).toBe(true);
    expect(matchesKey({ ctrl: true, name: "k" }, "Ctrl+K")).toBe(true);
    expect(matchesKey({ name: "escape" }, "Esc")).toBe(true);
    expect(matchesKey({ name: "return" }, "Invio")).toBe(true);
  });
});