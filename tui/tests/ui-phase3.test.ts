import { describe, expect, test } from "bun:test";
import { approvalsTotal, fuzzyFilter, fuzzyScore, hopStates } from "../src/ui/pure";

describe("fuzzyScore", () => {
  test("sottosequenza: match e non match", () => {
    expect(fuzzyScore("hnt", "Hunt")).toBeGreaterThan(0);
    expect(fuzzyScore("xyz", "Hunt")).toBe(-1);
    expect(fuzzyScore("", "qualsiasi")).toBe(0);
  });
  test("consecutivi e inizio parola valgono di più", () => {
    expect(fuzzyScore("chat", "Chat")).toBeGreaterThan(fuzzyScore("chat", "c-h-a-t sparsi"));
  });
});

describe("fuzzyFilter", () => {
  const items = ["Dashboard", "Chat", "Chain", "Report"];
  test("query vuota = ordine originale", () => {
    expect(fuzzyFilter(items, "", (s) => s)).toEqual(items);
  });
  test("filtra e ordina per punteggio", () => {
    const r = fuzzyFilter(items, "cha", (s) => s);
    expect(r).toEqual(["Chat", "Chain"]);
  });
});

describe("hopStates", () => {
  test("radice sempre done; esiti per nodo", () => {
    expect(hopStates(4, ["SUCCESS", "FAILURE"], false)).toEqual(["done", "done", "fail", "todo"]);
  });
  test("primo hop senza esito è current se in corso", () => {
    expect(hopStates(4, ["SUCCESS"], true)).toEqual(["done", "done", "current", "todo"]);
  });
  test("nessun nodo", () => {
    expect(hopStates(0, [], true)).toEqual([]);
  });
});

describe("approvalsTotal", () => {
  test("somma ciò che attende un umano", () => {
    expect(approvalsTotal({ opsPending: 2, matrixPending: 1, batchPending: 0, chainsProposed: 3 })).toBe(6);
  });
});
