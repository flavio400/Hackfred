import { describe, expect, test } from "bun:test";
import { AREAS } from "../src/areas";

describe("aree e sezioni", () => {
  test("4 aree nell'ordine atteso", () => {
    expect(AREAS.map((a) => a.id)).toEqual(["mission", "findings", "arsenal", "assets"]);
  });
  test("ogni sezione ha id univoco e un componente", () => {
    const ids = AREAS.flatMap((a) => a.sections.map((s) => s.id));
    expect(new Set(ids).size).toBe(ids.length);
    AREAS.forEach((a) => a.sections.forEach((s) => expect(typeof s.component).toBe("function")));
  });
  test("Stato LLM (health) è raggiungibile", () => {
    expect(AREAS.some((a) => a.sections.some((s) => s.id === "health"))).toBe(true);
  });
  test("21 sezioni in totale (nessuna persa)", () => {
    expect(AREAS.reduce((n, a) => n + a.sections.length, 0)).toBe(21);
  });
});
