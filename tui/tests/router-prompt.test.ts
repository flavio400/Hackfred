import { describe, expect, test } from "bun:test";
import { parsePrompt, autocompletePrompt } from "../src/prompt/parse";

describe("parsePrompt", () => {
  test("slash", () => {
    expect(parsePrompt("/clear").kind).toBe("slash");
  });
  test("verb", () => {
    const p = parsePrompt("hunt https://x");
    expect(p.kind).toBe("verb");
    expect(p.verb).toBe("hunt");
    expect(p.args).toBe("https://x");
  });
  test("chat", () => {
    expect(parsePrompt("hello").kind).toBe("chat");
  });
  test("palette", () => {
    expect(parsePrompt(":foo").kind).toBe("palette");
  });
  test("autocomplete", () => {
    expect(autocompletePrompt("/cle")).toContain("/clear");
    expect(autocompletePrompt("h")).toContain("hunt");
  });
});