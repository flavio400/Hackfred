import { describe, expect, test } from "bun:test";
import { resolveInput } from "../src/commands/catalog";
import { chatEndpointFor } from "../src/lib/chat";

describe("resolveInput", () => {
  test("viste esatte", () => {
    const views = ["/hunts", "/approvals", "/chains", "/events", "/status", "/dashboard", "/report", "/digest", "/capabilities", "/sitemap", "/ops", "/scan", "/pipeline", "/techniques", "/drafts", "/scope", "/files", "/identities", "/mass"];
    for (const c of views) {
      const r = resolveInput(c);
      expect(r.kind).toBe("view");
    }
  });

  test("help è action", () => {
    expect(resolveInput("/help").kind).toBe("action");
  });

  test("collisioni di prefisso", () => {
    expect(resolveInput("/pipeline").kind).toBe("view");
    expect(resolveInput("/pipelines").kind).not.toBe("view");
    expect(resolveInput("/hunts").kind).toBe("view");
    // hunt-url-x non è vista, passa come chat/agent
    const r = resolveInput("/hunt-url-https://x");
    expect(r.kind === "chat" || r.kind === "agent").toBe(true);
    expect(resolveInput("/mass").kind).toBe("view");
  });

  test("alias /hunt", () => {
    expect(resolveInput("/hunt https://x")).toEqual({ kind: "agent", message: "/hunt-url-https://x" });
    expect(resolveInput("/hunt from 42")).toEqual({ kind: "agent", message: "/hunt-from-42" });
    expect(resolveInput("/hunt from all")).toEqual({ kind: "agent", message: "/hunt-from-all" });
    expect(resolveInput("/hunt continue 7")).toEqual({ kind: "agent", message: "/hunt-continue-7" });
    expect(resolveInput("/hunt stop 7")).toEqual({ kind: "agent", message: "/hunt-stop-7" });
  });

  test("alias /analyze", () => {
    expect(resolveInput("/analyze all")).toEqual({ kind: "agent", message: "/analyze-all" });
    expect(resolveInput("/analyze 5")).toEqual({ kind: "agent", message: "/analyze-5" });
    expect(resolveInput("/analyze dump 9")).toEqual({ kind: "agent", message: "/analyze-dump-9" });
    expect(resolveInput("/analyze js 9")).toEqual({ kind: "agent", message: "/analyze-js-9" });
  });

  test("alias /mass", () => {
    expect(resolveInput("/mass /tmp/x")).toEqual({ kind: "agent", message: "/mass-analyze-/tmp/x" });
    expect(resolveInput("/mass stop 3")).toEqual({ kind: "agent", message: "/stop-mass-analysis-3" });
    expect(resolveInput("/mass continue 3")).toEqual({ kind: "agent", message: "/continue-mass-analysis-3" });
    expect(resolveInput("/mass").kind).toBe("view");
  });

  test("backend command passa invariato", () => {
    const r = resolveInput("/pipelines");
    expect(r.kind === "agent" || r.kind === "chat").toBe(true);
    if (r.kind === "agent" || r.kind === "chat") {
      const msg = r.kind === "agent" ? r.message : r.text;
      expect(msg).toBe("/pipelines");
    }
  });

  test("alias tradotti → endpoint atteso", () => {
    const cases: [string, string][] = [
      ["/hunt https://x", "/hunts/chat"],
      ["/hunt from 42", "/hunts/chat"],
      ["/hunt continue 7", "/hunts/chat"],
      ["/hunt stop 7", "/hunts/chat"],
      ["/mass /tmp/x", "/hunts/chat"],
      ["/mass stop 3", "/hunts/chat"],
      ["/mass continue 3", "/hunts/chat"],
      ["/analyze all", "/analyze/chat"],
      ["/analyze 5", "/analyze/chat"],
      ["/analyze dump 9", "/analyze/chat"],
      ["/analyze js 9", "/analyze/chat"],
    ];
    for (const [input, ep] of cases) {
      const r = resolveInput(input);
      const msg = r.kind === "agent" ? r.message : (r.kind === "chat" ? r.text : "");
      expect(chatEndpointFor(msg)).toBe(ep);
    }
  });

  test("testo libero è chat", () => {
    expect(resolveInput("hello world")).toEqual({ kind: "chat", text: "hello world" });
  });
});