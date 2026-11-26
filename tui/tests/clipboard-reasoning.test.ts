import { describe, expect, test } from "bun:test";
import { setupPaste } from "../src/lib/paste";
import {
  applyReasoningEvent,
  buildChatReasoning,
  getReasoningSnapshot,
} from "../src/lib/reasoning";

describe("paste nella TUI", () => {
  test("inserisce il testo incollato nell'editor focalizzato", () => {
    const inserted: string[] = [];
    const handlers: Array<(ev: any) => void> = [];
    const renderer: any = {
      keyInput: {
        on: (_name: string, fn: (ev: any) => void) => handlers.push(fn),
      },
      currentFocusedEditor: { insertText: (t: string) => inserted.push(t) },
    };

    setupPaste(renderer);
    expect(handlers).toHaveLength(1);

    let prevented = 0;
    handlers[0]({
      bytes: Buffer.from("GET /a HTTP/1.1\r\nHost: ex.com\r\n\r\nbody"),
      preventDefault: () => prevented++,
    });

    expect(inserted).toEqual(["GET /a HTTP/1.1\nHost: ex.com\n\nbody"]);
    expect(prevented).toBe(1);
  });

  test("senza editor focalizzato non inserisce nulla", () => {
    const inserted: string[] = [];
    const handlers: Array<(ev: any) => void> = [];
    const renderer: any = {
      keyInput: { on: (_n: string, fn: (ev: any) => void) => handlers.push(fn) },
      currentFocusedEditor: null,
    };

    setupPaste(renderer);
    handlers[0]({ bytes: Buffer.from("x"), preventDefault: () => {} });
    expect(inserted).toEqual([]);
  });
});

describe("pannello reasoning", () => {
  test("riceve il reasoning dell'orchestratore e dei sub-agenti", () => {
    applyReasoningEvent({ type: "agent_reasoning", text: "penso" });
    applyReasoningEvent({ type: "chat_update" });
    applyReasoningEvent({ type: "agent_event", kind: "subagent_start", agent: "analisi" });
    applyReasoningEvent({ type: "agent_event", kind: "subagent_reasoning", text: "approfondisco" });

    const { orchestrator } = getReasoningSnapshot();
    expect(orchestrator.text).toContain("penso");
    expect(orchestrator.text).toContain("── analisi ──\napprofondisco");
    expect(orchestrator.status).toBe("running");
  });

  test("riceve e separa il reasoning delle hunt", () => {
    applyReasoningEvent({ type: "hunt_start", hunt_id: "h1" });
    applyReasoningEvent({ type: "hunt_reasoning", hunt_id: "h1", text: "A " });
    applyReasoningEvent({ type: "hunt_reasoning", hunt_id: "h1", text: "B" });
    applyReasoningEvent({ type: "hunt_reasoning", hunt_id: "h2", text: "C" });
    applyReasoningEvent({ type: "hunt_done", hunt_id: "h1" });

    const { hunts } = getReasoningSnapshot();
    expect(hunts.h1.text).toBe("A B");
    expect(hunts.h1.status).toBe("done");
    expect(hunts.h2.text).toBe("C");
    expect(hunts.h2.status).toBe("running");
  });

  test("ignora eventi hunt senza hunt_id", () => {
    const before = getReasoningSnapshot().hunts;
    applyReasoningEvent({ type: "hunt_reasoning", text: "senza id" });
    expect(getReasoningSnapshot().hunts).toEqual(before);
  });

  test("il feed della chat include insieme orchestratore e hunt", () => {
    applyReasoningEvent({ type: "agent_reasoning", text: "turno chat" });
    applyReasoningEvent({ type: "hunt_reasoning", hunt_id: "hx", text: "ragionamento hunt" });

    const feed = buildChatReasoning();
    expect(feed.text).toContain("[orchestratore]");
    expect(feed.text).toContain("turno chat");
    expect(feed.text).toContain("[hunt hx] ragionamento hunt");
    expect(feed.status).toBe("running");
  });
});
