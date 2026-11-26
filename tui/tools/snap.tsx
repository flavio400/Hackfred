(globalThis as any).IS_REACT_ACT_ENVIRONMENT = false;
// Harness: renderizza la TUI headless con backend simulato e stampa i frame.
// uso: bun tools/snap.tsx <W> <H> <area 1-4> <sezione idx> [colori]
import React from "react";
import { testRender } from "@opentui/react/test-utils";
import { api } from "../src/lib/api";

const now = Math.floor(Date.now() / 1000);
const hunts = [
  { id: "h1", status: "running", target: "https://acme.example.com", iteration: 7, updated_at: now - 12 },
  { id: "h2", status: "paused", target: "https://shop.example.io", iteration: 3, updated_at: now - 400, pending_access_matrix: { matrix_id: "m1", identities: ["admin", "user"], endpoints: ["/orders", "/users"] } },
  { id: "h3", status: "done", target: "https://dev.example.test", iteration: 12, updated_at: now - 9000, pending_test_batch: { candidate_ids: ["c1", "c2"] } },
  { id: "h4", status: "error", target: "https://api.example.org", iteration: 2, updated_at: now - 90000 },
];
const ops = [
  { id: "op1", status: "pending", tool: "ffuf", target: "https://acme.example.com", created_at: now - 100, description: "fuzz /api" },
  { id: "op2", status: "done", tool: "nuclei", target: "https://acme.example.com", created_at: now - 3000 },
];
const chains = [{ id: "ch1", status: "proposed", score: 0.91, path: ["idor", "priv-esc"], summary: "IDOR → admin", created_at: now - 50 }];
const data: Record<string, any> = {
  "/hunts": { hunts }, "/operations": { operations: ops }, "/chains": { chains }, "/batches": { batches: [] },
  "/pipeline-approvals": { approvals: [] }, "/pipelines": { pipelines: [{ name: "recon-basic", steps: [1, 2, 3] }] },
  "/events": { events: Array.from({ length: 30 }, (_, i) => ({ id: String(i), event_type: i % 3 ? "llm_call_end" : "hunt_status", hunt_id: "h1", ts: now - i * 30, payload: { role: "director", model: "x", elapsed_seconds: 2 } })) },
  "/health": { profiles: { main: { ok: true, latency_ms: 120, model: "x" } } },
  "/files": { files: [{ id: "f1", name: "dump.http", kind: "http_dump", size: 1200 }, { id: "f2", name: "app.js", kind: "js_library", size: 90000 }] },
  "/scope": { targets: ["acme.example.com"], in_scope: ["*.acme.example.com"], out_of_scope: [] },
  "/techniques": { techniques: [{ id: "t1", name: "IDOR enumerazione", category: "offensive", severity: "high" }, { id: "t2", name: "Subdomain recon", category: "recon", severity: "info" }] },
  "/identities": { identities: [{ id: "i1", name: "admin", role: "admin" }, { id: "i2", name: "user", role: "user" }] },
};
(globalThis as any).fetch = async (url: string) => {
  const path = String(url).replace(/^https?:\/\/[^/]+/, "").split("?")[0];
  const body = data[path] ?? {};
  return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
};
api.setToken("t", now + 99999);

const [W, H, areaN, secN] = [Number(process.argv[2] || 120), Number(process.argv[3] || 36), Number(process.argv[4] || 1), Number(process.argv[5] || 0)];
const { App } = await import("../src/App");
const setup = await testRender(<App onQuit={() => {}} />, { width: W, height: H });
const { mockInput, renderOnce, captureCharFrame } = setup as any;
await new Promise((r) => setTimeout(r, 300));
await renderOnce();
if (areaN > 1) { mockInput.pressKey(String(areaN)); await new Promise((r) => setTimeout(r, 100)); await renderOnce(); }
for (let i = 0; i < secN; i++) { mockInput.pressKey("]"); await new Promise((r) => setTimeout(r, 50)); await renderOnce(); }
await new Promise((r) => setTimeout(r, 400));
await renderOnce();
console.log(captureCharFrame());
if (process.env.SPANS_OUT) {
  const fr = (setup as any).captureSpans();
  const hex = (c: any) => "#" + [0, 1, 2].map((i) => Math.max(0, Math.min(255, Math.round(c.buffer[i]))).toString(16).padStart(2, "0")).join("");
  const out = fr.lines.map((l: any) => l.spans.map((sp: any) => ({ t: sp.text, f: hex(sp.fg), b: hex(sp.bg), a: sp.attributes })));
  await Bun.write(process.env.SPANS_OUT, JSON.stringify(out));
}
process.exit(0);
