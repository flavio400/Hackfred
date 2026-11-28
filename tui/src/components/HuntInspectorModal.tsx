import React, { useEffect, useRef, useState } from "react";
import { api, apiErrorText } from "../lib/api";
import { emitBus } from "../lib/bus";
import { fmtTime } from "../lib/format";
import { closeModal, openModal, isTopModal } from "../lib/modal";
import { showToast } from "../lib/toast";
import { theme, statusColor } from "../lib/theme";
import { useWsEvent } from "../lib/useListNav";
import { useKeyboard } from "@opentui/react";
import { ModalFrame, confirmYN, useModalKeys } from "./Modal";
import { closeDrill } from "../lib/drill";
import { modalOpenNow } from "../lib/modal";

// Non replicato qui: l'apertura del pannello di ragionamento (reasoningSidebar.open,

const TERMINAL = new Set(["done", "error", "stopped"]);
const CONTINUABLE = new Set([
  "paused",
  "error",
  "stopped",
  "done",
  "awaiting_operation",
  "awaiting_batch_approval",
]);
const ATTACHABLE_KINDS = new Set(["http_dump", "js_library"]);
const CP_ROWS = 3;
const FILE_ROWS = 3;
const SUMMARY_PREVIEW = 220;
const SUMMARY_EXPANDED_MAX_LINES = 20;

interface Hunt {
  id: string;
  status: string;
  target?: string;
  origin?: string;
  origin_ref?: string;
  iteration?: number;
  attached_file_ids?: string[];
  updated_at?: number;
}
interface Checkpoint {
  id: string;
  iteration?: number;
  summary?: string;
  created_at?: number;
}
interface FileRec {
  id: string;
  filename: string;
  kind: string;
}
interface Debrief {
  iteration?: number;
  checkpoints_count?: number;
  tool_coverage?: { tools_never_called?: { recon?: string[]; offensive?: string[] } };
  attack_vectors?: { total?: number; by_status?: Record<string, number> };
}
const VECTOR_LABEL: Record<string, string> = { open: "aperti", testing: "in test", confirmed: "confermati", dead_end: "vicoli ciechi" };

interface Telemetry {
  total_llm_calls?: number;
  llm_calls_per_hunt?: Record<string, number>;
}

function telemetryText(t: Telemetry | null): string {
  if (!t) return "…";
  const roles = Object.entries(t.llm_calls_per_hunt || {}).filter(([, n]) => n > 0);
  return `${t.total_llm_calls ?? "?"}${roles.length ? "  (" + roles.map(([r, n]) => `${r}: ${n}`).join(" · ") + ")" : ""}`;
}

function HuntInspectorBody(props: { id: () => number; huntId: string; drill?: boolean; onClose?: () => void }) {
  const huntId = props.huntId;
  const close = () => (props.onClose ? props.onClose() : closeModal(props.id()));
  const [hunt, setHunt] = useState<Hunt | null>(null);
  const [checkpoints, setCheckpoints] = useState<Checkpoint[]>([]);
  const [telemetry, setTelemetry] = useState<Telemetry | null>(null);
  const [files, setFiles] = useState<FileRec[]>([]);
  const [debrief, setDebrief] = useState<Debrief | null | "none">(null);
  const [massId, setMassId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null); // etichetta dell'azione in corso
  const [loaded, setLoaded] = useState(false);
  const [zone, setZone] = useState<"cp" | "files">("cp");
  const [cpIdx, setCpIdx] = useState(0);
  const [fileIdx, setFileIdx] = useState(0);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const load = async () => {
    try {
      const d = await api.get<{ hunt: Hunt; checkpoints: Checkpoint[]; mass_id?: string | null }>(`/hunts/${huntId}`);
      if (!alive.current) return;
      setHunt(d.hunt);
      setCheckpoints(d.checkpoints || []);
      setMassId(d.mass_id ?? null);
      setError(null);
    } catch (e) {
      if (alive.current) setError("Errore nel caricare la hunt: " + apiErrorText(e));
    } finally {
      if (alive.current) setLoaded(true);
    }
    api.get<Telemetry>(`/hunts/${huntId}/telemetry`).then((t) => alive.current && setTelemetry(t)).catch(() => {});
    api.get<Debrief>(`/hunts/${huntId}/debrief`).then((d) => alive.current && setDebrief(d)).catch(() => alive.current && setDebrief("none"));
    api.get<{ files: FileRec[] }>("/files").then((d) => alive.current && setFiles(d.files || [])).catch(() => {});
  };

  useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 6000);
    return () => clearInterval(t);
  }, []);

  useWsEvent((ev) => {
    if (ev.type === "hunt_telemetry") {
      if (ev.hunt_id === huntId) setTelemetry(ev as Telemetry);
      return;
    }
    if (ev.type === "hunt_reasoning" || ev.type === "hunt_console_update") return;
    if (ev.type === "hunt_list_update" || ev.type === "hunt_segment_done" || (ev.type.startsWith("hunt_") && ev.hunt_id === huntId)) void load();
  }, [huntId]);

  const terminal = hunt ? TERMINAL.has(hunt.status) : true;
  const canContinue = !!hunt && CONTINUABLE.has(hunt.status);
  const canStop = !!hunt && !terminal;
  const sortedCps = [...checkpoints].sort((a, b) => (b.iteration || 0) - (a.iteration || 0));
  const attachable = files.filter((f) => ATTACHABLE_KINDS.has(f.kind));
  const attachedNames = (hunt?.attached_file_ids || []).map((id) => files.find((f) => f.id === id)?.filename ?? id);
  const cp = sortedCps[Math.min(cpIdx, Math.max(0, sortedCps.length - 1))];
  const file = attachable[Math.min(fileIdx, Math.max(0, attachable.length - 1))];

  const afterAction = () => {
    emitBus("hunts:refresh");
    void load();
  };

  const doContinue = async (checkpoint?: Checkpoint) => {
    if (busy || !hunt) return;
    if (checkpoint) {
      const ok = await confirmYN("Riprendere dal checkpoint?", [`Hunt ${huntId} · iterazione ${checkpoint.iteration ?? "?"}`, "La hunt verrà ripresa da questo checkpoint."]);
      if (!ok) return;
    }
    setBusy(checkpoint ? "ripresa dal checkpoint…" : "ripresa in corso…");
    setError(null);
    const isMass = hunt?.origin === "mass_analysis";
    const massEndpoint = `/mass-analysis/${massId || huntId}`;
    try {
      const result = await api.post<{ status?: string; error?: string }>(
        isMass ? `${massEndpoint}/continue` : `/hunts/${huntId}/continue`,
        checkpoint ? { checkpoint_id: checkpoint.id } : undefined,
      );
      if (result?.status === "error") showToast("Errore: " + result.error, "error");
      else showToast(checkpoint ? `Hunt ripresa dal checkpoint (stato: ${result?.status || "in corso"})` : `Hunt ripresa (stato: ${result?.status || "in corso"})`, "success", 3000);
    } catch (e) {
      if (alive.current) setError("Errore: " + apiErrorText(e));
      showToast("Errore: " + apiErrorText(e), "error");
    } finally {
      if (alive.current) setBusy(null);
      afterAction();
    }
  };

  const doStop = async () => {
    if (busy || !hunt) return;
    const ok = await confirmYN("Fermare la hunt?", [`${huntId}${hunt.target ? " · " + hunt.target : ""}`, "L'agente verrà interrotto."], true);
    if (!ok) return;
    setBusy("arresto in corso…");
    setError(null);
    const isMass = hunt.origin === "mass_analysis";
    try {
      if (isMass) {
        await api.post(`/mass-analysis/${massId || huntId}/stop`);
        showToast("Mass analysis fermata", "success", 2000);
      } else {
        await api.post(`/hunts/${huntId}/stop`);
        showToast("Hunt fermata", "success", 2000);
      }
    } catch (e) {
      if (alive.current) setError("Errore: " + apiErrorText(e));
    } finally {
      if (alive.current) setBusy(null);
      afterAction();
    }
  };

  const doAttach = async () => {
    if (busy || !file) return;
    setBusy("associo il file…");
    setError(null);
    try {
      await api.post(`/hunts/${huntId}/files`, { file_id: file.id });
      if (alive.current) setInfo("File associato.");
      showToast("File associato alla hunt", "success", 2500);
    } catch (e) {
      if (alive.current) setError("Errore: " + apiErrorText(e));
    } finally {
      if (alive.current) setBusy(null);
      afterAction();
    }
  };

  useKeyboard((key) => {
    if (!props.drill && !isTopModal(props.id())) return;
    if (props.drill && modalOpenNow()) return;
    // eslint-disable-next-line no-fallthrough
    if (key.name === "escape" || key.sequence === "q") return close();
    if (key.name === "tab") return setZone((z) => (z === "cp" ? "files" : "cp"));
    if (key.sequence === "c" && canContinue) return void doContinue();
    if (key.sequence === "s" && canStop) return void doStop();
    if (key.sequence === "r" && zone === "cp" && cp) return void doContinue(cp);
    if (key.sequence === "e" && zone === "cp" && cp) return setExpanded((x) => ({ ...x, [cp.id]: !x[cp.id] }));
    if (key.name === "return") {
      if (zone === "cp" && cp) void doContinue(cp);
      else if (zone === "files" && !terminal) void doAttach();
      return;
    }
    if (key.sequence === "a" && zone === "files" && !terminal) return void doAttach();
    const down = key.name === "down" || key.sequence === "j";
    const up = key.name === "up" || key.sequence === "k";
    if (zone === "cp") {
      if (down) setCpIdx((i) => Math.min(sortedCps.length - 1, i + 1));
      else if (up) setCpIdx((i) => Math.max(0, i - 1));
    } else {
      if (down) setFileIdx((i) => Math.min(attachable.length - 1, i + 1));
      else if (up) setFileIdx((i) => Math.max(0, i - 1));
    }
  });

  const kv = (k: string, v: React.ReactNode) => (
    <text>
      <span fg={theme.textDim}>{(k + ":").padEnd(28)}</span>
      {v}
    </text>
  );

  const cpPos = Math.min(cpIdx, Math.max(0, sortedCps.length - 1));
  const cpStart = Math.max(0, Math.min(cpPos - Math.floor(CP_ROWS / 2), sortedCps.length - CP_ROWS));
  const filePos = Math.min(fileIdx, Math.max(0, attachable.length - 1));
  const fileStart = Math.max(0, Math.min(filePos - Math.floor(FILE_ROWS / 2), attachable.length - FILE_ROWS));

  return (
    <ModalFrame title={`Inspector hunt — ${huntId}`} width={112}>
      {!loaded ? <text fg={theme.textMuted}>caricamento…</text> : null}
      {hunt ? (
        <>
          {kv("stato", <span fg={statusColor(hunt.status)}>[{hunt.status.toUpperCase()}]</span>)}
          {hunt.origin === "mass_analysis" ? kv("tipo", "Mass analysis") : null}
          {hunt.origin === "mass_analysis" ? kv("mass_id", massId ?? "-") : null}
          {kv("origine", `${hunt.origin ?? "-"} · ${hunt.origin_ref ?? "-"}`)}
          {kv("target", hunt.target ?? "-")}
          {kv("iterazione", String(hunt.iteration ?? "-"))}
          {kv("checkpoint", String(checkpoints.length))}
          {kv("file associati", attachedNames.length ? attachedNames.join(", ") : "-")}
          {kv("aggiornata", hunt.updated_at ? fmtTime(hunt.updated_at) : "-")}
          {kv("chiamate LLM (questa hunt)", telemetryText(telemetry))}
          <text>
            {canContinue ? <span fg={theme.success}>[c] Riprendi  </span> : null}
            {canStop ? <span fg={theme.danger}>[s] Ferma  </span> : null}
            {!canContinue && !canStop ? <span fg={theme.textMuted}>hunt conclusa: nessuna azione diretta</span> : null}
          </text>
          <text> </text>

          <text fg={theme.accentText}>Coverage debrief</text>
          {debrief === null ? <text fg={theme.textMuted}>  …</text> : debrief === "none" ? <text fg={theme.textMuted}>  nessun debrief disponibile</text> : (() => {
            const nc = debrief.tool_coverage?.tools_never_called || {};
            const never = [...(nc.recon || []), ...(nc.offensive || [])];
            const vec = Object.entries(debrief.attack_vectors?.by_status || {}).filter(([, n]) => n > 0).map(([k, n]) => `${VECTOR_LABEL[k] || k}: ${n}`).join(" · ");
            return (
              <>
                {kv("iterazione / checkpoint", `${debrief.iteration ?? "-"} / ${debrief.checkpoints_count ?? "-"}`)}
                {kv("tool mai invocati", never.length ? never.join(", ") : "nessuno")}
                {kv(`vettori (${debrief.attack_vectors?.total ?? 0})`, vec || "nessun vettore")}
              </>
            );
          })()}
          <text> </text>

          <text fg={zone === "cp" ? theme.accentText : theme.textDim}>
            Checkpoint ({sortedCps.length}){zone === "cp" ? " ◀" : ""}
          </text>
          {sortedCps.length === 0 ? <text fg={theme.textMuted}>  nessun checkpoint</text> : null}
          {cpStart > 0 ? <text fg={theme.textMuted}>  ↑ {cpStart} più recenti</text> : null}
          {sortedCps.slice(cpStart, cpStart + CP_ROWS).map((c, i) => {
            const sel = cpStart + i === cpPos;
            const summary = (c.summary || "").trim();
            const open = !!expanded[c.id];
            let body = summary;
            if (open) {
              const ls = summary.split("\n");
              body = ls.slice(0, SUMMARY_EXPANDED_MAX_LINES).join("\n") + (ls.length > SUMMARY_EXPANDED_MAX_LINES ? "\n…" : "");
            } else if (summary.length > SUMMARY_PREVIEW) body = summary.slice(0, SUMMARY_PREVIEW) + "…";
            return (
              <box key={c.id} onMouseDown={() => { setZone("cp"); setCpIdx(cpStart + i); }} style={{ flexDirection: "column", backgroundColor: sel && zone === "cp" ? theme.bgInputFocused : undefined }}>
                <text fg={sel ? theme.accentText : theme.text}>
                  {sel ? "❯ " : "  "}iterazione {c.iteration ?? "?"} <span fg={theme.textMuted}>· {fmtTime(c.created_at)}</span>
                  {summary.length > SUMMARY_PREVIEW ? <span fg={theme.textMuted}>  [e] {open ? "comprimi" : "mostra tutto"}</span> : null}
                </text>
                <text fg={theme.textDim}>{"    " + (body || "(nessun riepilogo)").replace(/\n/g, "\n    ")}</text>
              </box>
            );
          })}
          {cpStart + CP_ROWS < sortedCps.length ? <text fg={theme.textMuted}>  ↓ {sortedCps.length - cpStart - CP_ROWS} più vecchi</text> : null}
          <text> </text>

          {!terminal ? (
            <>
              <text fg={zone === "files" ? theme.accentText : theme.textDim}>
                Associa file alla hunt (http_dump / js_library){zone === "files" ? " ◀" : ""}
              </text>
              {attachable.length === 0 ? <text fg={theme.textMuted}>  — nessun file http_dump/js_library caricato —</text> : null}
              {attachable.slice(fileStart, fileStart + FILE_ROWS).map((f, i) => (
                <text key={f.id} fg={fileStart + i === filePos ? (zone === "files" ? theme.accentText : theme.text) : theme.textDim} onMouseDown={() => { setZone("files"); setFileIdx(fileStart + i); }}>
                  {fileStart + i === filePos ? "❯ " : "  "}
                  {f.filename} ({f.id}) <span fg={theme.textMuted}>[{f.kind}]</span>
                </text>
              ))}
            </>
          ) : null}
        </>
      ) : null}
      <text fg={error ? theme.danger : busy ? theme.warning : theme.success}>{error ? "⚠ " + error : busy ? busy : info ? theme.icon.ok + " " + info : " "}</text>
      <text>
        <span fg={theme.textDim}>Tab</span> <span fg={theme.textMuted}>checkpoint ↔ file</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>↑/↓</span> <span fg={theme.textMuted}>scegli</span><span fg={theme.subtle}> · </span>
        <span fg={theme.success}>r/Invio</span> <span fg={theme.textMuted}>riprendi da qui / associa</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>Esc</span> <span fg={theme.textMuted}>chiudi</span>
      </text>
    </ModalFrame>
  );
}

import { openDrill } from "../lib/drill";
export function openHuntInspector(huntId: string) {
  openDrill(<HuntInspectorBody id={() => -1} huntId={huntId} drill onClose={closeDrill} />);
}
