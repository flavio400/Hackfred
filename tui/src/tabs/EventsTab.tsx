import React, { useEffect, useRef, useState } from "react";
import { useKeyboard, useTerminalDimensions } from "@opentui/react";
import { api } from "../lib/api";
import { useListNav, useWsEvent, usePolling } from "../lib/useListNav";
import { relTime, clip } from "../lib/format";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { EmptyState } from "../components/DataViews";
import { Table, type TableColumn } from "../ui/Table";
import { Chip } from "../ui/Chip";
import { highlightCode } from "../components/Markdown";
import { breakpoint } from "../ui/pure";
import { theme } from "../lib/theme";

interface EventEntry {
  id: string;
  ts: number;
  event_type: string;
  hunt_id?: string | null;
  role?: string | null;
  payload?: Record<string, any>;
}

function eventColor(t: string): string {
  if (t === "llm_call_error" || t.startsWith("payload_")) return theme.danger;
  if (t.startsWith("llm_call")) return theme.code;
  if (t.startsWith("hunt_")) return theme.accentText;
  if (t.startsWith("chain_")) return theme.violet;
  if (t === "probe_result") return t.endsWith("_confirmed") ? theme.success : theme.textMuted;
  if (t === "mass_analysis_progress") return theme.code;
  if (t === "agent_event") return theme.warning;
  if (t.startsWith("operation") || t.startsWith("manual_run")) return theme.success;
  return theme.textDim;
}

function summarize(e: EventEntry): string {
  const p = e.payload || {};
  switch (e.event_type) {
    case "llm_call_start":
      return `${p.role || "?"} → ${p.model || "?"} (${p.message_count ?? "?"} msg${p.streaming ? ", streaming" : ""})`;
    case "llm_call_end": {
      const usage = p.usage ? `, ${p.usage.total_tokens ?? "?"} token` : "";
      return `${p.role || "?"} ← ${p.model || "?"} in ${p.elapsed_seconds ?? "?"}s${usage}`;
    }
    case "llm_call_error":
      return `${p.role || "?"} ✕ ${p.error_type || "errore"} dopo ${p.elapsed_seconds ?? "?"}s`;
    case "hunt_tool_call":
      return `hunt ${p.hunt_id || ""}: tool_call ${p.tool || "?"}`;
    case "payload_instantiation_rejected":
    case "payload_instantiation_failed":
      return `payload rifiutato${p.level ? ` (${p.level})` : ""}: ${p.reason || ""}`;
    case "chain_hop":
      return `chain ${p.chain_id || ""}: hop #${p.entry?.hop_index ?? "?"} — ${p.entry?.verification_outcome || "?"}`;
    case "chain_status":
      return `chain ${p.chain_id || ""}: stato → ${p.status || "?"}`;
    case "operation_update":
      return `operazione ${p.operation?.tool_name || "?"} → ${p.operation?.status || "?"}`;
    case "probe_result":
      return `probe ${p.probe_type || "?"} su ${String(p.node_id || "").slice(-8)}: ${p.success ? theme.icon.ok + " " + (p.detail || "ok") : theme.icon.err + " " + (p.detail || "fail")}`;
    case "chain_hop_success":
      return `chain ${p.chain_id || ""}: hop #${p.hop_index ?? "?"} confermato → nodo derivato ${String(p.derived_node_id || "").slice(-8)}`;
    case "chain_proposed":
      return `chain ${p.chain_id || ""} PROPOSTA da hop confermato (tecnica ${p.technique_id || "?"})`;
    case "mass_analysis_progress":
      return `mass analysis ${String(p.run_id || "").slice(-8)}: ${p.current_index ?? "?"}/${p.total_files ?? "?"} file, ${p.nodes_created ?? 0} nodi${p.current_file ? " — " + String(p.current_file).split("/").pop() : ""}${p.status ? " (" + p.status + ")" : ""}`;
    case "agent_event":
      return `sub-agente ${p.agent || "?"}: ${p.kind || "?"}${p.status ? " (" + p.status + ")" : ""}`;
    default:
      if (e.event_type.startsWith("hunt_")) return `hunt ${p.hunt_id || e.hunt_id || ""}`;
      return "";
  }
}

type Focus = "list" | "text" | "hunt";
const PAGE = 200;
const MAX_LIMIT = 2000; // massimo accettato da /events

export function EventsTab(props: { active: boolean }) {
  const [focus, setFocus] = useState<Focus>("list");
  const [textFilter, setTextFilter] = useState("");
  const [huntInput, setHuntInput] = useState("");
  const [huntFilter, setHuntFilter] = useState(""); // applicato su Invio
  const [llmOnly, setLlmOnly] = useState(false);
  const [limit, setLimit] = useState(PAGE);
  const [clearedAt, setClearedAt] = useState(0); // "svuota vista": nasconde ciò che è già stato visto

  const { data, error, loading, refresh } = usePolling(() => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (huntFilter.trim()) q.set("hunt_id", huntFilter.trim());
    if (llmOnly) q.set("type_prefix", "llm_call");
    return api.get<{ events: EventEntry[] }>(`/events?${q}`);
  }, [limit, huntFilter, llmOnly], 10000);
  const needle = textFilter.trim().toLowerCase();
  const all = data?.events || [];
  const events = all
    .filter((e) => e.ts > clearedAt)
    .filter((e) => !needle || e.event_type.toLowerCase().includes(needle) || JSON.stringify(e.payload ?? {}).toLowerCase().includes(needle))
    .sort((a, b) => b.ts - a.ts);
  const canLoadMore = all.length >= limit && limit < MAX_LIMIT;

  // nuovo evento nel log, ma le raffiche (streaming di reasoning, ecc.) non
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useWsEvent(() => {
    if (timer.current) return;
    timer.current = setTimeout(() => {
      timer.current = null;
      refresh();
    }, 1000);
  });
  useEffect(
    () => () => {
      if (timer.current) clearTimeout(timer.current);
    },
    [],
  );

  const { index, setIndex, selected } = useListNav(events, props.active && focus === "list");

  const { width: termW } = useTerminalDimensions();
  const narrow = breakpoint(termW) === "narrow";
  // ora relativa · tipo · hunt · riassunto
  const columns: TableColumn<EventEntry>[] = [
    { key: "ts", header: "ora", width: 4, align: "right", value: (e) => relTime(e.ts), color: () => theme.textDim },
    { key: "event_type", header: "tipo", width: narrow ? 16 : 24, color: (e) => eventColor(e.event_type) },
    { key: "hunt_id", header: "hunt", width: 8, value: (e: EventEntry) => (e.hunt_id ? e.hunt_id.slice(-8) : ""), color: () => theme.id } as TableColumn<EventEntry>,
    { key: "summary", header: "riassunto", width: "flex", value: (e) => summarize(e) },
  ];

  useKeyboard((key) => {
    if (!props.active) return;
    if (focus !== "list") {
      if (key.name === "escape" || key.name === "return") setFocus("list");
      return;
    }
    if (key.sequence === "/") setFocus("text");
    else if (key.sequence === "f") setFocus("hunt");
    else if (key.sequence === "l") setLlmOnly((v) => !v);
    else if (key.sequence === "c") setClearedAt(all.reduce((m, e) => Math.max(m, e.ts), clearedAt));
    else if (key.sequence === "m" && canLoadMore) setLimit((n) => Math.min(MAX_LIMIT, n + PAGE));
    else if (key.sequence === "z") {
      setTextFilter("");
      setHuntInput("");
      setHuntFilter("");
      setLlmOnly(false);
      setClearedAt(0);
    }
  });

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      {/* Filtri come chip cliccabili: LLM (toggle), tipo/testo e hunt (aprono il campo di input) */}
      <box style={{ flexDirection: "row", gap: 1, height: 1, flexShrink: 0 }}>
        <box onMouseDown={() => setLlmOnly((v) => !v)}>
          <Chip label={`${llmOnly ? theme.icon.ok : theme.icon.idle} LLM`} color={llmOnly ? theme.accent : theme.textMuted} variant={llmOnly ? "solid" : "soft"} />
        </box>
        <box onMouseDown={() => setFocus("text")}>
          <Chip label={`tipo: ${textFilter.trim() ? clip(textFilter.trim(), 16) : "tutti"}`} color={textFilter.trim() || focus === "text" ? theme.accent : theme.textMuted} variant={focus === "text" ? "solid" : "soft"} />
        </box>
        <box onMouseDown={() => setFocus("hunt")}>
          <Chip label={`hunt: ${huntFilter.trim() ? clip(huntFilter.trim(), 12) : "tutte"}`} color={huntFilter.trim() || focus === "hunt" ? theme.accent : theme.textMuted} variant={focus === "hunt" ? "solid" : "soft"} />
        </box>
        {textFilter.trim() || huntFilter.trim() || llmOnly ? (
          <box onMouseDown={() => { setTextFilter(""); setHuntInput(""); setHuntFilter(""); setLlmOnly(false); setClearedAt(0); }}>
            <text fg={theme.textMuted}> z azzera</text>
          </box>
        ) : null}
      </box>
      {focus === "text" ? (
        <Panel title="Testo (event_type/payload) · Invio applica" height={3}>
          <input placeholder="testo da cercare" value={textFilter} onInput={setTextFilter} onSubmit={() => setFocus("list")} focused={props.active} textColor={theme.text} />
        </Panel>
      ) : null}
      {focus === "hunt" ? (
        <Panel title="hunt_id · Invio applica" height={3}>
          <input placeholder="id hunt" value={huntInput} onInput={setHuntInput} onSubmit={() => { setHuntFilter(huntInput); setFocus("list"); }} focused={props.active} textColor={theme.text} />
        </Panel>
      ) : null}
      <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
        <Panel title={`Eventi (${events.length}${llmOnly ? ", solo LLM" : ""}${huntFilter ? ", hunt " + huntFilter : ""})`} flexGrow={2}>
          <Table
            columns={columns}
            rows={events}
            selectedIndex={index}
            onSelect={setIndex}
            getKey={(e) => e.id}
            emptyLabel={
              <EmptyState
                title="Nessun evento"
                description="Gli eventi arrivano live appena parte una hunt o una chiamata LLM."
                action="premi z per azzerare i filtri attivi"
              />
            }
          />
        </Panel>
        <Panel title="Dettaglio evento" flexGrow={1}>
          <scrollbox style={{ flexGrow: 1 }}>
            {selected ? (
              <box style={{ flexDirection: "column" }}>
                <text>
                  <span fg={theme.textDim}>tipo:</span>{" "}
                  <span fg={eventColor(selected.event_type)}>{selected.event_type}</span>
                </text>
                <text>
                  <span fg={theme.textDim}>hunt:</span> {selected.hunt_id || "-"}
                </text>
                <text>
                  <span fg={theme.textDim}>ruolo:</span> {selected.role || "-"}
                </text>
                <text fg={theme.textDim}>── payload</text>
                {JSON.stringify(selected.payload ?? {}, null, 2).split("\n").map((line, i) => (
                  <text key={i}>{highlightCode(line)}</text>
                ))}
              </box>
            ) : (
              <EmptyState label="seleziona un evento" />
            )}
          </scrollbox>
        </Panel>
      </box>
      <StatusLine error={error} loading={loading && events.length === 0} info="aggiornamento live via websocket" />
      <HintBar
        hints={[
          ["↑/↓", "naviga"],
          ["/", "testo"],
          ["f", "hunt_id"],
          ["l", "solo LLM"],
          ["c", "svuota vista"],
          ["m", canLoadMore ? `carica altri (${limit}→${Math.min(MAX_LIMIT, limit + PAGE)})` : "carica altri (max)"],
          ["z", "reset filtri"],
        ]}
      />
    </box>
  );
}
