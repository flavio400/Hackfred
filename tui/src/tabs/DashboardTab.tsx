import React from "react";
import { api } from "../lib/api";
import { usePolling } from "../lib/useListNav";
import { useTerminalDimensions } from "@opentui/react";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { EmptyState } from "../components/DataViews";
import { Sparkline, StackedBar } from "../ui/Charts";
import { bucketize, breakpoint, type Sev } from "../ui/pure";
import { useGlobalCounters } from "../lib/counters";
import { clip } from "../lib/format";
import { theme } from "../lib/theme";

const CAP_TYPE_SEVERITY: Record<string, string> = {
  rce: "critical", command_injection: "critical", deserialize_untrusted: "critical",
  auth_bypass: "high", credential_leak: "high", priv_esc: "high", sqli_error: "high", sqli_boolean: "high",
  xxe: "high", ssrf: "high", path_traversal: "high", file_write: "high", jwt_forge: "high",
  idor: "medium", file_read: "medium", race_condition: "medium", xss_stored: "medium",
  cors_misconfig: "low",
  open_redirect: "info", info_disclosure: "info",
};
function bar(n: number, max: number, width = 24): string {
  if (!max) return "";
  return "█".repeat(Math.max(n > 0 ? 1 : 0, Math.round((n / max) * width)));
}

interface DashData {
  hunts: any[];
  nodes: any[];
  ops: any[];
  events: any[];
}

function Kpi(props: { label: string; value: string | number; color?: string }) {
  return (
    <Panel flexGrow={1} height={4}>
      <text>
        <b fg={props.color ?? theme.accentText}>{String(props.value)}</b>
      </text>
      <text fg={theme.textMuted}>{props.label}</text>
    </Panel>
  );
}

export function DashboardTab(_props: { active: boolean }) {
  const { width: termW } = useTerminalDimensions();
  const narrow = breakpoint(termW) === "narrow";
  const counters = useGlobalCounters();
  const { data, error, loading } = usePolling<DashData>(
    async () => {
      const [h, n, o, e] = await Promise.all([
        api.get<{ hunts: any[] }>("/hunts"),
        api.get<{ capability_nodes: any[] }>("/capability-nodes"),
        api.get<{ operations: any[] }>("/operations"),
        api.get<{ events: any[] }>("/events?limit=200"),
      ]);
      return { hunts: h.hunts || [], nodes: n.capability_nodes || [], ops: o.operations || [], events: e.events || [] };
    },
    [],
    6000,
  );

  const { data: fc, error: fcError } = usePolling<{ pending?: any[]; analyzing?: any; analyzed?: any[] }>(
    () => api.get("/fast-captures"),
    [],
    7000,
  );
  const fcName = (c: any) => String(c?.source_path || c?.capture_id || "?").split(/[\\/]/).pop();

  const hunts = data?.hunts || [];
  const nodes = data?.nodes || [];
  const ops = data?.ops || [];
  const events = data?.events || [];

  const sev: Record<Sev, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byType: Record<string, number> = {};
  for (const n of nodes) {
    sev[(CAP_TYPE_SEVERITY[n.capability_type] || "info") as Sev]++;
    byType[n.capability_type] = (byType[n.capability_type] || 0) + 1;
  }
  const types = Object.entries(byType).sort((a, b) => b[1] - a[1]).slice(0, 6);

  const pending = ops.filter((o) => o.status === "pending").length;
  const running = ops.filter((o) => o.status === "approved" || o.status === "running").length;
  const doneAll = ops.filter((o) => ["done", "denied", "error", "cancelled"].includes(o.status));
  const ok = ops.filter((o) => o.status === "done").length;
  const successRate = doneAll.length ? Math.round((ok / doneAll.length) * 100) + "%" : "—";

  const toolCounts: Record<string, number> = {};
  const toolTs: number[] = [];
  for (const e of events) {
    if (e.event_type !== "hunt_tool_call") continue;
    const t = e.payload?.tool || "?";
    toolCounts[t] = (toolCounts[t] || 0) + 1;
    if (typeof e.ts === "number") toolTs.push(e.ts);
  }
  const tools = Object.entries(toolCounts).sort((a, b) => b[1] - a[1]).slice(0, 5);
  const toolTotal = Object.values(toolCounts).reduce((a, b) => a + b, 0);
  const huntsRunning = hunts.filter((h) => h.status === "running").length;

  // Chiamate tool nel tempo: 24 intervalli tra la prima chiamata (o -10 min) e adesso
  const nowS = Date.now() / 1000;
  const startS = toolTs.length ? Math.min(nowS - 60, Math.min(...toolTs)) : nowS - 600;
  const series = bucketize(toolTs, narrow ? 16 : 24, startS, nowS);

  // Larghezze responsive per barre e colonne
  const colW = Math.max(24, Math.floor((termW - (narrow ? 5 : 26)) / 2) - 6);
  const barW = Math.max(16, Math.min(50, colW));
  const nameW = Math.max(8, Math.min(18, colW - 12));

  const attention: Array<[string, number]> = [
    ["operazioni in attesa", counters.opsPending],
    ["access-matrix da decidere", counters.matrixPending],
    ["test-batch da decidere", counters.batchPending],
    ["chain proposte", counters.chainsProposed],
  ];

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, gap: 0 }}>
      <box style={{ flexDirection: "row", gap: 1, height: 4, flexShrink: 0 }}>
        <Kpi label="hunt attive" value={huntsRunning} />
        <Kpi label="capability" value={nodes.length} />
        <Kpi label="chiamate tool" value={toolTotal} />
        <Kpi label="successo operazioni" value={successRate} color={doneAll.length && ok / doneAll.length < 0.5 ? theme.warning : theme.success} />
      </box>
      <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
        <box style={{ flexDirection: "column", flexGrow: 1, gap: 0 }}>
          <Panel title="Severità capability" flexGrow={1}>
            <StackedBar counts={sev} width={barW} legend />
            <text fg={theme.textMuted}>── per tipo</text>
            {types.length ? (
              types.map(([t, n]) => (
                <text key={t}>
                  <span fg={theme.text}>{clip(t, nameW).padEnd(nameW)}</span> <span fg={theme.accent}>{bar(n, types[0][1], Math.max(4, barW - nameW - 6))}</span> <span fg={theme.textDim}>{n}</span>
                </text>
              ))
            ) : (
              <EmptyState title="Nessuna capability" description="Le capability compaiono quando una hunt trova qualcosa." action="avvia una hunt dalla Chat con /hunt-url-<url>" />
            )}
          </Panel>
        </box>
        <box style={{ flexDirection: "column", flexGrow: 1, gap: 0 }}>
          <Panel title="Richiede attenzione">
            {attention.every(([, n]) => n === 0) ? (
              <text fg={theme.success}>{theme.icon.ok} niente in attesa</text>
            ) : (
              attention.map(([label, n]) => (
                <text key={label} fg={n > 0 ? theme.warning : theme.textMuted}>
                  {(n > 0 ? theme.icon.warn : theme.icon.idle) + " " + String(n).padStart(2) + "  " + label}
                </text>
              ))
            )}
            {counters.approvals > 0 ? <text fg={theme.accentText}>{theme.icon.sel} apri Mission › Approvazioni (tasto n)</text> : null}
          </Panel>
          <Panel title="Coda e Fast Analysis">
            <text>
              <span fg={theme.statusPending}>in attesa {pending}</span>
              {"   "}
              <span fg={theme.statusRunning}>in corso {running}</span>
              {"   "}
              <span fg={theme.statusDone}>concluse {doneAll.length}</span>
            </text>
            {fcError && !fc ? (
              <text fg={theme.danger}>{theme.icon.warn} fast-capture non raggiungibile</text>
            ) : (
              <>
                <text>
                  <span fg={fc?.analyzing ? theme.statusRunning : theme.textMuted}>{fc?.analyzing ? `${theme.icon.dot} in elaborazione 1` : `${theme.icon.idle} nessuna in elaborazione`}</span>
                  {"   "}
                  <span fg={theme.statusPending}>in coda {(fc?.pending || []).length}</span>
                  {"   "}
                  <span fg={theme.statusDone}>analizzate {(fc?.analyzed || []).length}</span>
                </text>
                {fc?.analyzing ? <text fg={theme.textDim}>{theme.icon.sub} {clip(fcName(fc.analyzing) ?? "", colW)}</text> : null}
              </>
            )}
          </Panel>
          <Panel title="Chiamate tool nel tempo" flexGrow={1}>
            {tools.length ? (
              <>
                <Sparkline values={series} color={theme.accent} />
                {tools.map(([t, n]) => (
                  <text key={t}>
                    <span fg={theme.text}>{clip(t, nameW).padEnd(nameW)}</span> <span fg={theme.accent}>{bar(n, tools[0][1], Math.max(4, barW - nameW - 6))}</span> <span fg={theme.textDim}>{n}</span>
                  </text>
                ))}
              </>
            ) : (
              <EmptyState title="Nessuna chiamata tool" description="Il grafico si popola quando le hunt usano i tool." />
            )}
          </Panel>
        </box>
      </box>
      <StatusLine error={error} loading={loading && !data} />
      <HintBar hints={[["auto", "aggiornamento ogni 6 s"]]} />
    </box>
  );
}
