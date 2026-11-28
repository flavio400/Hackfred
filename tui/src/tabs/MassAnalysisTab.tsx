import React, { useState } from "react";
import { useKeyboard } from "@opentui/react";
import { api } from "../lib/api";
import { apiErrorText } from "../lib/api";
import { usePolling } from "../lib/useListNav";
import { Panel, StatusLine } from "../components/Panel";
import { EmptyState } from "../components/DataViews";
import { showToast } from "../lib/toast";
import { theme } from "../lib/theme";

interface MassRun {
  id: string;
  directory: string;
  status: string;
  current_index: number;
  total_files: number;
  nodes_created: number;
  current_file?: string;
  error_message?: string | null;
  recursive?: boolean;
  hunt_id?: string | null;
  final_report?: string | null;
  final_report_partial?: boolean;
}

export function MassAnalysisTab(props: { active: boolean }) {
  const [path, setPath] = useState("");
  const [recursive, setRecursive] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [reportId, setReportId] = useState<string | null>(null);
  const { data, refresh } = usePolling(() => api.get<{ runs: MassRun[] }>("/mass-analysis"), [], 4000);
  const runs = data?.runs || [];

  useKeyboard((key) => {
    if (!props.active) return;
    if (key.name === "r") refresh();
  });

  const start = async () => {
    const p = path.trim();
    if (!p) {
      showToast("Inserisci una directory", "error", 3000);
      setError("directory mancante");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.post("/mass-analyze", { directory: p, recursive });
      showToast("Mass analysis avviata", "success", 3000);
      setPath("");
      setError(null);
      refresh();
    } catch (e: any) {
      const msg = apiErrorText(e);
      setError(msg);
      showToast(msg, "error", 3000);
    } finally {
      setBusy(false);
    }
  };

  const stop = async (id: string) => {
    try { await api.post(`/mass-analysis/${id}/stop`); refresh(); } catch (e: any) { setError(apiErrorText(e)); }
  };
  const cont = async (id: string) => {
    try { await api.post(`/mass-analysis/${id}/continue`); refresh(); } catch (e: any) { setError(apiErrorText(e)); }
  };

  return (
    <Panel title="Mass Analysis">
      <StatusLine error={error} info={error ? null : "r refresh"} />
      <box style={{ flexDirection: "row", gap: 1 }}>
        <input
          value={path}
          onInput={(v: string) => setPath(v)}
          onSubmit={start}
          focused={props.active}
          placeholder="directory"
          textColor={theme.text}
        />
        <box onMouseDown={() => { if (!busy) void start(); }}>
          <text fg={theme.text}>{busy ? "[…]" : "[Start]"}</text>
        </box>
        <box onMouseDown={() => setRecursive((r) => !r)}>
          <text fg={theme.text}>{recursive ? "[recursive: on]" : "[recursive: off]"}</text>
        </box>
      </box>
      {runs.length === 0 ? <EmptyState label="Nessuna run" /> : runs.map((r) => (
        <box key={r.id} style={{ flexDirection: "row", gap: 1 }}>
          <text>mass_id:{r.id} {r.status} {r.current_index}/{r.total_files} nodes:{r.nodes_created}{r.current_file ? "  → " + String(r.current_file).split("/").pop() : ""}{r.error_message ? "  ERR: " + r.error_message : ""}</text>
          <box onMouseDown={() => stop(r.id)}><text fg={theme.text}>[Stop]</text></box>
          <box onMouseDown={() => cont(r.id)}><text fg={theme.text}>[Continue]</text></box>
          <box onMouseDown={() => setReportId(r.id)}><text fg={theme.text}>[Report finale]</text></box>
        </box>
      ))}
      {reportId ? (
        <box style={{ flexDirection: "column", marginTop: 1 }}>
          <text fg={theme.accentText}>Report finale</text>
          {(() => {
            const r = runs.find((x) => x.id === reportId);
            if (!r || !r.final_report) return <text fg={theme.textMuted}>report finale non ancora disponibile</text>;
            return <text>{r.final_report}</text>;
          })()}
        </box>
      ) : null}
    </Panel>
  );
}