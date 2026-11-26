import React, { useState } from "react";
import { useKeyboard } from "@opentui/react";
import { api } from "../lib/api";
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
}

export function MassAnalysisTab(props: { active: boolean }) {
  const [path, setPath] = useState("");
  const [error, setError] = useState<string | null>(null);
  const { data, refresh } = usePolling(() => api.get<{ runs: MassRun[] }>("/mass-analysis"), [], 4000);
  const runs = data?.runs || [];

  useKeyboard((key) => {
    if (!props.active) return;
    if (key.name === "r") refresh();
  });

  const start = async () => {
    const p = path.trim();
    if (!p) return;
    try {
      await api.post("/mass-analyze", { directory: p, recursive: false });
      showToast("Mass analysis avviata", "success", 3000);
      setPath("");
      setError(null);
      refresh();
    } catch (e: any) {
      setError(e.message);
    }
  };

  const stop = async (id: string) => {
    try { await api.post(`/mass-analysis/${id}/stop`); refresh(); } catch (e: any) { setError(e.message); }
  };
  const cont = async (id: string) => {
    try { await api.post(`/mass-analysis/${id}/continue`); refresh(); } catch (e: any) { setError(e.message); }
  };

  return (
    <Panel title="Mass Analysis">
      <StatusLine error={error} info={error ? null : "r refresh"} />
      <box style={{ flexDirection: "row", gap: 1 }}>
        <input value={path} onChange={(e: any) => setPath(e.target.value)} placeholder="directory" />
        <box onMouseDown={start}><text fg={theme.text}>[Start]</text></box>
      </box>
      {runs.length === 0 ? <EmptyState label="Nessuna run" /> : runs.map((r) => (
        <box key={r.id} style={{ flexDirection: "row", gap: 1 }}>
          <text>{r.id} {r.status} {r.current_index}/{r.total_files} nodes:{r.nodes_created}{r.current_file ? "  → " + String(r.current_file).split("/").pop() : ""}{r.error_message ? "  ERR: " + r.error_message : ""}</text>
          <box onMouseDown={() => stop(r.id)}><text fg={theme.text}>[Stop]</text></box>
          <box onMouseDown={() => cont(r.id)}><text fg={theme.text}>[Continue]</text></box>
        </box>
      ))}
    </Panel>
  );
}
