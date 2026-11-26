import React from "react";
import { api } from "../lib/api";
import { useListNav, usePolling } from "../lib/useListNav";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { ListRow, EmptyState } from "../components/DataViews";
import { theme } from "../lib/theme";

interface LlmProfile {
  model?: string;
  base_url?: string;
  reachable: boolean;
  error?: string | null;
}
interface Health {
  status: string; // "ok" | "degraded"
  profiles: Record<string, LlmProfile>;
  failing_profiles?: string[];
  model?: string;
  tools_model?: string;
  analysis_model?: string;
  js_analysis_model?: string;
  hunt_model?: string;
  base_url?: string;
}

const PROFILE_LABELS: Record<string, string> = {
  tools: "Tools (orchestratore)",
  analysis: "Analysis (dump HTTP)",
  js_analysis: "JS Analysis (librerie)",
  ops_analysis: "Ops Analysis (Operazioni)",
  hunt: "Hunt (automatico)",
  payload: "Payload (replay)",
  micro_judge: "Micro-judge (pool)",
};

function statusTone(status: string | undefined): string {
  if (status === "ok") return theme.success;
  if (status === "degraded") return theme.warning;
  return theme.danger;
}

export function HealthTab(props: { active: boolean }) {
  const { data, error, loading } = usePolling(() => api.get<Health>("/health"), [], 15000);

  const entries = Object.entries(data?.profiles || {});
  const { index, setIndex, selected } = useListNav(entries, props.active);
  const [selName, selProfile] = selected ?? [undefined, undefined];

  const failing = data?.failing_profiles || [];
  const summary = !data
    ? "—"
    : data.status === "degraded"
      ? `degradato (${failing.length}/${entries.length} profili giù)`
      : data.status === "ok"
        ? "connesso"
        : data.status;

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
        <Panel title={`Profili LLM (${entries.length})`} flexGrow={2}>
          <text>
            <span fg={theme.textDim}>stato backend:</span>{" "}
            <span fg={statusTone(data?.status)}>● {summary}</span>
          </text>
          {entries.length === 0 ? (
            <EmptyState label={error ? "backend non raggiungibile" : "nessun profilo"} />
          ) : (
            <scrollbox style={{ flexGrow: 1, marginTop: 1 }}>
              <box style={{ flexDirection: "column" }}>
                {entries.map(([name, p], i) => (
                  <ListRow key={name} selected={i === index} onClick={() => setIndex(i)}>
                    <text>
                      <span fg={p.reachable ? theme.success : theme.danger}>●</span>{" "}
                      <span fg={theme.text}>{PROFILE_LABELS[name] || name}</span>{" "}
                      <span fg={theme.textDim}>{p.model || "-"}</span>
                    </text>
                  </ListRow>
                ))}
              </box>
            </scrollbox>
          )}
        </Panel>
        <Panel title="Dettaglio profilo" flexGrow={1}>
          <scrollbox style={{ flexGrow: 1 }}>
            {selName && selProfile ? (
              <box style={{ flexDirection: "column" }}>
                <text fg={theme.accentText}>{PROFILE_LABELS[selName] || selName}</text>
                <text>
                  <span fg={theme.textDim}>modello:</span> {selProfile.model || "-"}
                </text>
                <text>
                  <span fg={theme.textDim}>base_url:</span> {selProfile.base_url || "-"}
                </text>
                <text>
                  <span fg={theme.textDim}>raggiungibile:</span>{" "}
                  <span fg={selProfile.reachable ? theme.success : theme.danger}>
                    {selProfile.reachable ? "sì" : "no"}
                  </span>
                </text>
                {selProfile.error ? <text fg={theme.dangerText}>{selProfile.error}</text> : null}
              </box>
            ) : (
              <EmptyState label="seleziona un profilo" />
            )}
          </scrollbox>
        </Panel>
      </box>
      <StatusLine error={error} loading={loading && !data} info={data?.base_url ? `LLM base_url: ${data.base_url}` : null} />
      <HintBar hints={[["↑/↓", "naviga"]]} />
    </box>
  );
}
