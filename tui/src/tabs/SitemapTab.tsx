import React, { useState } from "react";
import { useKeyboard } from "@opentui/react";
import { api } from "../lib/api";
import { useListNav, usePolling, useWsEvent } from "../lib/useListNav";
import { fmtTime } from "../lib/format";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { ListRow, EmptyState } from "../components/DataViews";
import { theme } from "../lib/theme";

interface Endpoint {
  port?: number | null;
  path?: string;
  url?: string;
  status_code?: number | null;
  title?: string;
  methods?: string[];
  technologies?: string[];
  params?: string[];
  source_tools?: string[];
  last_seen?: number;
}
interface HostNode {
  host: string;
  endpoints: Endpoint[];
  source_tools?: string[];
  notes?: string[];
  last_seen?: number;
}

function statusColor(code: number | null | undefined): string {
  if (code == null) return theme.textMuted;
  if (code >= 500) return theme.danger;
  if (code >= 400) return theme.warning;
  if (code >= 300) return theme.code;
  return theme.success;
}

type Focus = "list" | "filter";

export function SitemapTab(props: { active: boolean }) {
  const [focus, setFocus] = useState<Focus>("list");
  const [filter, setFilter] = useState("");

  const { data, error, loading, refresh } = usePolling(() => api.get<{ hosts: HostNode[] }>("/sitemap"), [], 8000);
  const all = data?.hosts || [];
  const f = filter.trim().toLowerCase();
  const hosts = f ? all.filter((h) => h.host.toLowerCase().includes(f)) : all;
  const totalEndpoints = all.reduce((s, h) => s + h.endpoints.length, 0);

  useWsEvent((ev) => {
    if (ev.type === "operation_update" || ev.type === "hunt_tool_call") refresh();
  });

  const { index, setIndex, selected } = useListNav(hosts, props.active && focus === "list");

  useKeyboard((key) => {
    if (!props.active) return;
    if (key.name === "tab") {
      setFocus((x) => (x === "list" ? "filter" : "list"));
      return;
    }
    if (key.name === "escape") {
      setFocus("list");
      return;
    }
    if (focus === "list" && key.sequence === "r") refresh();
  });

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
        <Panel title={`Host (${all.length}) · endpoint ${totalEndpoints}${focus === "list" ? " ◀" : ""}`} flexGrow={1}>
          {hosts.length === 0 ? (
            <EmptyState label={all.length ? "nessun host corrisponde al filtro" : "nessun host scoperto ancora"} />
          ) : (
            <scrollbox style={{ flexGrow: 1 }}>
              <box style={{ flexDirection: "column" }}>
                {hosts.map((h, i) => (
                  <ListRow key={h.host} selected={i === index} onClick={() => setIndex(i)}>
                    <text>
                      <span fg={theme.text}>{h.host}</span>{" "}
                      <span fg={theme.textDim}>{h.endpoints.length} endpoint</span>
                    </text>
                  </ListRow>
                ))}
              </box>
            </scrollbox>
          )}
        </Panel>
        <Panel title="Dettaglio host" flexGrow={2}>
          <scrollbox style={{ flexGrow: 1 }}>
            {selected ? (
              <box style={{ flexDirection: "column" }}>
                <text fg={theme.accentText}>{selected.host}</text>
                <text>
                  <span fg={theme.textDim}>ultimo:</span> {fmtTime(selected.last_seen)}{" "}
                  <span fg={theme.textDim}>scoperto da:</span> {(selected.source_tools || []).join(", ") || "-"}
                </text>
                {(selected.notes || []).map((n, i) => (
                  <text key={i} fg={theme.warning}>
                    • {n}
                  </text>
                ))}
                {selected.endpoints.length === 0 ? (
                  <text fg={theme.textMuted}>Solo hostname scoperto, nessun endpoint con dettaglio ancora osservato.</text>
                ) : (
                  selected.endpoints.map((ep, i) => (
                    <box key={i} style={{ flexDirection: "column", marginTop: 1 }}>
                      <text>
                        <span fg={theme.textDim}>{ep.port != null ? `:${ep.port}` : ""}</span>{" "}
                        <span fg={theme.text}>{ep.path || "/"}</span>{" "}
                        <span fg={statusColor(ep.status_code)}>{ep.status_code ?? "-"}</span>{" "}
                        <span fg={theme.textDim}>{ep.title || ""}</span>
                      </text>
                      <text fg={theme.textMuted}>
                        {"  "}metodi: {(ep.methods || []).join(",") || "-"} · tech: {(ep.technologies || []).join(",") || "-"} ·
                        param: {(ep.params || []).join(",") || "-"} · da: {(ep.source_tools || []).join(",") || "-"}
                      </text>
                    </box>
                  ))
                )}
              </box>
            ) : (
              <EmptyState label="seleziona un host" />
            )}
          </scrollbox>
        </Panel>
      </box>
      <Panel title={`Filtro host${focus === "filter" ? " ◀" : ""}`} height={3}>
        <input
          placeholder="filtra per hostname…"
          value={filter}
          onInput={setFilter}
          onSubmit={() => setFocus("list")}
          focused={props.active && focus === "filter"}
          textColor={theme.text}
        />
      </Panel>
      <StatusLine error={error} loading={loading && !data} />
      <HintBar hints={[["Tab", "lista ↔ filtro"], ["r", "ricarica"], ["↑/↓", "naviga"]]} />
    </box>
  );
}
