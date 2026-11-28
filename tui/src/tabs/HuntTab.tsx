import React, { useEffect, useState } from "react";
import { useKeyboard, useTerminalDimensions } from "@opentui/react";
import { api } from "../lib/api";
import { relTime } from "../lib/format";
import { Chip } from "../ui/Chip";
import { Gauge } from "../ui/Charts";
import { useListNav, useWsEvent, usePolling } from "../lib/useListNav";
import { Panel, HintBar } from "../components/Panel";
import { StatusBadge, EmptyState } from "../components/DataViews";
import { Table, type TableColumn } from "../ui/Table";
import { StatusChip } from "../ui/Chip";
import { breakpoint } from "../ui/pure";
import { theme } from "../lib/theme";
import { onBus } from "../lib/bus";
import { openAccessMatrix } from "../components/AccessMatrixModal";
import { openTestBatch } from "../components/TestBatchModal";
import { openHuntInspector } from "../components/HuntInspectorModal";

interface Hunt {
  id: string;
  status: string;
  url?: string;
  pending_access_matrix?: { matrix_id: string } | null;
  pending_test_batch?: { candidate_ids: string[] } | null;
  iteration?: number;
  updated_at?: number;
  [k: string]: any;
}
interface Telemetry {
  total_llm_calls?: number;
  llm_calls_per_hunt?: Record<string, number>;
}

export function HuntTab(props: { active: boolean }) {
  const { width: termW, height: termH } = useTerminalDimensions();
  const compact = termW < 100 || termH < 30; // dettaglio ridotto a una riga su terminali stretti/bassi
  // Dettaglio: ~1/3 della larghezza, tra 30 e 48 colonne
  const detailW = Math.max(30, Math.min(48, Math.floor(termW * 0.33)));
  const narrow = breakpoint(termW) === "narrow";
  const pendingOf = (h: Hunt) => [h.pending_access_matrix ? "matrix" : "", h.pending_test_batch ? "batch" : ""].filter(Boolean).join("+");
  const columns: TableColumn<Hunt>[] = [
    { key: "status", header: "Stato", width: 13, render: (h) => <StatusChip status={h.status} /> },
    { key: "target", header: "Target", width: "flex", value: (h) => h.target || h.url || h.id, color: () => theme.link },
    { key: "iteration", header: "Iter.", width: 5, align: "right", value: (h) => (h.iteration != null ? String(h.iteration) : "-"), color: () => theme.num },
    { key: "updated_at", header: "Agg.", width: 4, align: "right", value: (h) => (h.updated_at ? relTime(h.updated_at) : "-"), color: () => theme.textMuted },
    { key: "pending", header: "Att.", width: 4, value: (h: Hunt) => [h.pending_access_matrix ? "m" : "", h.pending_test_batch ? "b" : ""].filter(Boolean).join(" "), color: (h: Hunt) => (pendingOf(h) ? theme.warning : theme.textMuted) } as TableColumn<Hunt>,
  ];
  const { data: huntsData, refresh: refreshHunts } = usePolling(
    () => api.get<{ hunts: Hunt[] }>("/hunts"),
    [],
    5000,
  );
  const hunts = (huntsData?.hunts || []).filter((h: any) => h.origin !== "mass_analysis");
  const { index, setIndex, selected } = useListNav(hunts, props.active);

  const iterMax = Number(selected?.max_iterations ?? selected?.iteration_budget ?? 0) || 0; // se il backend lo espone
  useEffect(() => onBus("hunts:refresh", () => refreshHunts()), []);

  // Telemetria LLM della hunt selezionata (GET /hunts/{id}/telemetry)
  const [telemetry, setTelemetry] = useState<Telemetry | null>(null);
  const selId = selected?.id;
  const loadTelemetry = () => {
    if (!selId) return setTelemetry(null);
    api.get<Telemetry>(`/hunts/${selId}/telemetry`).then(setTelemetry).catch(() => setTelemetry(null));
  };
  useEffect(() => {
    setTelemetry(null);
    loadTelemetry();
  }, [selId]);

  useWsEvent((ev) => {
    if (ev.type === "hunt_list_update" || ev.type === "hunt_segment_done") refreshHunts();
    if (ev.type === "hunt_access_matrix_update" || ev.type === "hunt_test_batch_item_update") refreshHunts();
    if (ev.type === "hunt_telemetry") loadTelemetry();
  });

  useKeyboard((key) => {
    if (!props.active || !selected) return;
    if (key.sequence === "i" || key.name === "return") openHuntInspector(selected.id);
    else if (key.sequence === "m" && selected.pending_access_matrix) openAccessMatrix(selected.id);
    else if (key.sequence === "b" && selected.pending_test_batch) openTestBatch(selected.id);
  });

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minHeight: 0, gap: 1 }}>
        <Panel title={`Hunt (${hunts.length})`} flexGrow={1}>
          <Table
            columns={columns}
            rows={hunts}
            selectedIndex={index}
            onSelect={setIndex}
            getKey={(h) => h.id}
            emptyLabel={
              <EmptyState
                title="Nessuna hunt avviata"
                description="Le hunt partono dalla Chat (Fase 1)."
                action="scrivi /hunt-url-<url> nella chat per iniziare"
              />
            }
          />
        </Panel>
      </box>

      <box style={{ flexDirection: "column", flexShrink: 0, gap: 1 }}>
        {compact ? (
          <text wrapMode="none" truncate>
            {selected ? (
              <>
                <span fg={theme.id}>{String(selected.id).slice(-8)}</span> <StatusBadge status={selected.status} />
                <span fg={theme.link}>  {selected.target || selected.url || ""}</span>
                <span fg={theme.num}>  it.{selected.iteration ?? "-"}</span>
                {selected.pending_access_matrix ? <span fg={theme.warning}>  m=matrix</span> : null}
                {selected.pending_test_batch ? <span fg={theme.warning}>  b=batch</span> : null}
              </>
            ) : (
              <span fg={theme.textMuted}>seleziona una hunt</span>
            )}
          </text>
        ) : selected ? (
          <Panel title="Dettaglio hunt selezionata">
            <text fg={theme.id}>{selected.id}</text>
            <text>
              <span fg={theme.label}>stato </span>
              <StatusBadge status={selected.status} />
            </text>
            {selected.target || selected.url ? <text fg={theme.link}>{theme.icon.sub} {selected.target || selected.url}</text> : null}
            {iterMax && typeof selected.iteration === "number" ? (
              <box style={{ flexDirection: "column" }}>
                <text fg={theme.label}>iterazione <span fg={theme.num}>{selected.iteration}/{iterMax}</span></text>
                <Gauge pct={(selected.iteration / iterMax) * 100} width={20} />
              </box>
            ) : (
              <text fg={theme.label}>iterazione <span fg={theme.num}>{selected.iteration ?? "-"}</span></text>
            )}
            {typeof selected.budget_used === "number" && typeof selected.budget_total === "number" && selected.budget_total > 0 ? (
              <box style={{ flexDirection: "column" }}>
                <text fg={theme.label}>budget</text>
                <Gauge pct={(selected.budget_used / selected.budget_total) * 100} width={20} color={theme.warning} />
              </box>
            ) : null}
            <text fg={theme.label}>
              chiamate LLM <span fg={theme.num}>{telemetry ? telemetry.total_llm_calls ?? "?" : "…"}</span>
              {telemetry && Object.entries(telemetry.llm_calls_per_hunt || {}).some(([, n]) => n > 0)
                ? "  (" + Object.entries(telemetry.llm_calls_per_hunt || {}).filter(([, n]) => n > 0).map(([r, n]) => `${r}: ${n}`).join(" · ") + ")"
                : ""}
            </text>
            {selected.pending_access_matrix || selected.pending_test_batch ? (
              <box style={{ flexDirection: "column", gap: 1, marginTop: 1 }}>
                <text fg={theme.warning}>{theme.icon.warn} in attesa di una decisione</text>
                {selected.pending_access_matrix ? (
                  <box onMouseDown={() => openAccessMatrix(selected.id)} style={{ flexDirection: "row" }}>
                    <Chip label="m  Decidi access-matrix" color={theme.warning} variant="solid" />
                  </box>
                ) : null}
                {selected.pending_test_batch ? (
                  <box onMouseDown={() => openTestBatch(selected.id)} style={{ flexDirection: "row" }}>
                    <Chip label="b  Decidi test-batch" color={theme.warning} variant="solid" />
                  </box>
                ) : null}
              </box>
            ) : (
              <text fg={theme.textMuted}>{theme.icon.ok} nessuna decisione pendente</text>
            )}
          </Panel>
        ) : (
          <Panel>
            <EmptyState label="seleziona una hunt" />
          </Panel>
        )}
        <HintBar
          hints={[
            ["i/Invio", "inspector hunt"],
            ["m", "apri access matrix"],
            ["b", "apri test-batch"],
          ]}
        />
      </box>
    </box>
  );
}
