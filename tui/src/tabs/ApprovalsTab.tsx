import React, { useState } from "react";
import { useKeyboard, useTerminalDimensions } from "@opentui/react";
import { api, apiErrorText } from "../lib/api";
import { useListNav, usePolling, useWsEvent } from "../lib/useListNav";
import { relTime } from "../lib/format";
import { refreshCounters } from "../lib/counters";
import { scheduleCommit, cancelCommit } from "../lib/delayedCommit";
import { followChain } from "../lib/chains";
import { emitBus } from "../lib/bus";
import { showToast } from "../lib/toast";
import { theme } from "../lib/theme";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { confirmYN } from "../components/Modal";
import { openAccessMatrix } from "../components/AccessMatrixModal";
import { openTestBatch } from "../components/TestBatchModal";
import { Table, type TableColumn } from "../ui/Table";
import { Chip } from "../ui/Chip";
import { EmptyState } from "../ui/EmptyState";
import { breakpoint } from "../ui/pure";

type Kind = "op" | "matrix" | "batch" | "chain" | "pipeline";
interface Item {
  key: string;
  kind: Kind;
  id: string; // id di operazione/chain, oppure della hunt per matrix/batch
  title: string;
  detail: string;
  ts?: number;
  runId?: string;
  stepId?: string;
}

const KIND_LABEL: Record<Kind, string> = { op: "Operazione", matrix: "Access matrix", batch: "Test batch", chain: "Chain", pipeline: "Pipeline" };
const KIND_COLOR: Record<Kind, string> = { op: theme.warning, matrix: theme.code, batch: theme.code, chain: theme.accentText, pipeline: theme.warning };

// Chiamata tollerante: un endpoint che fallisce non svuota l'intera inbox
async function soft<T>(p: Promise<T>, errors: string[]): Promise<T | null> {
  try {
    return await p;
  } catch (e) {
    errors.push(apiErrorText(e));
    return null;
  }
}

async function loadItems(): Promise<{ items: Item[]; errors: string[] }> {
  const errors: string[] = [];
  const [ops, hunts, chains, pipelines] = await Promise.all([
    soft(api.get<{ operations?: any[] }>("/operations"), errors),
    soft(api.get<{ hunts?: any[] }>("/hunts"), errors),
    soft(api.get<{ chains?: any[] }>("/chains?status=proposed"), errors),
    soft(api.get<{ approvals?: any[] }>("/pipeline-approvals"), errors),
  ]);
  const items: Item[] = [];
  for (const h of hunts?.hunts || []) {
    const name = String(h.target || h.url || h.id);
    if (h.pending_access_matrix) {
      items.push({ key: `m-${h.id}`, kind: "matrix", id: h.id, title: name, detail: `matrice ${h.pending_access_matrix.matrix_id ?? ""}`.trim(), ts: h.updated_at });
    }
    if (h.pending_test_batch) {
      const n = (h.pending_test_batch.candidate_ids || []).length;
      items.push({ key: `b-${h.id}`, kind: "batch", id: h.id, title: name, detail: `${n} candidati`, ts: h.updated_at });
    }
  }
  [...(chains?.chains || [])]
    .sort((a, b) => (Number(b.score) || 0) - (Number(a.score) || 0))
    .forEach((c) => {
      const seq = (c.nodes || []).map((n: any) => n.capability_type || "?").join(" → ");
      items.push({ key: `c-${c.id}`, kind: "chain", id: c.id, title: `${c.nodes?.[0]?.target || c.id}`, detail: `score ${typeof c.score === "number" ? c.score.toFixed(2) : c.score ?? "-"} · ${seq}`, ts: c.created_at });
    });
  for (const o of (ops?.operations || []).filter((x) => x.status === "pending")) {
    items.push({ key: `o-${o.id}`, kind: "op", id: o.id, title: `${o.tool_name} (${o.category})`, detail: o.description || o.id, ts: o.updated_at });
  }
  for (const a of pipelines?.approvals || []) {
    items.push({
      key: `p-${a.run_id}-${a.step_id}`,
      kind: "pipeline",
      id: a.run_id,
      runId: a.run_id,
      stepId: a.step_id,
      title: a.description || a.step_id,
      detail: `run ${a.run_id} · step ${a.step_id}`,
      ts: a.created_at,
    });
  }
  return { items, errors };
}

/** Inbox unica: tutto ciò che attende un umano. Stesse azioni/endpoint di Operazioni, Chain, Hunt. */
export function ApprovalsTab(props: { active: boolean }) {
  const [error, setError] = useState<string | null>(null);
  const { width: termW } = useTerminalDimensions();
  const narrow = breakpoint(termW) === "narrow";
  const { data, error: pollError, refresh } = usePolling(loadItems, [], 4000);
  const items = data?.items || [];
  const partial = data?.errors?.[0] ?? null;

  useWsEvent((ev) => {
    if (["operation_update", "hunt_list_update", "hunt_access_matrix_update", "hunt_test_batch_item_update", "chain_proposed", "chain_status", "pipeline_approval_required", "pipeline_step_approved", "pipeline_step_denied"].includes(ev.type)) refresh();
  });

  const { index, setIndex, selected } = useListNav(items, props.active);

  const done = () => {
    refresh();
    refreshCounters();
  };

  const [pendingUndo, setPendingUndo] = useState<string | null>(null);

  const decide = async (verb: "approve" | "deny") => {
    if (!selected) return;
    const approve = verb === "approve";
    // matrix/batch restano modali (drill-in Fase 3)
    if (selected.kind === "matrix") {
      showToast("Access matrix: scegli le celle e decidi nel modale", "info", 2500);
      openAccessMatrix(selected.id);
      return;
    }
    if (selected.kind === "batch") {
      showToast("Test-batch: decidi nel modale", "info", 2500);
      openTestBatch(selected.id);
      return;
    }
    // snapshot per commit ritardato
    const snap = { ...selected };
    const commitId = `dec-${snap.key}-${Date.now()}`;
    const run = async () => {
      try {
        if (snap.kind === "op") {
          await api.post(`/operations/${snap.id}/${verb}`);
        } else if (snap.kind === "pipeline") {
          await api.post(`/pipeline-approvals/${snap.runId}/${snap.stepId}/${verb}`);
          showToast(approve ? "Step pipeline approvato" : "Step pipeline negato", approve ? "success" : "info", 2500);
        } else {
          if (approve) {
            const chain = await api.post<{ id: string; status: string }>(`/chains/${snap.id}/approve`, { max_requests: null, max_duration_seconds: null, budget_explicit: false });
            showToast("Catena approvata, esecuzione avviata", "success", 2500);
            followChain(chain.id);
          } else {
            await api.post(`/chains/${snap.id}/deny`, { reason: "" });
            showToast("Catena rifiutata", "info", 2500);
          }
        }
        setError(null);
        done();
      } catch (e) {
        setError(apiErrorText(e));
      }
    };
    // commit ritardato 3s (undo con "u")
    scheduleCommit(commitId, run, 3000);
    setPendingUndo(commitId);
    showToast(`${approve ? "Approvato" : "Negato"} · u = annulla (3s)`, approve ? "success" : "info", 3000);
    done();
  };

  const open = () => {
    if (!selected) return;
    if (selected.kind === "matrix") openAccessMatrix(selected.id);
    else if (selected.kind === "batch") openTestBatch(selected.id);
    else if (selected.kind === "op") emitBus("nav:goto", { view: "ops", leaf: "ops" });
    else if (selected.kind === "pipeline") emitBus("nav:goto", { view: "pipelines", leaf: "pipelines" });
    else emitBus("nav:goto", { view: "phase2", leaf: "chains" });
  };

  useKeyboard((key) => {
    if (!props.active) return;
    if (key.sequence === "u" && pendingUndo) {
      if (cancelCommit(pendingUndo)) {
        setPendingUndo(null);
        showToast("Annullato", "info", 2000);
      }
      return;
    }
    if (!selected) return;
    if (key.sequence === "a") void decide("approve");
    else if (key.sequence === "d") void decide("deny");
    else if (key.name === "return") open();
  });

  const columns: TableColumn<Item>[] = [
    { key: "kind", header: "Tipo", width: 14, render: (it) => <Chip label={KIND_LABEL[it.kind]} color={KIND_COLOR[it.kind]} /> },
    { key: "title", header: "Elemento", width: "flex" },
    { key: "detail", header: "Dettaglio", width: "flex", color: () => theme.textDim } as TableColumn<Item>,
    { key: "ts", header: "Età", width: 4, align: "right", value: (it) => (it.ts ? relTime(it.ts) : ""), color: () => theme.textMuted },
  ];

  return (
    <box style={{ flexDirection: "column", flexGrow: 1 }}>
      <Panel title={`Approvazioni (${items.length})`} flexGrow={1}>
        <Table
          columns={columns}
          rows={items}
          selectedIndex={index}
          onSelect={setIndex}
          getKey={(it) => it.key}
          emptyLabel={<EmptyState title="Nulla da approvare" description="Operazioni, access-matrix, test-batch e chain proposte compaiono qui." action="avvia una hunt dalla Chat con /hunt-url-<url>" />}
        />
      </Panel>
      <StatusLine error={error || (items.length === 0 ? pollError : null) || partial} />
      <HintBar
        hints={[
          ["a", "approva"],
          ["d", "nega"],
          ["u", "annulla"],
          ["Invio", "apri"],
        ]}
      />
    </box>
  );
}
