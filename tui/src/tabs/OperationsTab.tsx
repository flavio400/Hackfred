import React, { useEffect, useState } from "react";
import { useKeyboard, useTerminalDimensions } from "@opentui/react";
import { api, apiErrorText } from "../lib/api";
import { useListNav, useWsEvent, usePolling } from "../lib/useListNav";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { EmptyState, FieldList } from "../components/DataViews";
import { Table, type TableColumn } from "../ui/Table";
import { StatusChip } from "../ui/Chip";
import { breakpoint } from "../ui/pure";
import { theme } from "../lib/theme";
import { onBus } from "../lib/bus";
import { confirmYN } from "../components/Modal";

interface Operation {
  id: string;
  tool_name: string;
  category: string;
  status: string;
  description?: string;
  result?: any;
  updated_at?: number;
}

export function OperationsTab(props: { active: boolean }) {
  const [error, setError] = useState<string | null>(null);
  const { width: termW } = useTerminalDimensions();
  const narrow = breakpoint(termW) === "narrow";
  const columns: TableColumn<Operation>[] = [
    { key: "status", header: "Stato", width: 15, render: (o) => <StatusChip status={o.status} /> },
    { key: "category", header: "Cat.", width: 10, color: (o) => (o.category === "offensive" ? theme.categoryOffensive : theme.categoryRecon) },
    { key: "tool_name", header: "Tool", width: "flex", color: () => theme.id },
    { key: "description", header: "Descrizione", width: "flex", color: () => theme.textDim } as TableColumn<Operation>,
  ];

  const { data, refresh } = usePolling(() => api.get<{ operations: Operation[] }>("/operations"), [], 4000);
  const operations = data?.operations || [];

  useWsEvent((ev) => {
    if (ev.type === "operation_update" || ev.type === "manual_run_update") refresh();
  });
  useEffect(() => onBus("ops:refresh", () => refresh()), []);

  const { index, setIndex, selected } = useListNav(operations, props.active);

  const act = async (verb: "approve" | "deny" | "cancel") => {
    if (!selected) return;
    const label = { approve: "Approvare", deny: "Negare", cancel: "Fermare" }[verb];
    const ok = await confirmYN(
      `${label} l'operazione?`,
      [`${selected.tool_name} (${selected.category})`, selected.description || selected.id],
      verb !== "approve",
    );
    if (!ok) return;
    try {
      await api.post(`/operations/${selected.id}/${verb}`);
      setError(null);
      refresh();
    } catch (e) {
      setError(apiErrorText(e));
    }
  };

  useKeyboard((key) => {
    if (!props.active || !selected) return;
    if (key.sequence === "a") void act("approve");
    else if (key.sequence === "d") void act("deny");
    else if (key.sequence === "x") void act("cancel");
  });

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
    <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      <box style={{ flexDirection: "column", flexGrow: 2, gap: 1 }}>
        <Panel title={`Operazioni (${operations.length})`} flexGrow={1}>
          <Table
            columns={columns}
            rows={operations}
            selectedIndex={index}
            onSelect={setIndex}
            getKey={(o) => o.id}
            emptyLabel={
              <EmptyState
                title="Nessuna operazione"
                description="Le operazioni compaiono quando una hunt propone un tool."
                action="avvia una hunt dalla Chat o usa Ctrl+→ per lo Scan manuale"
              />
            }
          />
        </Panel>
        {selected ? (
          <Panel title="Dettaglio operazione" height={8}>
            <scrollbox style={{ flexGrow: 1 }}>
              <FieldList obj={selected} skip={["result"]} />
              {selected.result ? (
                <box style={{ flexDirection: "column", marginTop: 1 }}>
                  <text fg={theme.textDim}>result:</text>
                  <FieldList obj={selected.result} />
                </box>
              ) : null}
            </scrollbox>
          </Panel>
        ) : null}
      </box>

    </box>
      <StatusLine error={error} />
      <HintBar
        hints={[
          ["a/d/x", "approva/nega/cancella"],
          ["Ctrl+→", "sotto-tab Scan manuale"],
        ]}
      />
    </box>
  );
}
