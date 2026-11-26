import React, { useState } from "react";
import { useKeyboard } from "@opentui/react";
import { api } from "../lib/api";
import { useListNav, useWsEvent, usePolling } from "../lib/useListNav";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { ListRow, StatusBadge, EmptyState, FieldList } from "../components/DataViews";

interface TechniqueDraft {
  id: string;
  status: string;
  [k: string]: any;
}

export function DraftsTab(props: { active: boolean }) {
  const [error, setError] = useState<string | null>(null);
  const { data, refresh } = usePolling(
    () => api.get<{ technique_drafts: TechniqueDraft[] }>("/technique-drafts?status=proposed"),
    [],
    8000,
  );
  const drafts = data?.technique_drafts || [];

  useWsEvent((ev) => {
    if (ev.type === "technique_draft_updated") refresh();
  });

  const { index, setIndex, selected } = useListNav(drafts, props.active);

  useKeyboard((key) => {
    if (!props.active || !selected) return;
    if (key.sequence === "a") {
      api.post(`/technique-drafts/${selected.id}/accept`).then(refresh).catch((e) => setError(e.message));
    } else if (key.sequence === "r") {
      api
        .post(`/technique-drafts/${selected.id}/reject`, { reason: "rifiutata da TUI" })
        .then(refresh)
        .catch((e) => setError(e.message));
    }
  });

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
        <Panel title={`Bozze proposte (${drafts.length})`} flexGrow={1}>
          {drafts.length === 0 ? (
            <EmptyState label="nessuna bozza in coda" />
          ) : (
            <scrollbox style={{ flexGrow: 1 }}>
              <box style={{ flexDirection: "column" }}>
                {drafts.map((d, i) => (
                  <ListRow key={d.id} selected={i === index} onClick={() => setIndex(i)}>
                    <text>
                      <StatusBadge status={d.status} /> {d.id}
                    </text>
                  </ListRow>
                ))}
              </box>
            </scrollbox>
          )}
        </Panel>
        <Panel title="Dettaglio bozza" flexGrow={1}>
          <scrollbox style={{ flexGrow: 1 }}>
            {selected ? <FieldList obj={selected} /> : <EmptyState label="seleziona una bozza" />}
          </scrollbox>
        </Panel>
      </box>
      <StatusLine error={error} />
      <HintBar hints={[["a", "accetta"], ["r", "rifiuta"]]} />
    </box>
  );
}
