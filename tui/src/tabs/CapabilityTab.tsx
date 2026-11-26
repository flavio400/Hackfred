import React, { useEffect, useState } from "react";
import { useKeyboard } from "@opentui/react";
import { api } from "../lib/api";
import { useListNav, useWsEvent, usePolling } from "../lib/useListNav";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { ListRow, StatusBadge, EmptyState, FieldList } from "../components/DataViews";
import { openTextViewer } from "../components/TextViewerModal";
import { theme } from "../lib/theme";

function scoreLine(r: any): string {
  if (!r || typeof r !== "object") return String(r);
  const id = r.technique_id ?? r.id ?? "?";
  const score = typeof r.score === "number" ? r.score.toFixed(2) : r.score;
  const flag = r.applicable !== undefined ? (r.applicable ? theme.icon.ok : theme.icon.err) : "";
  const rest = Object.fromEntries(Object.entries(r).filter(([k]) => !["technique_id", "id", "score", "applicable"].includes(k)));
  const extra = Object.keys(rest).length ? " " + JSON.stringify(rest) : "";
  const line = `${flag} ${id}${score !== undefined ? "  score " + score : ""}${extra}`.trim();
  return line.length > 110 ? line.slice(0, 110) + "…" : line;
}

interface CapabilityNode {
  id: string;
  hunt_id: string;
  capability_type: string;
  status: string;
  target?: string;
  [k: string]: any;
}

export function CapabilityTab(props: { active: boolean }) {
  const [huntFilter, setHuntFilter] = useState("");
  const [focus, setFocus] = useState<"list" | "filter">("list");
  const [error, setError] = useState<string | null>(null);
  const [appl, setAppl] = useState<any[] | null>(null);
  const [cov, setCov] = useState<any[] | null>(null);
  const [covStatus, setCovStatus] = useState<string>("");

  const { data, refresh } = usePolling(
    () =>
      api.get<{ capability_nodes: CapabilityNode[] }>(
        `/capability-nodes${huntFilter.trim() ? `?hunt_id=${encodeURIComponent(huntFilter.trim())}` : ""}`,
      ),
    [huntFilter],
    6000,
  );
  const nodes = data?.capability_nodes || [];

  useWsEvent((ev) => {
    if (ev.type === "capability_node_added" || ev.type === "capability_node_updated") refresh();
  });

  const listActive = props.active && focus === "list";
  const { index, setIndex, selected } = useListNav(nodes, listActive);

  const selId = selected?.id;
  const selHunt = selected?.hunt_id;
  useEffect(() => {
    setAppl(null);
    setCov(null);
    setCovStatus("");
    if (!selId) return;
    let alive = true;
    api.get<{ results: any[] }>(`/nodes/${encodeURIComponent(selId)}/applicability`)
      .then((d) => alive && setAppl(d.results || []))
      .catch((e) => alive && setError("applicability: " + e.message));
    api.get<{ proposal: any[] }>(`/nodes/${encodeURIComponent(selId)}/coverage`)
      .then((d) => alive && setCov(d.proposal || []))
      .catch((e) => alive && setError("coverage: " + e.message));
    if (selHunt) {
      api.get<{ nodes?: any[] }>(`/hunts/${encodeURIComponent(selHunt)}/coverage-status`)
        .then((d) => {
          if (!alive) return;
          const ns = d.nodes || (d as any).nodes_status || [];
          const ready = ns.filter((n: any) => n.status === "ready").length;
          setCovStatus(`${ready}/${ns.length} nodi con coverage pronta`);
        })
        .catch(() => {});
    }
    return () => {
      alive = false;
    };
  }, [selId]);

  useKeyboard((key) => {
    if (!props.active) return;
    if (key.name === "tab") {
      setFocus((f) => (f === "list" ? "filter" : "list"));
      return;
    }
    if (focus !== "list" || !selected) return;
    if (key.sequence === "H" && selected.hunt_id) {
      api.get(`/hunts/${encodeURIComponent(selected.hunt_id)}/coverage`)
        .then((d) => openTextViewer(`Coverage hunt ${selected.hunt_id}`, JSON.stringify(d, null, 2)))
        .catch((e) => setError(e.message));
      return;
    }
    if (key.sequence === "c") {
      api
        .patch(`/capability-nodes/${selected.id}`, { status: "confirmed" })
        .then(refresh)
        .catch((e) => setError(e.message));
    } else if (key.sequence === "x") {
      api
        .patch(`/capability-nodes/${selected.id}`, { status: "dead_end" })
        .then(refresh)
        .catch((e) => setError(e.message));
    }
  });

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
        <box style={{ flexDirection: "column", flexGrow: 2, gap: 1 }}>
          <Panel title={`Filtro hunt_id${focus === "filter" ? " ◀" : ""}`} height={3}>
            <input
              placeholder="hunt_id (vuoto = tutte)"
              value={huntFilter}
              onInput={setHuntFilter}
              onSubmit={() => setFocus("list")}
              focused={props.active && focus === "filter"}
              textColor={theme.text}
            />
          </Panel>
          <Panel title={`CapabilityNode (${nodes.length})`} flexGrow={1}>
            {nodes.length === 0 ? (
              <EmptyState title="Nessun nodo" description="I nodi nascono dall'analisi dei file e dalle hunt." action="avvia una hunt dalla Chat (Fase 1)" />
            ) : (
              <scrollbox style={{ flexGrow: 1 }}>
                <box style={{ flexDirection: "column" }}>
                  {nodes.map((n, i) => (
                    <ListRow key={n.id} selected={i === index} onClick={() => setIndex(i)}>
                      <text>
                        <StatusBadge status={n.status} /> <span fg={theme.code}>{n.capability_type}</span>{" "}
                        <span fg={theme.text}>{n.target || n.id}</span>
                        {n.confidence !== undefined && n.confidence !== null ? (
                          <span fg={theme.textMuted}>{" "}conf:{n.confidence}</span>
                        ) : null}
                        {n.source ? <span fg={theme.textMuted}>{" "}src:{n.source}</span> : null}
                        {n.params?.detail ? <span fg={theme.accentText}>{" "}[{n.params.detail}]</span> : null}
                      </text>
                    </ListRow>
                  ))}
                </box>
              </scrollbox>
            )}
          </Panel>
        </box>
        <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
          <Panel title="Dettaglio nodo" flexGrow={1}>
            <scrollbox style={{ flexGrow: 1 }}>
              {selected ? <FieldList obj={selected} /> : <EmptyState label="seleziona un nodo" />}
            </scrollbox>
          </Panel>
          <Panel title="Applicabilità / coverage" flexGrow={1}>
            <scrollbox style={{ flexGrow: 1 }}>
              {!selected ? (
                <EmptyState label="seleziona un nodo" />
              ) : (
                <box style={{ flexDirection: "column" }}>
                  {covStatus ? <text fg={theme.textMuted}>hunt: {covStatus}</text> : null}
                  <text fg={theme.accentText}>── applicabilità ({appl ? appl.length : "…"})</text>
                  {(appl || []).map((r, i) => (
                    <text key={i} fg={r?.applicable === false ? theme.textMuted : theme.text}>{scoreLine(r)}</text>
                  ))}
                  <text fg={theme.accentText}>── coverage ({cov ? cov.length : "…"})</text>
                  {cov && cov.length === 0 ? <text fg={theme.textMuted}>nessuna tecnica proposta</text> : null}
                  {(cov || []).map((r, i) => (
                    <text key={i} fg={theme.text}>{scoreLine(r)}</text>
                  ))}
                </box>
              )}
            </scrollbox>
          </Panel>
        </box>
      </box>
      <StatusLine error={error} />
      <HintBar hints={[["Tab", "lista ↔ filtro"], ["c", "conferma (confirmed)"], ["x", "segna dead-end"], ["H", "coverage hunt"]]} />
    </box>
  );
}
