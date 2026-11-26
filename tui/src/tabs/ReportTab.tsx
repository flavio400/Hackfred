import React, { useEffect, useRef, useState } from "react";
import { useKeyboard } from "@opentui/react";
import { api, ApiError } from "../lib/api";
import { useListNav, usePolling, useWsEvent } from "../lib/useListNav";
import { fmtTime } from "../lib/format";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { openBrowserSession } from "../components/BrowserSessionModal";
import { ListRow, StatusBadge, EmptyState } from "../components/DataViews";
import { downloadDir, downloadTo } from "../lib/files";
import { showToast } from "../lib/toast";
import { theme } from "../lib/theme";

interface Chain {
  id: string;
  status: string;
  hunt_id?: string;
  score?: number;
  technique_ids?: string[];
  nodes?: Array<{ target?: string; capability_type?: string }>;
  budget?: { max_requests?: number; max_duration_seconds?: number } | null;
  created_at?: number;
  updated_at?: number;
}
interface Bundle {
  bundle_sha256: string;
  hop_count: number;
  reroute_count?: number;
  generated_at?: number;
  export_url: string;
}

export function ReportTab(props: { active: boolean }) {
  const [entries, setEntries] = useState<any[] | null>(null);
  const [bundle, setBundle] = useState<Bundle | "none" | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  const { data, error, loading, refresh } = usePolling(
    () => api.get<{ chains: Chain[] }>("/chains?status=confirmed"),
    [],
    10000,
  );
  const chains = data?.chains || [];

  useWsEvent((ev) => {
    if (ev.type === "chain_status") refresh();
  });

  const { index, setIndex, selected } = useListNav(chains, props.active);

  const token = useRef(0);
  useEffect(() => {
    if (!selected) return;
    const t = ++token.current;
    setEntries(null);
    setBundle(null);
    setErr(null);
    setInfo(null);
    api
      .get<{ entries: any[] }>(`/chains/${encodeURIComponent(selected.id)}/replay-log`)
      .then((d) => t === token.current && setEntries(d.entries || []))
      .catch((e) => t === token.current && setErr(e.message));
    api
      .get<Bundle>(`/chains/${encodeURIComponent(selected.id)}/evidence-bundle`)
      .then((b) => t === token.current && setBundle(b))
      .catch((e) => {
        if (t !== token.current) return;
        if (e instanceof ApiError && (e.status === 404 || e.status === 409)) setBundle("none");
        else setErr(e.message);
      });
  }, [selected?.id]);

  useKeyboard((key) => {
    if (!props.active) return;
    if (key.sequence === "r") refresh();
    else if (key.sequence === "b" && selected) openBrowserSession(selected.id);
    else if (key.sequence === "e" && selected && bundle && bundle !== "none") {
      downloadTo(bundle.export_url, `evidence-bundle_${selected.id}.zip`, downloadDir())
        .then((p) => {
          setInfo(`Bundle salvato in ${p}`);
          showToast("Evidence bundle salvato", "success", 3000);
        })
        .catch((e) => setErr("Export bundle: " + e.message));
    }
  });

  const root = selected?.nodes?.[0];
  const final = selected?.nodes?.[selected.nodes.length - 1];

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
        <Panel title={`Catene confermate (${chains.length})`} flexGrow={1}>
          {chains.length === 0 ? (
            <EmptyState label="nessuna catena confermata" />
          ) : (
            <scrollbox style={{ flexGrow: 1 }}>
              <box style={{ flexDirection: "column" }}>
                {chains.map((c, i) => (
                  <ListRow key={c.id} selected={i === index} onClick={() => setIndex(i)}>
                    <text>
                      <StatusBadge status={c.status} /> <span fg={theme.text}>{c.nodes?.[0]?.target || c.id}</span>{" "}
                      <span fg={theme.textDim}>{typeof c.score === "number" ? c.score.toFixed(2) : c.score}</span>
                    </text>
                  </ListRow>
                ))}
              </box>
            </scrollbox>
          )}
        </Panel>
        <Panel title="Dettaglio report" flexGrow={2}>
          <scrollbox style={{ flexGrow: 1 }}>
            {selected ? (
              <box style={{ flexDirection: "column" }}>
                <text><span fg={theme.textDim}>id:</span> {selected.id}</text>
                <text><span fg={theme.textDim}>hunt:</span> {selected.hunt_id || "-"}</text>
                <text><span fg={theme.textDim}>score:</span> {String(selected.score ?? "-")}</text>
                <text><span fg={theme.textDim}>radice:</span> {root?.target || "-"} ({root?.capability_type || "-"})</text>
                <text><span fg={theme.textDim}>esito finale:</span> {final?.capability_type || "-"}</text>
                <text><span fg={theme.textDim}>tecniche (hop):</span> {(selected.technique_ids || []).join(" → ") || "-"}</text>
                <text>
                  <span fg={theme.textDim}>budget:</span>{" "}
                  {selected.budget
                    ? `max ${selected.budget.max_requests ?? "∞"} richieste, ${selected.budget.max_duration_seconds ?? "∞"}s`
                    : "nessuno"}
                </text>
                <text><span fg={theme.textDim}>creata:</span> {fmtTime(selected.created_at)}  <span fg={theme.textDim}>aggiornata:</span> {fmtTime(selected.updated_at)}</text>

                <text fg={theme.accentText}>── evidence bundle</text>
                {bundle === null ? (
                  <text fg={theme.textMuted}>caricamento…</text>
                ) : bundle === "none" ? (
                  <text fg={theme.warning}>non ancora generato</text>
                ) : (
                  <box style={{ flexDirection: "column" }}>
                    <text><span fg={theme.textDim}>hash globale:</span> {bundle.bundle_sha256}</text>
                    <text>
                      <span fg={theme.textDim}>hop coperti:</span> {bundle.hop_count}
                      {bundle.reroute_count ? ` (+${bundle.reroute_count} reroute)` : ""}
                    </text>
                    <text><span fg={theme.textDim}>generato:</span> {fmtTime(bundle.generated_at)}</text>
                    <text><span fg={theme.textDim}>export:</span> {bundle.export_url}</text>
                  </box>
                )}

                <text fg={theme.accentText}>── replay log</text>
                {entries === null ? (
                  <text fg={theme.textMuted}>caricamento…</text>
                ) : entries.length === 0 ? (
                  <text fg={theme.textMuted}>nessun hop registrato</text>
                ) : (
                  entries.map((e, i) => (
                    <text key={i} fg={theme.text}>
                      #{e.hop_index ?? i} {e.technique_id || ""} <span fg={theme.textDim}>{e.verification_outcome || ""}</span>
                    </text>
                  ))
                )}
              </box>
            ) : (
              <EmptyState label="seleziona una catena" />
            )}
          </scrollbox>
        </Panel>
      </box>
      <StatusLine error={err || error} loading={loading && !data} info={info} />
      <HintBar hints={[["↑/↓", "naviga"], ["r", "ricarica"], ["b", "sessione browser"], ["e", "esporta bundle (zip)"]]} />
    </box>
  );
}
