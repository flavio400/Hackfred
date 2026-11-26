import React, { useEffect, useState } from "react";
import { useKeyboard } from "@opentui/react";
import { api, ApiError } from "../lib/api";
import { useListNav, useWsEvent, usePolling } from "../lib/useListNav";
import { fmtTime } from "../lib/format";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { ListRow, EmptyState } from "../components/DataViews";
import { theme } from "../lib/theme";

interface Digest {
  digest_id?: string;
  generated_at?: number;
  md_path?: string;
  summary?: string;
  [k: string]: any;
}

type Focus = "list" | "detail";

export function DigestTab(props: { active: boolean }) {
  const [focus, setFocus] = useState<Focus>("list");
  const [shown, setShown] = useState<Digest | null>(null);
  const [shownIsLatest, setShownIsLatest] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  const { data: histData, refresh: refreshHistory } = usePolling(
    () => api.get<{ history: Digest[] }>("/digest/history?limit=15"),
    [],
    15000,
  );
  const history = histData?.history || [];

  const loadLatest = () => {
    api
      .get<Digest>("/digest/latest")
      .then((d) => {
        setShown(d);
        setShownIsLatest(true);
        setError(null);
      })
      .catch((e) => {
        if (e instanceof ApiError && e.status === 404) {
          setShown(null);
          setShownIsLatest(true);
        } else {
          setError(e.message);
        }
      });
  };
  useEffect(loadLatest, []);

  useWsEvent((ev) => {
    if (ev.type === "digest_ready") {
      refreshHistory();
      loadLatest();
      setInfo("Digest pronto");
    }
  });

  const listActive = props.active && focus === "list";
  const { index, setIndex, selected } = useListNav(history, listActive);

  const runDigest = async () => {
    if (running) return;
    setRunning(true);
    setError(null);
    setInfo("digest in esecuzione…");
    try {
      await api.post("/digest/run", {});
      setInfo("Digest avviato");
    } catch (e: any) {
      setError(e.message);
      setInfo(null);
    } finally {
      setRunning(false);
      refreshHistory();
      loadLatest();
    }
  };

  const openSelected = () => {
    if (!selected?.digest_id) return;
    api
      .get<Digest>(`/digest/history/${encodeURIComponent(selected.digest_id)}`)
      .then((d) => {
        setShown(d);
        setShownIsLatest(false);
        setError(null);
        setInfo(null);
      })
      .catch((e) => setError(e.message));
  };

  useKeyboard((key) => {
    if (!props.active) return;
    if (key.name === "tab") {
      setFocus((f) => (f === "list" ? "detail" : "list"));
      return;
    }
    if (key.name === "escape") {
      setFocus("list");
      return;
    }
    if (key.sequence === "r") {
      runDigest();
    } else if (key.sequence === "L") {
      loadLatest();
    } else if (key.sequence === "f") {
      refreshHistory();
      loadLatest();
    } else if (focus === "list" && key.name === "return") {
      openSelected();
    }
  });

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
        <Panel title={`Storico digest (${history.length})${focus === "list" ? " ◀" : ""}`} width={44}>
          {history.length === 0 ? (
            <EmptyState label="nessuno storico" />
          ) : (
            <scrollbox style={{ flexGrow: 1 }}>
              <box style={{ flexDirection: "column" }}>
                {history.map((d, i) => (
                  <ListRow key={d.digest_id || i} selected={i === index} onClick={() => setIndex(i)}>
                    <text>
                      <span fg={theme.text}>{d.digest_id || "-"}</span>{" "}
                      <span fg={theme.textDim}>{fmtTime(d.generated_at)}</span>
                    </text>
                  </ListRow>
                ))}
              </box>
            </scrollbox>
          )}
        </Panel>
        <Panel
          title={`${shownIsLatest ? "Ultimo digest" : "Digest da storico"}${focus === "detail" ? " ◀" : ""}`}
          flexGrow={1}
        >
          <scrollbox focused={props.active && focus === "detail"} style={{ flexGrow: 1 }}>
            {shown ? (
              <box style={{ flexDirection: "column" }}>
                <text>
                  <span fg={theme.textDim}>id:</span> {shown.digest_id || "-"}
                </text>
                <text>
                  <span fg={theme.textDim}>generato:</span> {fmtTime(shown.generated_at)}
                </text>
                {shown.md_path ? (
                  <text>
                    <span fg={theme.textDim}>file md:</span> {shown.md_path}
                  </text>
                ) : null}
                {shown.summary ? (
                  <box style={{ flexDirection: "column", marginTop: 1 }}>
                    <text fg={theme.accentText}>Riassunto</text>
                    <text fg={theme.text}>{shown.summary}</text>
                  </box>
                ) : null}
              </box>
            ) : (
              <EmptyState title="Nessun digest disponibile" description="Il digest riassume lo stato della ricerca." action="premi r per generarne uno" />
            )}
          </scrollbox>
        </Panel>
      </box>
      <StatusLine error={error} loading={running} info={info} />
      <HintBar
        hints={[
          ["Tab", "storico ↔ dettaglio"],
          ["Invio", "apri dallo storico"],
          ["L", "ultimo"],
          ["r", "genera digest"],
          ["f", "ricarica"],
        ]}
      />
    </box>
  );
}
