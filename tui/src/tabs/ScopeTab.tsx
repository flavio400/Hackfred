import React, { useState } from "react";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { useKeyboard } from "@opentui/react";
import { api } from "../lib/api";
import { useListNav, useWsEvent, usePolling } from "../lib/useListNav";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { ListRow, EmptyState } from "../components/DataViews";
import { confirmYN } from "../components/Modal";
import { showToast } from "../lib/toast";
import { theme } from "../lib/theme";

interface ScopeTarget {
  id: string;
  pattern: string;
  note?: string;
}

type Focus = "list" | "pattern" | "note" | "upload";

export function ScopeTab(props: { active: boolean }) {
  const [focus, setFocus] = useState<Focus>("list");
  const [pattern, setPattern] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [path, setPath] = useState("");

  const { data, refresh } = usePolling(() => api.get<{ targets: ScopeTarget[] }>("/scope"), [], 6000);
  const targets = data?.targets || [];

  useWsEvent((ev) => {
    if (ev.type === "scope_update") refresh();
  });

  const listActive = props.active && focus === "list";
  const { index, setIndex, selected } = useListNav(targets, listActive);

  useKeyboard((key) => {
    if (!props.active) return;
    if (key.name === "tab") {
      setFocus((f) => (f === "list" ? "pattern" : f === "pattern" ? "note" : f === "note" ? "upload" : "list"));
      return;
    }
    if (key.name === "escape") {
      setFocus("list");
      return;
    }
    if (focus === "list" && selected && (key.name === "delete" || key.sequence === "x")) {
      api.delete(`/scope/${selected.id}`).then(refresh).catch((e) => setError(e.message));
    }
  });

  const uploadScope = async () => {
    const p = path.trim();
    if (!p) return;
    let data: Buffer;
    try {
      data = readFileSync(p);
    } catch (e: any) {
      return setError("Impossibile leggere il file: " + e.message);
    }
    const ok = await confirmYN("Caricare i target in scope dal file?", [p, `${data.length} byte · i pattern verranno aggiunti allo scope`]);
    if (!ok) return;
    try {
      const r = await api.uploadFile("/scope/upload", { name: basename(p), data });
      setInfo(`Aggiunti ${r.added_count} · duplicati ${r.skipped_duplicate} · vuoti/commenti ${r.skipped_empty_or_comment}`);
      showToast(`Scope: aggiunti ${r.added_count} target`, "success", 3000);
      setError(null);
      setPath("");
      setFocus("list");
      refresh();
    } catch (e: any) {
      setError("Errore upload: " + e.message);
    }
  };

  const addTarget = async () => {
    if (!pattern.trim()) return;
    try {
      await api.post("/scope", { pattern: pattern.trim(), note });
      setPattern("");
      setNote("");
      setFocus("list");
      refresh();
    } catch (e: any) {
      setError(e.message);
    }
  };

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      <Panel title={`Scope (${targets.length})${focus === "list" ? " ◀" : ""}`} flexGrow={1}>
        {targets.length === 0 ? (
          <EmptyState label="nessun target in scope" />
        ) : (
          <scrollbox style={{ flexGrow: 1 }}>
            <box style={{ flexDirection: "column" }}>
              {targets.map((t, i) => (
                <ListRow key={t.id} selected={i === index} onClick={() => setIndex(i)}>
                  <text>
                    <span fg={theme.text}>{t.pattern}</span>{" "}
                    <span fg={theme.textDim}>{t.note || ""}</span>
                  </text>
                </ListRow>
              ))}
            </box>
          </scrollbox>
        )}
      </Panel>
      <Panel title={`Carica scope da file${focus === "upload" ? " ◀" : ""}`} height={4}>
        <text fg={theme.textDim}>percorso file (un pattern per riga):</text>
        <input placeholder="/percorso/scope.txt" value={path} onInput={setPath} onSubmit={uploadScope} focused={props.active && focus === "upload"} textColor={theme.text} />
      </Panel>
      <Panel title={`Nuovo target${focus === "pattern" || focus === "note" ? " ◀" : ""}`} height={6}>
        <text fg={theme.textDim}>pattern (dominio/IP/CIDR):</text>
        <input
          placeholder="example.com oppure *.example.com"
          value={pattern}
          onInput={setPattern}
          onSubmit={addTarget}
          focused={props.active && focus === "pattern"}
          textColor={theme.text}
        />
        <text fg={theme.textDim}>nota (opzionale):</text>
        <input
          placeholder="nota"
          value={note}
          onInput={setNote}
          onSubmit={addTarget}
          focused={props.active && focus === "note"}
          textColor={theme.text}
        />
      </Panel>
      <StatusLine error={error} info={info} />
      <HintBar
        hints={[
          ["Tab", "lista → pattern → nota → upload"],
          ["x/Del", "rimuovi selezionato (lista)"],
          ["Invio", "aggiungi target"],
        ]}
      />
    </box>
  );
}
