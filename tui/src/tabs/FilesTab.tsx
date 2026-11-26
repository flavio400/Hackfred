import React, { useState } from "react";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { useKeyboard } from "@opentui/react";
import { api } from "../lib/api";
import { useListNav, useWsEvent, usePolling } from "../lib/useListNav";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { ListRow, EmptyState, FieldList } from "../components/DataViews";
import { theme } from "../lib/theme";

interface UploadedFile {
  id: string;
  filename: string;
  size: number;
  kind: string;
  content_type?: string;
  analysis_summary?: string;
}

type Focus = "list" | "upload";

export function FilesTab(props: { active: boolean }) {
  const [focus, setFocus] = useState<Focus>("list");
  const [path, setPath] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<string | null>(null);

  const { data, refresh } = usePolling(() => api.get<{ files: UploadedFile[] }>("/files"), [], 6000);
  const files = data?.files || [];

  useWsEvent((ev) => {
    if (ev.type === "file_uploaded") refresh();
  });

  const listActive = props.active && focus === "list";
  const { index, setIndex, selected } = useListNav(files, listActive);

  useKeyboard((key) => {
    if (!props.active) return;
    if (key.name === "tab") {
      setFocus((f) => (f === "list" ? "upload" : "list"));
      return;
    }
    if (key.name === "escape") {
      setFocus("list");
      return;
    }
    if (focus === "list" && selected && key.sequence === "v") {
      api
        .get<{ content: string; truncated: boolean }>(`/files/${selected.id}/content`)
        .then((d) => setPreview(d.content + (d.truncated ? "\n…(troncato)" : "")))
        .catch((e) => setError(e.message));
    }
  });

  const upload = async () => {
    const p = path.trim();
    if (!p) return;
    try {
      const data = readFileSync(p);
      await api.uploadFile("/upload", { name: basename(p), data }, { kind: "auto" });
      setPath("");
      setFocus("list");
      refresh();
    } catch (e: any) {
      setError(e.message);
    }
  };

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
    <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
        <Panel title={`File (${files.length})${focus === "list" ? " ◀" : ""}`} flexGrow={1}>
          {files.length === 0 ? (
            <EmptyState label="nessun file caricato" />
          ) : (
            <scrollbox style={{ flexGrow: 1 }}>
              <box style={{ flexDirection: "column" }}>
                {files.map((f, i) => (
                  <ListRow key={f.id} selected={i === index} onClick={() => setIndex(i)}>
                    <text>
                      <span fg={f.kind === "js_library" ? theme.violet : theme.code}>[{f.kind}]</span>{" "}
                      <span fg={theme.text}>{f.filename}</span>{" "}
                      <span fg={theme.textDim}>({f.size}B) {f.id}</span>
                    </text>
                  </ListRow>
                ))}
              </box>
            </scrollbox>
          )}
        </Panel>
        <Panel title={`Carica file locale${focus === "upload" ? " ◀" : ""}`} height={4}>
          <text fg={theme.textDim}>percorso assoluto sul filesystem di questa TUI:</text>
          <input
            placeholder="/percorso/al/file.har"
            value={path}
            onInput={setPath}
            onSubmit={upload}
            focused={props.active && focus === "upload"}
            textColor={theme.text}
          />
        </Panel>
      </box>
      <Panel title="Anteprima / dettaglio" width={56}>
        <scrollbox style={{ flexGrow: 1 }}>
          {selected ? <FieldList obj={selected} /> : <EmptyState label="seleziona un file" />}
          {preview ? (
            <box style={{ flexDirection: "column", marginTop: 1 }}>
              <text fg={theme.textDim}>contenuto:</text>
              <text fg={theme.text}>{preview}</text>
            </box>
          ) : null}
        </scrollbox>
      </Panel>
    </box>
      <StatusLine error={error} />
      <HintBar hints={[["Tab", "lista ↔ upload"], ["v", "anteprima contenuto (lista)"], ["Invio", "carica file"]]} />
    </box>
  );
}
