import React, { useEffect, useMemo, useState } from "react";
import { useTerminalDimensions } from "@opentui/react";
import { api } from "../lib/api";
import { closeModal, openModal } from "../lib/modal";
import { theme } from "../lib/theme";
import { clip } from "../lib/format";
import { fuzzyFilter } from "../ui/pure";
import { KeyCap } from "../ui/KeyCap";
import { ModalFrame, useModalKeys } from "./Modal";

export interface PaletteItem {
  id: string;
  group: string; // Viste · Hunt · Comandi chat · Azioni
  label: string;
  hint?: string;
  run: () => void;
}

const ROWS = 12;

function PaletteBody(props: { id: () => number; base: PaletteItem[]; loadHunts: () => Promise<PaletteItem[]> }) {
  const { width: termW } = useTerminalDimensions();
  const [query, setQuery] = useState("");
  const [sel, setSel] = useState(0);
  const [hunts, setHunts] = useState<PaletteItem[]>([]);

  // Le hunt si caricano all'apertura; se fallisce restano le altre voci
  useEffect(() => {
    let alive = true;
    props.loadHunts().then((h) => alive && setHunts(h)).catch(() => {});
    return () => {
      alive = false;
    };
  }, []);

  const all = useMemo(() => [...props.base, ...hunts], [props.base, hunts]);
  const list = useMemo(() => fuzzyFilter(all, query, (it) => `${it.group} ${it.label} ${it.hint ?? ""}`), [all, query]);
  const cur = Math.min(sel, Math.max(0, list.length - 1));
  useEffect(() => setSel(0), [query]);

  const run = (it: PaletteItem | undefined) => {
    if (!it) return;
    closeModal(props.id());
    // piccolo ritardo: la nuova finestra non deve ricevere lo stesso tasto
    setTimeout(it.run, 50);
  };

  useModalKeys(props.id, (key) => {
    if (key.name === "escape") closeModal(props.id());
    else if (key.name === "down") setSel((i) => Math.min(list.length - 1, i + 1));
    else if (key.name === "up") setSel((i) => Math.max(0, i - 1));
    else if (key.name === "pagedown") setSel((i) => Math.min(list.length - 1, i + ROWS));
    else if (key.name === "pageup") setSel((i) => Math.max(0, i - ROWS));
  });

  const w = Math.max(40, Math.min(84, termW - 4));
  const start = Math.max(0, Math.min(cur - Math.floor(ROWS / 2), list.length - ROWS));
  const visible = list.slice(start, start + ROWS);
  const labelW = Math.max(16, w - 4 - 20);

  return (
    <ModalFrame title="Command palette" width={w}>
      <box style={{ backgroundColor: theme.bg2, height: 1, flexDirection: "row", paddingLeft: 1 }}>
        <text fg={theme.accent}>{"› "}</text>
        <box style={{ flexGrow: 1, height: 1 }}>
          <input
            placeholder="cerca viste, hunt, comandi, azioni…"
            value={query}
            onInput={setQuery}
            onSubmit={() => run(list[cur])}
            focused
            textColor={theme.text}
            backgroundColor={theme.bg2}
            focusedBackgroundColor={theme.bg2}
          />
        </box>
      </box>
      <box style={{ flexDirection: "column", marginTop: 1 }}>
        {list.length === 0 ? <text fg={theme.textMuted}>nessun risultato</text> : null}
        {visible.map((it, i) => {
          const idx = start + i;
          const on = idx === cur;
          return (
            <box
              key={it.id}
              onMouseDown={() => run(it)}
              style={{ flexDirection: "row", backgroundColor: on ? theme.bg2 : undefined }}
            >
              <text fg={on ? theme.accent : theme.subtle}>{on ? theme.icon.sel + " " : "  "}</text>
              <text fg={on ? theme.accentText : theme.text} wrapMode="none" truncate>
                {clip(it.label, labelW)}
              </text>
              <text fg={theme.textMuted}>{"  " + clip(it.hint ?? it.group, 18)}</text>
            </box>
          );
        })}
      </box>
      <box style={{ flexDirection: "row", gap: 2 }}>
        <KeyCap k="↑/↓" label="scegli" />
        <KeyCap k="Invio" label="esegui" />
        <KeyCap k="Esc" label="chiudi" />
      </box>
    </ModalFrame>
  );
}

/** Apre la palette. `base` = viste/comandi/azioni; le hunt vengono aggiunte da /hunts. */
export function openPalette(base: PaletteItem[], onHunt: (huntId: string) => void) {
  const loadHunts = async (): Promise<PaletteItem[]> => {
    const r = await api.get<{ hunts?: any[] }>("/hunts");
    return (r.hunts || []).map((h) => ({
      id: `hunt-${h.id}`,
      group: "Hunt",
      label: `hunt ${h.target || h.url || h.id}`,
      hint: String(h.status || ""),
      run: () => onHunt(h.id),
    }));
  };
  let id = 0;
  id = openModal(<PaletteBody id={() => id} base={base} loadHunts={loadHunts} />);
}
