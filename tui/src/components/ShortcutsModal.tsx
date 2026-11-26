import React, { useState } from "react";
import { closeModal, openModal } from "../lib/modal";
import { theme } from "../lib/theme";
import { ModalFrame, useModalKeys } from "./Modal";

export interface ShortcutItem {
  key: string;
  label: string;
  onActivate: () => void;
}
export interface ShortcutSection {
  title: string;
  accent?: boolean;
  items: ShortcutItem[];
}

type Row = { kind: "head"; title: string; accent?: boolean } | { kind: "item"; item: ShortcutItem; n: number };
const ROWS = 24;

function ShortcutsBody(props: { id: () => number; sections: ShortcutSection[] }) {
  const rows: Row[] = [];
  let n = 0;
  props.sections.forEach((s) => {
    if (!s.items.length) return;
    rows.push({ kind: "head", title: s.title, accent: s.accent });
    s.items.forEach((item) => rows.push({ kind: "item", item, n: n++ }));
  });
  const total = n;
  const [sel, setSel] = useState(0);

  const activate = (item: ShortcutItem) => {
    closeModal(props.id());
    item.onActivate();
  };
  const itemAt = (i: number) => (rows.find((r) => r.kind === "item" && r.n === i) as Extract<Row, { kind: "item" }> | undefined)?.item;

  useModalKeys(props.id, (key) => {
    if (key.name === "escape" || key.sequence === "q" || key.name === "f1" || (key.ctrl && key.name === "i") || (key.name === "i" && (key.meta || key.option))) return closeModal(props.id());
    if (key.name === "down" || key.sequence === "j") setSel((i) => Math.min(total - 1, i + 1));
    else if (key.name === "up" || key.sequence === "k") setSel((i) => Math.max(0, i - 1));
    else if (key.name === "pagedown") setSel((i) => Math.min(total - 1, i + 10));
    else if (key.name === "pageup") setSel((i) => Math.max(0, i - 10));
    else if (key.name === "return") {
      const it = itemAt(sel);
      if (it) activate(it);
    }
  });

  const selRow = rows.findIndex((r) => r.kind === "item" && r.n === sel);
  const start = Math.max(0, Math.min(selRow - Math.floor(ROWS / 2), rows.length - ROWS));
  const visible = rows.slice(start, start + ROWS);

  return (
    <ModalFrame title="Scorciatoie" width={100}>
      {start > 0 ? <text fg={theme.textMuted}>  ↑ altre voci</text> : null}
      {visible.map((r, i) =>
        r.kind === "head" ? (
          <text key={"h" + start + i} fg={r.accent ? theme.accentText : theme.textDim}>── {r.title}</text>
        ) : (
          <box
            key={"i" + r.n}
            onMouseDown={() => {
              setSel(r.n);
              activate(r.item);
            }}
            style={{ flexDirection: "row", backgroundColor: r.n === sel ? theme.bgInputFocused : undefined }}
          >
            <text fg={r.n === sel ? theme.accentText : theme.text}>{(r.n === sel ? "❯ " : "  ") + r.item.key.padEnd(18)}</text>
            <text fg={r.n === sel ? theme.accentText : theme.textMuted}>{r.item.label}</text>
          </box>
        ),
      )}
      {start + ROWS < rows.length ? <text fg={theme.textMuted}>  ↓ altre voci</text> : null}
      <text>
        <span fg={theme.textDim}>clic/Invio</span> <span fg={theme.textMuted}>esegui</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>↑/↓</span> <span fg={theme.textMuted}>scorri</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>Esc/Ctrl+I</span> <span fg={theme.textMuted}>chiudi</span>
      </text>
    </ModalFrame>
  );
}

export function openShortcuts(sections: ShortcutSection[]) {
  let id = 0;
  id = openModal(<ShortcutsBody id={() => id} sections={sections} />);
}
