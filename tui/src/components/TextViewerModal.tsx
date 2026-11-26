import React, { useState } from "react";
import { closeModal, openModal } from "../lib/modal";
import { theme } from "../lib/theme";
import { ModalFrame, useModalKeys } from "./Modal";

const ROWS = 24;

function TextViewerBody(props: { id: () => number; title: string; text: string }) {
  const lines = props.text.split("\n");
  const [top, setTop] = useState(0);
  const max = Math.max(0, lines.length - ROWS);
  useModalKeys(props.id, (key) => {
    if (key.name === "escape" || key.sequence === "q") return closeModal(props.id());
    if (key.name === "down" || key.sequence === "j") setTop((t) => Math.min(max, t + 1));
    else if (key.name === "up" || key.sequence === "k") setTop((t) => Math.max(0, t - 1));
    else if (key.name === "pagedown" || key.sequence === " ") setTop((t) => Math.min(max, t + ROWS - 2));
    else if (key.name === "pageup") setTop((t) => Math.max(0, t - ROWS + 2));
    else if (key.name === "home") setTop(0);
    else if (key.name === "end") setTop(max);
  });
  return (
    <ModalFrame title={props.title} width={112}>
      {lines.slice(top, top + ROWS).map((l, i) => (
        <text key={top + i} fg={theme.text}>{l.length > 106 ? l.slice(0, 106) + "…" : l || " "}</text>
      ))}
      <text fg={theme.textMuted}>righe {Math.min(top + 1, lines.length)}–{Math.min(top + ROWS, lines.length)} di {lines.length}</text>
      <text>
        <span fg={theme.textDim}>↑/↓/Spazio</span> <span fg={theme.textMuted}>scorri</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>Esc</span> <span fg={theme.textMuted}>chiudi</span>
      </text>
    </ModalFrame>
  );
}

export function openTextViewer(title: string, text: string) {
  let id = 0;
  id = openModal(<TextViewerBody id={() => id} title={title} text={text} />);
}
