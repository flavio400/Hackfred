import React, { useState } from "react";
import { theme } from "../lib/theme";
import { closeModal, openModal } from "../lib/modal";
import { ModalFrame, useModalKeys } from "./Modal";
import { TextEditor } from "./TextEditor";

function JsonEditorBody(props: {
  id: () => number;
  title: string;
  initial: unknown;
  onSave: (parsed: any) => void | Promise<void>;
}) {
  const [text, setText] = useState(
    typeof props.initial === "string" ? props.initial : JSON.stringify(props.initial ?? {}, null, 2),
  );
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useModalKeys(props.id, (key) => {
    if (key.name === "escape") {
      closeModal(props.id());
    } else if (key.ctrl && key.name === "s" && !busy) {
      let parsed: any;
      try {
        parsed = JSON.parse(text);
      } catch (e: any) {
        setError("JSON non valido: " + (e?.message || e));
        return;
      }
      setBusy(true);
      Promise.resolve(props.onSave(parsed))
        .then(() => closeModal(props.id()))
        .catch((e: any) => {
          setError(e?.message || String(e));
          setBusy(false);
        });
    }
  });

  return (
    <ModalFrame title={props.title} width={90}>
      <TextEditor value={text} onChange={(v) => { setText(v); setError(null); }} focused height={16} />
      <text fg={error ? theme.danger : theme.textMuted}>{error ? "⚠ " + error : busy ? "salvataggio…" : " "}</text>
      <text>
        <span fg={theme.textDim}>Ctrl+S</span> <span fg={theme.textMuted}>salva</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>Esc</span> <span fg={theme.textMuted}>annulla</span>
      </text>
    </ModalFrame>
  );
}

export function editJson(title: string, initial: unknown, onSave: (parsed: any) => void | Promise<void>) {
  let id = 0;
  id = openModal(<JsonEditorBody id={() => id} title={title} initial={initial} onSave={onSave} />);
}
