import React, { useEffect } from "react";
import { useKeyboard, useTerminalDimensions } from "@opentui/react";
import { theme } from "../lib/theme";
import { KeyCap } from "../ui/KeyCap";
import { closeModal, isTopModal, modalClosedJustNow, openModal, useModalStack } from "../lib/modal";

export function ModalHost() {
  const stack = useModalStack();
  if (!stack.length) return null;
  return (
    <>
      {stack.map((entry) => (
        <box
          key={entry.id}
          style={{
            position: "absolute",
            top: 0,
            left: 0,
            right: 0,
            bottom: 0,
            justifyContent: "center",
            alignItems: "center",
            backgroundColor: theme.scrim, // più scuro del contenuto: la finestra si stacca
          }}
        >
          {entry.node}
        </box>
      ))}
    </>
  );
}

// Finestra flottante: bordo arrotondato (colore = borderColor, di default accento), titolo nel bordo.
export function ModalFrame(props: { title: string; width?: number; borderColor?: string; children: React.ReactNode }) {
  const { width: termW } = useTerminalDimensions();
  const w = Math.max(30, Math.min(props.width ?? 80, termW - 2)); // mai oltre lo schermo
  const color = props.borderColor || theme.lineFocus;
  return (
    <box
      border
      borderStyle="rounded"
      borderColor={color}
      title={` ${props.title} `}
      titleAlignment="left"
      titleColor={color}
      style={{
        backgroundColor: theme.bg1,
        flexDirection: "column",
        width: w,
        paddingLeft: 1,
        paddingRight: 1,
        paddingTop: 1,
        paddingBottom: 1,
        gap: 1,
      }}
    >
      <box style={{ flexDirection: "column" }}>{props.children}</box>
    </box>
  );
}

export function useModalKeys(getId: () => number, handler: (key: any) => void) {
  useKeyboard((key) => {
    if (!isTopModal(getId()) || modalClosedJustNow()) return;
    handler(key);
  });
}

function ConfirmBody(props: {
  id: () => number;
  title: string;
  lines: string[];
  danger?: boolean;
  resolve: (v: boolean) => void;
}) {
  const answer = (v: boolean) => {
    closeModal(props.id());
    props.resolve(v);
  };
  useModalKeys(props.id, (key) => {
    if (key.sequence === "y" || key.sequence === "Y") answer(true);
    else if (key.sequence === "n" || key.sequence === "N" || key.name === "escape") answer(false);
  });
  return (
    <ModalFrame title={props.title} borderColor={props.danger ? theme.sev.critical : theme.lineFocus} width={76}>
      {props.lines.map((l, i) => (
        <text key={i} fg={theme.text}>
          {l}
        </text>
      ))}
      <text> </text>
      <box style={{ flexDirection: "row", gap: 2 }}>
        <KeyCap k="y" label="conferma" />
        <KeyCap k="n/Esc" label="annulla" />
      </box>
    </ModalFrame>
  );
}

export function confirmYN(title: string, lines: string[] = [], danger = false): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    let id = 0;
    id = openModal(<ConfirmBody id={() => id} title={title} lines={lines} danger={danger} resolve={resolve} />);
  });
}

export function useCloseOnUnmount(id: number | null) {
  useEffect(() => {
    return () => {
      if (id != null) closeModal(id);
    };
  }, [id]);
}
