import React from "react";
import { theme } from "../lib/theme";

/** Tasto in grassetto su bg3 + descrizione attenuata. */
export function KeyCap(props: { k: string; label?: string; onPress?: () => void }) {
  return (
    <box onMouseDown={props.onPress ? () => props.onPress!() : undefined} style={{ flexDirection: "row", flexShrink: 0 }}>
      <text fg={theme.textBright} bg={theme.bg3}>
        <b>{` ${props.k} `}</b>
      </text>
      {props.label ? <text fg={theme.textMuted}>{" " + props.label}</text> : null}
    </box>
  );
}

/** Larghezza in celle di un KeyCap (per il troncamento del footer). */
export function keyCapWidth(k: string, label?: string): number {
  return k.length + 2 + (label ? 1 + label.length : 0);
}
