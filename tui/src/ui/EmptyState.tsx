import React from "react";
import { theme } from "../lib/theme";

/**
 * Stato vuoto. Forma completa: title + description + action ("prossima azione").
 * Compatibile con il vecchio uso `<EmptyState label="..." />`.
 */
export function EmptyState(props: { label?: string; title?: string; description?: string; action?: string }) {
  if (!props.title && !props.description && !props.action) {
    return <text fg={theme.textMuted}>{props.label ?? ""}</text>;
  }
  return (
    <box style={{ flexDirection: "column", paddingTop: 1 }}>
      <text fg={theme.textDim}>
        <b>{props.title ?? props.label ?? ""}</b>
      </text>
      {props.description ? <text fg={theme.textMuted}>{props.description}</text> : null}
      {props.action ? (
        <text fg={theme.accentText}>{theme.icon.sel + " " + props.action}</text>
      ) : null}
    </box>
  );
}
