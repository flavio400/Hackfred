import React from "react";
import { useTabHints } from "../lib/hints";
import { theme } from "../lib/theme";

export function ViewFrame(props: { command: string; title: string; children: React.ReactNode }) {
  const hints = useTabHints();
  return (
    <box style={{ flexDirection: "column", flexGrow: 1, minHeight: 0 }}>
      <box style={{ height: 1, paddingLeft: 1, backgroundColor: "transparent" }}>
        <text fg={theme.textDim} wrapMode="none">
          <span fg={theme.accent}>{props.command}</span>
          <span> · Esc/Ctrl+Q indietro</span>
        </text>
      </box>
      <box style={{ flexDirection: "column", flexGrow: 1, minHeight: 0 }}>
        {props.children}
      </box>
      <box style={{ height: 1, paddingLeft: 1, backgroundColor: "transparent" }}>
        <text fg={theme.textMuted} wrapMode="none" truncate>
          {hints.slice(0, 5).map((h, i) => `${i ? "  " : ""}${h[0]} ${h[1]}`).join("")}
        </text>
      </box>
    </box>
  );
}