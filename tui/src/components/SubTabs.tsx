import React from "react";
import { theme } from "../lib/theme";

export function SubTabs(props: {
  labels: string[];
  index: number;
  focused: boolean;
  onSelect: (i: number) => void;
}) {
  return (
    <box style={{ flexDirection: "row", paddingLeft: 1, height: 1, gap: 1 }}>
      {props.labels.map((label, i) => {
        const sel = i === props.index;
        return (
          <box
            key={label}
            onMouseDown={() => props.onSelect(i)}
            style={{ backgroundColor: sel ? theme.bgPanelAlt : undefined, paddingLeft: 1, paddingRight: 1 }}
          >
            <text fg={sel ? theme.accentText : theme.textDim}>{label}</text>
          </box>
        );
      })}
    </box>
  );
}
