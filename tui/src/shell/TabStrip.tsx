import React from "react";
import { useTerminalDimensions } from "@opentui/react";
import { theme } from "../lib/theme";
import { Logo } from "../components/Logo";
import type { AreaId } from "../router";

const AREAS: { id: AreaId; label: string; key: string }[] = [
  { id: "mission", label: "Mission", key: "1" },
  { id: "findings", label: "Findings", key: "2" },
  { id: "arsenal", label: "Arsenal", key: "3" },
  { id: "assets", label: "Assets", key: "4" },
];

export function TabStrip(props: { area: AreaId; onSelect: (a: AreaId) => void }) {
  const { height } = useTerminalDimensions();
  const compact = height < 30; // terminali bassi (es. 80×24): una riga, senza logo grande
  return (
    <box style={{ flexDirection: "row", height: compact ? 1 : 3, backgroundColor: theme.bg1, paddingLeft: 1, gap: 2, alignItems: "center" }}>
      {compact ? <text fg={theme.logo1} wrapMode="none"><b>✻</b></text> : <Logo />}
      <box style={{ flexDirection: "row", gap: 1, flexGrow: 1, alignItems: "center" }}>
        {AREAS.map((a) => {
          const sel = a.id === props.area;
          const col = theme.area[a.id];
          return (
            <box key={a.id} onMouseDown={() => props.onSelect(a.id)} style={{ paddingLeft: 1, paddingRight: 1, backgroundColor: sel ? theme.bg3 : undefined }}>
              <text fg={sel ? col : theme.textDim} wrapMode="none">
                <span fg={col}>{a.key} </span>
                {sel ? <b>{a.label}</b> : a.label}
              </text>
            </box>
          );
        })}
      </box>
      <text fg={theme.textMuted} wrapMode="none"><span fg={theme.accentText}>Ctrl+P</span> tasti</text>
    </box>
  );
}
