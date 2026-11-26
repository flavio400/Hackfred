import React from "react";
import { theme } from "../lib/theme";
import type { Counters } from "../lib/counters";

export function StatusBar(props: { counters: Counters; wsConnected: boolean; onKill: () => void; onApprovals?: () => void }) {
  const c = props.counters;
  return (
    <box style={{ flexDirection: "row", height: 1, backgroundColor: theme.bg1, paddingLeft: 1, paddingRight: 1, justifyContent: "space-between" }}>
      <text fg={props.wsConnected ? theme.success : theme.danger}>
        {theme.icon.dot} {props.wsConnected ? "live" : "offline"}
      </text>
      <text fg={c.huntsRunning > 0 ? theme.accent : theme.textMuted}>{theme.icon.run} {c.huntsRunning} hunt</text>
      <text fg={c.chainsActive > 0 ? theme.area.arsenal : theme.textMuted}>{theme.icon.run} {c.chainsActive} chain</text>
      <box onMouseDown={props.onApprovals ?? props.onKill}>
        <text fg={c.approvals > 0 ? theme.warning : theme.textMuted}>{theme.icon.warn} {c.approvals} da decidere</text>
      </box>
      <text fg={theme.textMuted} wrapMode="none"><span fg={theme.accentText}>n</span> prossimo  <span fg={theme.accentText}>[ ]</span> sezione  <span fg={theme.danger}>^K</span> kill</text>
    </box>
  );
}
