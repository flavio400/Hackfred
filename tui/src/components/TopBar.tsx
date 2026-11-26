import React from "react";
import { useTerminalDimensions } from "@opentui/react";
import { theme } from "../lib/theme";
import { clip } from "../lib/format";
import { useLogoColors } from "../lib/logoTheme";
import { breakpoint } from "../ui/pure";
import { Chip } from "../ui/Chip";
import type { Counters } from "../lib/counters";

/** Barra superiore (1 riga): logo, breadcrumb, hunt attive, approvazioni, live/offline, kill-switch. */
export function TopBar(props: {
  crumbs: string[];
  counters: Counters;
  wsConnected: boolean;
  onKill: () => void;
  onApprovals: () => void;
}) {
  const { width } = useTerminalDimensions();
  const lc = useLogoColors();
  const bp = breakpoint(width);
  const c = props.counters;
  const narrow = bp === "narrow";
  const killActive = c.chainsActive + c.batchesActive;
  // Breadcrumb: su schermi stretti solo l'ultimo elemento
  const crumbs = narrow ? props.crumbs.slice(-1) : props.crumbs;
  const crumbText = clip(crumbs.join(` ${theme.icon.sep} `), narrow ? 18 : bp === "normal" ? 40 : 64);

  return (
    <box
      style={{
        flexDirection: "row",
        justifyContent: "space-between",
        height: 1,
        flexShrink: 0,
        paddingLeft: 1,
        paddingRight: 1,
        backgroundColor: theme.bg1,
      }}
    >
      <box style={{ flexDirection: "row", gap: 2, flexShrink: 1 }}>
        <text>
          <span fg={lc.logo1}>✻ </span>
          <b fg={theme.textBright}>Hackfred</b>
        </text>
        <text fg={theme.textMuted} wrapMode="none" truncate>
          {crumbText}
        </text>
      </box>
      <box style={{ flexDirection: "row", gap: 2, flexShrink: 0 }}>
        <text fg={c.huntsRunning > 0 ? theme.accent : theme.textMuted}>
          {theme.icon.run} {c.huntsRunning}
          {narrow ? "" : " hunt"}
        </text>
        <box onMouseDown={props.onApprovals} style={{ flexShrink: 0 }}>
          <text fg={c.approvals > 0 ? theme.warning : theme.textMuted}>
            {theme.icon.warn} {c.approvals}
            {narrow ? "" : " da approvare"}
          </text>
        </box>
        <text fg={props.wsConnected ? theme.success : theme.danger}>
          {theme.icon.dot}
          {narrow ? "" : props.wsConnected ? " live" : " offline"}
        </text>
        <box onMouseDown={props.onKill} style={{ flexShrink: 0 }}>
          {killActive > 0 ? (
            <Chip label={narrow ? `${killActive}` : `Kill ${killActive}`} color={theme.sev.critical} variant="solid" />
          ) : (
            <text fg={theme.subtle}>{narrow ? "Kill" : " Kill "}</text>
          )}
        </box>
      </box>
    </box>
  );
}
