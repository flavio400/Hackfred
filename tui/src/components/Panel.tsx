import React, { useEffect } from "react";
import { useTerminalDimensions } from "@opentui/react";
import { theme } from "../lib/theme";
import { setTabHints, type Hint } from "../lib/hints";
import { Card } from "../ui/Card";
import { KeyCap, keyCapWidth } from "../ui/KeyCap";
import { Spinner } from "../ui/Spinner";

// Stato del pannello attivo: ora vive in ui/activePanel (stessi export di prima)
export { setActivePanel, useActivePanel } from "../ui/activePanel";

/** Wrapper di compatibilità: stessa firma di prima, ora disegna una Card. */
export function Panel(props: {
  title?: string;
  flexGrow?: number;
  width?: number | `${number}%` | "auto";
  height?: number | `${number}%` | "auto";
  children?: React.ReactNode;
}) {
  return (
    <Card title={props.title} flexGrow={props.flexGrow} width={props.width} height={props.height}>
      {props.children}
    </Card>
  );
}

export function HintBar(props: { hints: Hint[] }) {
  const key = JSON.stringify(props.hints);
  useEffect(() => {
    setTabHints(props.hints);
    return () => setTabHints([]);
  }, [key]);
  return null;
}

const GAP = 2; // spazio tra un KeyCap e il successivo
const hintLen = (h: Hint) => keyCapWidth(h[0], h[1]);

// Tiene solo gli hint che entrano in `avail` celle.
function fit(hints: Hint[], avail: number): Hint[] {
  const out: Hint[] = [];
  let used = 0;
  for (const h of hints) {
    const len = hintLen(h) + (out.length ? GAP : 0);
    if (used + len > avail) break;
    out.push(h);
    used += len;
  }
  return out;
}

function Hints(props: { hints: Hint[]; onSelect?: (key: string) => void }) {
  return (
    <box style={{ flexDirection: "row", gap: GAP }}>
      {props.hints.map(([key, label], i) => (
        <KeyCap key={i} k={key} label={label} onPress={props.onSelect ? () => props.onSelect!(key) : undefined} />
      ))}
    </box>
  );
}

export function Footer(props: { left: Hint[]; right: Hint[]; onRightSelect?: (key: string) => void }) {
  const { width } = useTerminalDimensions();
  const inner = Math.max(10, width - 2);
  const right = fit(props.right, Math.floor(inner * 0.6));
  const rightLen = right.reduce((n, h, i) => n + hintLen(h) + (i ? GAP : 0), 0);
  const left = fit(props.left, Math.max(0, inner - rightLen - 3));
  return (
    <box
      style={{
        flexDirection: "row",
        justifyContent: "space-between",
        height: 2,
        paddingLeft: 1,
        paddingRight: 1,
        backgroundColor: theme.bg1,
      }}
    >
      <Hints hints={left} />
      <Hints hints={right} onSelect={props.onRightSelect} />
    </box>
  );
}

export function StatusLine(props: { error?: string | null; loading?: boolean; info?: string | null }) {
  if (props.error) {
    return <text fg={theme.danger}>{theme.icon.sub} {props.error}</text>;
  }
  if (props.loading) {
    return <Spinner label="caricamento…" />;
  }
  if (props.info) {
    return <text fg={theme.textMuted}>{theme.icon.sub} {props.info}</text>;
  }
  return <text></text>;
}
