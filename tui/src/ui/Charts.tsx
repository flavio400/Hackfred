import React from "react";
import { theme } from "../lib/theme";
import { SEV_ORDER, gaugeParts, sevLabel, sparkline, stackedBarSegments, type Sev } from "./pure";

export function Sparkline(props: { values: number[]; width?: number; color?: string }) {
  const s = sparkline(props.values, props.width);
  return <text fg={props.color ?? theme.accent}>{s || "—"}</text>;
}

/** Barra con traccia di sfondo ░, riempimento █ e percentuale. */
export function Gauge(props: { pct: number; width?: number; color?: string; showPct?: boolean }) {
  const g = gaugeParts(props.pct, props.width ?? 20);
  return (
    <text>
      <span fg={props.color ?? theme.accent}>{"█".repeat(g.filled)}</span>
      <span fg={theme.line}>{"░".repeat(g.empty)}</span>
      {props.showPct === false ? null : <span fg={theme.textDim}>{` ${g.pct}%`}</span>}
    </text>
  );
}

/** Barra impilata per severità (+ legenda opzionale). */
export function StackedBar(props: { counts: Partial<Record<Sev, number>>; width?: number; legend?: boolean }) {
  const items = SEV_ORDER.map((k) => ({ key: k, value: props.counts[k] ?? 0 }));
  const segs = stackedBarSegments(items, props.width ?? 30);
  const total = items.reduce((n, i) => n + i.value, 0);
  return (
    <box style={{ flexDirection: "column" }}>
      <text>
        {total === 0 ? (
          <span fg={theme.line}>{"░".repeat(props.width ?? 30)}</span>
        ) : (
          segs.map((s) => (
            <span key={s.key} fg={theme.sev[s.key]}>
              {"█".repeat(s.len)}
            </span>
          ))
        )}
      </text>
      {props.legend ? (
        <text>
          {items.map((i, n) => (
            <span key={i.key} fg={theme.sev[i.key]}>
              {(n ? "  " : "") + theme.icon.dot + " " + sevLabel(i.key) + " " + i.value}
            </span>
          ))}
        </text>
      ) : null}
    </box>
  );
}
