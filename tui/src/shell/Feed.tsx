import React, { useEffect, useState } from "react";
import { wsClient, type WsEvent } from "../lib/api";
import { theme } from "../lib/theme";

/** Colore per famiglia di evento: si distinguono a colpo d'occhio errori, LLM, hunt, chain, operazioni. */
export function feedColor(t: string): string {
  if (!t) return theme.textDim;
  if (t.includes("error") || t.startsWith("payload_") || t === "hunt_failed") return theme.danger;
  if (t.startsWith("llm") || t.startsWith("micro_judge")) return theme.violet;
  if (t.startsWith("hunt_")) return theme.accent;
  if (t.startsWith("chain_") || t.startsWith("pipeline_")) return theme.area.arsenal;
  if (t.includes("approval") || t.includes("proposed") || t.includes("access_matrix") || t.includes("test_batch")) return theme.warning;
  if (t.startsWith("operation") || t.startsWith("manual_run")) return theme.success;
  if (t.includes("finding") || t.includes("capability")) return theme.sev.high;
  if (t.startsWith("mass_analysis")) return theme.code;
  return theme.textDim;
}

export function Feed(props: { active: boolean }) {
  const [events, setEvents] = useState<WsEvent[]>([]);
  useEffect(() => {
    const off = wsClient.on((ev) => {
      setEvents((prev) => [ev, ...prev].slice(0, 60));
    });
    return off;
  }, []);
  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minHeight: 0, overflow: "hidden", backgroundColor: theme.bg1, paddingLeft: 1, paddingRight: 1 }}>
      <text fg={theme.title} wrapMode="none" truncate><b>Feed</b></text>
      {events.length === 0 ? <text fg={theme.textMuted}>nessun evento</text> : null}
      {events.slice(0, 40).map((ev: any, i) => (
        <text key={i} wrapMode="none" truncate>
          <span fg={feedColor(ev.type)}>{theme.icon.dot} {ev.type}</span>
          {ev.hunt_id ? <span fg={theme.id}> {String(ev.hunt_id).slice(-8)}</span> : null}
        </text>
      ))}
    </box>
  );
}
