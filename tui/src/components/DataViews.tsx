import React from "react";
import { theme, statusColor } from "../lib/theme";
import { statusLabelIt } from "../lib/format";

export function FieldList(props: { obj: Record<string, any> | null | undefined; skip?: string[] }) {
  if (!props.obj) return <text fg={theme.textMuted}>— nessun dato —</text>;
  const skip = new Set(props.skip || []);
  const entries = Object.entries(props.obj).filter(([k]) => !skip.has(k));
  const keyWidth = Math.min(24, entries.reduce((w, [k]) => Math.max(w, k.length), 0));
  return (
    <box style={{ flexDirection: "column" }}>
      {entries.map(([k, v]) => (
        <text key={k}>
          <span fg={theme.label}>{(k + ":").padEnd(keyWidth + 1)}</span> <span fg={valueColor(k, v)}>{formatValue(v)}</span>
        </text>
      ))}
    </box>
  );
}

/** Colore del valore per ruolo: url, id, numeri, booleani, stato. */
function valueColor(k: string, v: any): string {
  if (v === null || v === undefined) return theme.textMuted;
  if (typeof v === "boolean") return v ? theme.success : theme.danger;
  if (typeof v === "number") return theme.num;
  if (typeof v === "string") {
    if (/^https?:\/\//i.test(v)) return theme.link;
    if (/^(id|.*_id|.*_ids|hash.*)$/i.test(k)) return theme.id;
    if (/^(status|state|stato)$/i.test(k)) return statusColor(v);
    if (/^(severity|sev)$/i.test(k)) return (theme.sev as any)[v.toLowerCase()] ?? theme.text;
    return theme.text;
  }
  return theme.code; // oggetti / array (JSON)
}

function formatValue(v: any): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "string") return v.length > 300 ? v.slice(0, 300) + "…" : v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  try {
    const s = JSON.stringify(v);
    return s.length > 300 ? s.slice(0, 300) + "…" : s;
  } catch {
    return String(v);
  }
}

export function StatusBadge(props: { status: string | undefined | null }) {
  return <span fg={statusColor(props.status)}>{theme.icon.dot} {statusLabelIt(props.status)}</span>;
}

export function ListRow(props: { selected: boolean; onClick?: () => void; children: React.ReactNode }) {
  return (
    <box
      onMouseDown={props.onClick ? () => props.onClick!() : undefined}
      style={{
        flexDirection: "row",
        backgroundColor: props.selected ? theme.bgInputFocused : undefined,
        paddingLeft: 1,
      }}
    >
      <text fg={theme.accent}>{props.selected ? theme.icon.sel + " " : "  "}</text>
      {props.children}
    </box>
  );
}

// Compatibile con il vecchio uso: <EmptyState label="..." /> oppure title/description/action
export { EmptyState } from "../ui/EmptyState";
