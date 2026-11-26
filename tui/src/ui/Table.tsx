import React, { useEffect, useRef, useState } from "react";
import { useTerminalDimensions } from "@opentui/react";
import { theme } from "../lib/theme";
import { computeColumnWidths, fitCell } from "./pure";
import { EmptyState } from "./EmptyState";

export interface TableColumn<T> {
  key: string;
  header: string;
  width?: number | "flex";
  align?: "left" | "right";
  /** Cella personalizzata (es. Chip). Se assente si mostra row[key] troncato con "…". */
  render?: (row: T, selected: boolean) => React.ReactNode;
  /** Accessor del testo (default: row[key]). */
  value?: (row: T) => string;
  /** Colore del testo per le celle senza render. */
  color?: (row: T) => string | undefined;
}

let _tableCounter = 0;

/** Tabella con colonne allineate, riga selezionata a tutta larghezza (bg2 + ❯) e scroll. */
export function Table<T>(props: {
  columns: TableColumn<T>[];
  rows: T[];
  selectedIndex: number;
  onSelect?: (i: number) => void;
  emptyLabel?: React.ReactNode;
  getKey?: (row: T, i: number) => string;
  /** Larghezza forzata; di default è misurata dal contenitore. */
  width?: number;
  gap?: number;
}) {
  const [tid] = useState(() => `tbl-${++_tableCounter}`);
  const { width: termW } = useTerminalDimensions();
  const wrapRef = useRef<any>(null);
  const scrollRef = useRef<any>(null);
  const [measured, setMeasured] = useState(0);
  const gap = props.gap ?? 1;

  const measure = () => {
    const w = wrapRef.current?.width;
    if (typeof w === "number" && w > 0) setMeasured((m) => (m === w ? m : w));
  };
  useEffect(measure, []);

  // Tiene visibile la riga selezionata
  useEffect(() => {
    if (props.rows.length === 0) return;
    scrollRef.current?.scrollChildIntoView?.(`${tid}-r${props.selectedIndex}`, { align: "nearest" });
  }, [props.selectedIndex, props.rows.length]);

  const avail = props.width ?? (measured > 0 ? measured : Math.max(20, termW - 8));
  // marker (1) + gap, e 1 cella per la scrollbar
  const widths = computeColumnWidths(props.columns, avail - (1 + gap) - 1, gap);

  return (
    <box ref={wrapRef} onSizeChange={measure} style={{ flexDirection: "column", flexGrow: 1 }}>
      <box style={{ flexDirection: "row", gap, flexShrink: 0 }}>
        <text fg={theme.textMuted}> </text>
        {props.columns.map((c, i) => (
          <box key={c.key} style={{ width: widths[i], flexShrink: 0, overflow: "hidden" }}>
            <text fg={theme.label}>{fitCell(c.header, widths[i], c.align)}</text>
          </box>
        ))}
      </box>
      {props.rows.length === 0 ? (
        typeof props.emptyLabel === "string" || props.emptyLabel === undefined ? (
          <EmptyState label={(props.emptyLabel as string | undefined) ?? "nessun elemento"} />
        ) : (
          props.emptyLabel
        )
      ) : (
        <scrollbox ref={scrollRef} style={{ flexGrow: 1 }}>
          <box style={{ flexDirection: "column" }}>
            {props.rows.map((row, i) => {
              const sel = i === props.selectedIndex;
              return (
                <box
                  key={props.getKey ? props.getKey(row, i) : i}
                  id={`${tid}-r${i}`}
                  onMouseDown={props.onSelect ? () => props.onSelect!(i) : undefined}
                  style={{ flexDirection: "row", gap, backgroundColor: sel ? theme.bg2 : undefined }}
                >
                  <text fg={sel ? theme.accent : theme.subtle}>{sel ? theme.icon.sel : " "}</text>
                  {props.columns.map((c, ci) => (
                    <box key={c.key} style={{ width: widths[ci], flexShrink: 0, overflow: "hidden" }}>
                      {c.render ? (
                        c.render(row, sel)
                      ) : (
                        <text fg={c.color?.(row) ?? (sel ? theme.textBright : theme.text)}>
                          {fitCell(String((c.value ? c.value(row) : (row as any)[c.key]) ?? ""), widths[ci], c.align)}
                        </text>
                      )}
                    </box>
                  ))}
                </box>
              );
            })}
          </box>
        </scrollbox>
      )}
    </box>
  );
}
