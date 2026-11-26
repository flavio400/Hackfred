import React, { useEffect, useRef, useState } from "react";
import { useKeyboard } from "@opentui/react";
import { theme } from "../lib/theme";
import { highlightYaml } from "./Markdown";

export function TextEditor(props: {
  value: string;
  onChange: (v: string) => void;
  focused: boolean;
  readOnly?: boolean;
  height?: number;
  tabInserts?: boolean;
}) {
  const [cursor, setCursor] = useState({ row: 0, col: 0 });
  const lines = props.value.split("\n");
  const row = Math.min(cursor.row, lines.length - 1);
  const col = Math.min(cursor.col, lines[row].length);
  const ref = useRef({ lines, row, col });
  ref.current = { lines, row, col };

  useEffect(() => {
    if (cursor.row !== row || cursor.col !== col) setCursor({ row, col });
  }, [row, col]);

  const commit = (nl: string[], r: number, c: number) => {
    props.onChange(nl.join("\n"));
    setCursor({ row: r, col: c });
  };

  useKeyboard((key) => {
    if (!props.focused) return;
    const { lines: ls, row: r, col: c } = ref.current;
    const line = ls[r];
    switch (key.name) {
      case "left":
        if (c > 0) setCursor({ row: r, col: c - 1 });
        else if (r > 0) setCursor({ row: r - 1, col: ls[r - 1].length });
        return;
      case "right":
        if (c < line.length) setCursor({ row: r, col: c + 1 });
        else if (r < ls.length - 1) setCursor({ row: r + 1, col: 0 });
        return;
      case "up":
        if (r > 0) setCursor({ row: r - 1, col: Math.min(c, ls[r - 1].length) });
        return;
      case "down":
        if (r < ls.length - 1) setCursor({ row: r + 1, col: Math.min(c, ls[r + 1].length) });
        return;
      case "home":
        setCursor({ row: r, col: 0 });
        return;
      case "end":
        setCursor({ row: r, col: line.length });
        return;
    }
    if (props.readOnly || key.ctrl || (key as any).meta) return;
    if (key.name === "return" || key.name === "enter") {
      const nl = [...ls.slice(0, r), line.slice(0, c), line.slice(c), ...ls.slice(r + 1)];
      commit(nl, r + 1, 0);
    } else if (key.name === "backspace") {
      if (c > 0) {
        const nl = [...ls];
        nl[r] = line.slice(0, c - 1) + line.slice(c);
        commit(nl, r, c - 1);
      } else if (r > 0) {
        const prev = ls[r - 1];
        const nl = [...ls.slice(0, r - 1), prev + line, ...ls.slice(r + 1)];
        commit(nl, r - 1, prev.length);
      }
    } else if (key.name === "delete") {
      if (c < line.length) {
        const nl = [...ls];
        nl[r] = line.slice(0, c) + line.slice(c + 1);
        commit(nl, r, c);
      } else if (r < ls.length - 1) {
        const nl = [...ls.slice(0, r), line + ls[r + 1], ...ls.slice(r + 2)];
        commit(nl, r, c);
      }
    } else if (key.name === "tab") {
      if (props.tabInserts === false) return;
      const nl = [...ls];
      nl[r] = line.slice(0, c) + "  " + line.slice(c);
      commit(nl, r, c + 2);
    } else if (typeof key.sequence === "string" && key.sequence.length > 0 && !key.sequence.startsWith("\x1b")) {
      const pasted = key.sequence.replace(/\r\n?/g, "\n");
      const parts = pasted.split("\n");
      const before = line.slice(0, c);
      const after = line.slice(c);
      if (parts.length === 1) {
        const nl = [...ls];
        nl[r] = before + pasted + after;
        commit(nl, r, c + pasted.length);
      } else {
        const mid = parts.slice(1, -1);
        const last = parts[parts.length - 1];
        const nl = [...ls.slice(0, r), before + parts[0], ...mid, last + after, ...ls.slice(r + 1)];
        commit(nl, r + parts.length - 1, last.length);
      }
    }
  });

  const height = props.height ?? 12;
  const start = Math.max(0, Math.min(row - Math.floor(height / 2), lines.length - height));
  const visible = lines.slice(start, start + height);
  return (
    <box style={{ flexDirection: "column", height, backgroundColor: theme.bgInput }}>
      {visible.map((l, i) => {
        const idx = start + i;
        if (!props.focused || idx !== row) {
          return <text key={idx} bg={theme.bgInput}>{highlightYaml(l || " ")}</text>;
        }
        return (
          <text key={idx} bg={theme.bgInput}>
            {highlightYaml(l.slice(0, col))}
            <span fg={theme.accentText}>▌</span>
            {highlightYaml(l.slice(col))}
          </text>
        );
      })}
    </box>
  );
}
