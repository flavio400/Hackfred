import React from "react";

function hex(c: string): [number, number, number] {
  return [parseInt(c.slice(1, 3), 16), parseInt(c.slice(3, 5), 16), parseInt(c.slice(5, 7), 16)];
}

export function sample(stops: string[], t: number): string {
  if (stops.length === 1) return stops[0];
  const p = Math.min(Math.max(t, 0), 1) * (stops.length - 1);
  const i = Math.min(Math.floor(p), stops.length - 2);
  const f = p - i;
  const a = hex(stops[i]);
  const b = hex(stops[i + 1]);
  const m = a.map((v, k) => Math.round(v + (b[k] - v) * f));
  return "#" + m.map((v) => v.toString(16).padStart(2, "0")).join("");
}

export function Gradient(props: { text: string; stops: string[]; bold?: boolean }) {
  const chars = Array.from(props.text);
  const n = Math.max(chars.length - 1, 1);
  return (
    <text>
      {chars.map((ch, i) =>
        props.bold ? (
          <b key={i} fg={sample(props.stops, i / n)}>{ch}</b>
        ) : (
          <span key={i} fg={sample(props.stops, i / n)}>{ch}</span>
        ),
      )}
    </text>
  );
}
