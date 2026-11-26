import React from "react";
import { sample } from "./Gradient";

// Font a blocchi 5x5, solo le lettere di "HACKFRED" (stile "figlet" minimale,
const FONT: Record<string, string[]> = {
  H: ["1...1", "1...1", "11111", "1...1", "1...1"],
  A: [".111.", "1...1", "11111", "1...1", "1...1"],
  C: [".1111", "1....", "1....", "1....", ".1111"],
  K: ["1...1", "1..1.", "111..", "1..1.", "1...1"],
  F: ["11111", "1....", "1111.", "1....", "1...."],
  R: ["1111.", "1...1", "1111.", "1..1.", "1...1"],
  E: ["11111", "1....", "1111.", "1....", "11111"],
  D: ["1111.", "1...1", "1...1", "1...1", "1111."],
  " ": [".....", ".....", ".....", ".....", "....."],
};

function buildGrid(text: string, scaleX: number, gap: number): boolean[][] {
  const glyphs = Array.from(text.toUpperCase()).map((ch) => FONT[ch] ?? FONT[" "]);
  const rows = 5;
  const grid: boolean[][] = [];
  for (let r = 0; r < rows; r++) {
    const row: boolean[] = [];
    glyphs.forEach((glyph, gi) => {
      for (const cell of glyph[r]) for (let k = 0; k < scaleX; k++) row.push(cell === "1");
      if (gi < glyphs.length - 1) for (let k = 0; k < gap; k++) row.push(false);
    });
    grid.push(row);
  }
  return grid;
}

// Stile: tratto pieno e grassetto + ombra a blocchi (░) in basso a destra.
export function AsciiTitle(props: { text: string; stops: string[]; scaleX?: number; gap?: number; shadowColor?: string }) {
  const grid = buildGrid(props.text, props.scaleX ?? 1, props.gap ?? 1);
  const w = grid[0].length;
  const h = grid.length;
  const shadow = props.shadowColor ?? "#4a505c";
  const filled = (r: number, c: number) => r >= 0 && c >= 0 && r < h && c < w && grid[r][c];
  const lines: React.ReactNode[] = [];
  for (let r = 0; r < h + 1; r++) {
    const cells: React.ReactNode[] = [];
    for (let c = 0; c < w + 1; c++) {
      if (filled(r, c)) {
        cells.push(<b key={c} fg={sample(props.stops, w > 1 ? c / (w - 1) : 0)}>█</b>);
      } else if (filled(r - 1, c - 1)) {
        cells.push(<span key={c} fg={shadow}>░</span>);
      } else {
        cells.push(<span key={c}> </span>);
      }
    }
    lines.push(<text key={r}>{cells}</text>);
  }
  return <box style={{ flexDirection: "column" }}>{lines}</box>;
}
