import React from "react";
import { useLogoColors } from "../lib/logoTheme";

// Logo Hackfred: il polpo pixel-art 8x8 dello sprite #octo-logo di index.html
const SPRITE = [
  ".#####..",
  "########",
  "##.##.##",
  "########",
  "##.##.##",
  "#..#...#",
];

function row(top: string, bottom: string, scale: number): string {
  let out = "";
  for (let x = 0; x < top.length; x++) {
    const t = top[x] === "#";
    const b = bottom[x] === "#";
    const ch = t && b ? "█" : t ? "▀" : b ? "▄" : " ";
    out += ch.repeat(scale);
  }
  return out;
}

const DOT_BITS = [
  [0x01, 0x08],
  [0x02, 0x10],
  [0x04, 0x20],
  [0x40, 0x80],
];

function brailleRow(cellRow: number): string {
  let out = "";
  for (let cx = 0; cx < SPRITE[0].length / 2; cx++) {
    let bits = 0;
    for (let dy = 0; dy < 4; dy++) {
      for (let dx = 0; dx < 2; dx++) {
        if (SPRITE[cellRow * 4 + dy]?.[cx * 2 + dx] === "#") bits |= DOT_BITS[dy][dx];
      }
    }
    out += String.fromCharCode(0x2800 + bits);
  }
  return out;
}

export function Logo(props: { scale?: number; small?: boolean }) {
  const lc = useLogoColors();
  if (props.small) {
    const c = [lc.logo1, lc.logo3];
    return (
      <box style={{ flexDirection: "column", height: 2, flexShrink: 0 }}>
        {[0, 1].map((i) => (
          <text key={i} fg={c[i]}>
            {brailleRow(i)}
          </text>
        ))}
      </box>
    );
  }
  const scale = props.scale ?? 1;
  const colors = [lc.logo1, lc.logo2, lc.logo4];
  return (
    <box style={{ flexDirection: "column", height: 3, flexShrink: 0 }}>
      {[0, 1, 2].map((i) => (
        <text key={i} fg={colors[i]}>
          {row(SPRITE[i * 2], SPRITE[i * 2 + 1], scale)}
        </text>
      ))}
    </box>
  );
}
