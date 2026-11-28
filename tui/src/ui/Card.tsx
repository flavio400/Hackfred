import React from "react";
import { theme } from "../lib/theme";

type Size = number | `${number}%` | "auto";

/** Pannello senza bordo: si stacca dal fondo per contrasto di superficie (bg1 su bg0); il titolo è una riga di testo. */
export function Card(props: {
  title?: string;
  flexGrow?: number;
  width?: Size;
  height?: Size;
  children?: React.ReactNode;
}) {
  return (
    <box
      style={{
        backgroundColor: "transparent",
        flexDirection: "column",
        flexGrow: props.flexGrow,
        // basis 0 + minWidth 0: i pannelli affiancati si dividono lo spazio per peso (flexGrow),
        // non in base alla lunghezza del loro contenuto (causa dei pannelli schiacciati)
        flexBasis: props.flexGrow ? 0 : undefined,
        minWidth: 0,
        minHeight: 0,
        overflow: "hidden",
        width: props.width,
        height: props.height,
        paddingLeft: 1,
        paddingRight: 1,
        paddingTop: 0,
        paddingBottom: 0,
      }}
    >
      {props.title ? (
        <text fg={theme.textMuted} wrapMode="none" truncate>
          {props.title}
        </text>
      ) : null}
      {props.children}
    </box>
  );
}
