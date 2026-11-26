import React from "react";
import { statusColor, theme } from "../lib/theme";
import { statusLabelIt } from "../lib/format";
import { normSev, sevLabel } from "./pure";

/** Etichetta compatta: "soft" = testo colorato su bg3, "solid" = sfondo colorato. */
export function Chip(props: { label: string; color?: string; variant?: "solid" | "soft" }) {
  const color = props.color ?? theme.textDim;
  const text = ` ${props.label} `;
  if (props.variant === "solid") {
    return (
      <text fg={theme.bg0} bg={color} wrapMode="none">
        <b>{text}</b>
      </text>
    );
  }
  return (
    <text fg={color} bg={theme.bg3} wrapMode="none">
      {text}
    </text>
  );
}

/** Chip di stato backend (etichetta italiana, colore da statusColor). */
export function StatusChip(props: { status: string | undefined | null; variant?: "solid" | "soft" }) {
  return <Chip label={statusLabelIt(props.status)} color={statusColor(props.status)} variant={props.variant} />;
}

/** Chip di severità: Critica, Alta, Media, Bassa, Info. */
export function SevChip(props: { sev: string | undefined | null; variant?: "solid" | "soft" }) {
  const s = normSev(props.sev);
  return <Chip label={sevLabel(s)} color={theme.sev[s]} variant={props.variant} />;
}
