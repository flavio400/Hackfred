import React from "react";
import { useTerminalDimensions } from "@opentui/react";
import { theme } from "../lib/theme";
import { dismissToast, useToasts, type ToastType } from "../lib/toast";
import { toastWidth } from "../ui/pure";

const ICONS: Record<ToastType, string> = {
  info: theme.icon.dot,
  success: theme.icon.ok,
  error: theme.icon.err,
  warning: theme.icon.warn,
};

// Colore della barra a sinistra e dell'icona (accento solo per info)
const COLORS: Record<ToastType, string> = {
  info: theme.accent,
  success: theme.success,
  error: theme.sev.critical,
  warning: theme.warning,
};

export function ToastHost() {
  const toasts = useToasts();
  const { width: termW } = useTerminalDimensions();
  if (!toasts.length) return null;
  return (
    <box style={{ position: "absolute", right: 1, bottom: 2, flexDirection: "column", width: toastWidth(termW), gap: 0 }}>
      {toasts.map((t) => (
        <box
          key={t.id}
          onMouseDown={() => dismissToast(t.id)}
          border={["left"]}
          borderStyle="heavy"
          borderColor={COLORS[t.type]}
          style={{ backgroundColor: theme.bg2, paddingLeft: 1, paddingRight: 1 }}
        >
          <text>
            <span fg={COLORS[t.type]}>{ICONS[t.type]}</span> <span fg={theme.text}>{t.message}</span>
          </text>
        </box>
      ))}
    </box>
  );
}
