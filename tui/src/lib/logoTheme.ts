import { useSyncExternalStore } from "react";
import { theme } from "./theme";

// Gradiente del logo: arancione (default, brand) oppure verde. Si cambia con Ctrl+G.
export type LogoMode = "orange" | "green";

export interface LogoColors {
  logo1: string; logo2: string; logo3: string; logo4: string;
}

const ORANGE: LogoColors = { logo1: theme.logo1, logo2: theme.logo2, logo3: theme.logo3, logo4: theme.logo4 };
const GREEN: LogoColors = { logo1: "#7dff8f", logo2: "#35e068", logo3: "#16a84c", logo4: "#0b6a30" };

let mode: LogoMode = "orange";
const listeners = new Set<() => void>();

export function toggleLogoMode() {
  mode = mode === "orange" ? "green" : "orange";
  listeners.forEach((fn) => fn());
}

function subscribe(fn: () => void) {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

export function useLogoColors(): LogoColors {
  const m = useSyncExternalStore(subscribe, () => mode);
  return m === "green" ? GREEN : ORANGE;
}
