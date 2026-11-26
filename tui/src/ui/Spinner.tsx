import React, { useEffect, useState } from "react";
import { theme } from "../lib/theme";
import { spinnerFrame } from "./pure";

// Un solo timer condiviso (100 ms = 10 aggiornamenti/s), attivo solo se c'è almeno uno spinner montato.
let tick = 0;
let timer: ReturnType<typeof setInterval> | null = null;
const subs = new Set<() => void>();

function subscribe(fn: () => void): () => void {
  subs.add(fn);
  if (!timer) {
    timer = setInterval(() => {
      tick++;
      subs.forEach((f) => f());
    }, 100);
  }
  return () => {
    subs.delete(fn);
    if (subs.size === 0 && timer) {
      clearInterval(timer);
      timer = null;
    }
  };
}

/** Spinner braille; si ferma da solo allo smontaggio. */
export function Spinner(props: { label?: string; color?: string }) {
  const [, force] = useState(0);
  useEffect(() => subscribe(() => force((n) => n + 1)), []);
  return <text fg={props.color ?? theme.accent}>{spinnerFrame(tick) + (props.label ? " " + props.label : "")}</text>;
}
