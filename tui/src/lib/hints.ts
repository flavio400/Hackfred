import { useEffect, useState } from "react";

export type Hint = [string, string];

let current: Hint[] = [];
const listeners = new Set<() => void>();

export function setTabHints(h: Hint[]) {
  current = h;
  listeners.forEach((fn) => fn());
}

export function useTabHints(): Hint[] {
  const [, force] = useState(0);
  useEffect(() => {
    const fn = () => force((n) => n + 1);
    listeners.add(fn);
    return () => {
      listeners.delete(fn);
    };
  }, []);
  return current;
}
