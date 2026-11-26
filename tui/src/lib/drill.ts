import React from "react";

let stack: React.ReactNode[] = [];
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((fn) => fn());

export function openDrill(node: React.ReactNode): number {
  stack = [...stack, node];
  emit();
  return stack.length;
}
export function closeDrill(): void {
  stack = stack.slice(0, -1);
  emit();
}
export function drillStack(): React.ReactNode[] { return stack; }
export function useDrillStack(): React.ReactNode[] {
  const [, force] = React.useState(0);
  React.useEffect(() => {
    const fn = () => force((n) => n + 1);
    listeners.add(fn);
    return () => { listeners.delete(fn); };
  }, []);
  return stack;
}
export function clearDrill(): void { stack = []; emit(); }