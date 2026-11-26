import { useEffect, useState } from "react";

// Pannello "attivo" (ultimo cliccato): ottiene il bordo di focus.
let _activePanelId: string | null = null;
const _panelListeners = new Set<() => void>();

export function setActivePanel(id: string) {
  if (_activePanelId === id) return;
  _activePanelId = id;
  _panelListeners.forEach((fn) => fn());
}

export function useActivePanel(id: string): boolean {
  const [, force] = useState(0);
  useEffect(() => {
    const fn = () => force((n) => n + 1);
    _panelListeners.add(fn);
    return () => {
      _panelListeners.delete(fn);
    };
  }, []);
  return _activePanelId === id;
}
