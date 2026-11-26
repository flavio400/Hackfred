
import { useState, useEffect, useCallback } from "react";
import { useKeyboard } from "@opentui/react";
import { wsClient, type WsEvent } from "./api";

export function useWsEvent(onEvent: (ev: WsEvent) => void, deps: unknown[] = []) {
  useEffect(() => {
    return wsClient.on(onEvent);
  }, deps);
}

export function useListNav<T>(items: T[], active: boolean) {
  const [index, setIndex] = useState(0);

  useEffect(() => {
    if (index > items.length - 1) setIndex(Math.max(0, items.length - 1));
  }, [items.length, index]);

  useKeyboard((key) => {
    if (!active || items.length === 0) return;
    if (key.name === "down" || key.sequence === "j") {
      setIndex((i) => Math.min(items.length - 1, i + 1));
    } else if (key.name === "up" || key.sequence === "k") {
      setIndex((i) => Math.max(0, i - 1));
    } else if (key.name === "home") {
      setIndex(0);
    } else if (key.name === "end") {
      setIndex(items.length - 1);
    }
  });

  const selected = items[index] as T | undefined;
  return { index, setIndex, selected };
}

export function usePolling<T>(
  fetcher: () => Promise<T>,
  deps: unknown[],
  intervalMs = 4000,
) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(() => {
    let cancelled = false;
    setLoading(true);
    fetcher()
      .then((d) => {
        if (!cancelled) {
          setData(d);
          setError(null);
        }
      })
      .catch((e) => {
        if (!cancelled) setError(e?.message || String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, deps);

  useEffect(() => {
    const cancel = refresh();
    const id = setInterval(refresh, intervalMs);
    return () => {
      cancel?.();
      clearInterval(id);
    };
  }, [refresh, intervalMs]);

  useEffect(() => {
    return wsClient.on((ev) => {
      if (ev.type === "memory_cleared") refresh();
    });
  }, [refresh]);

  return { data, error, loading, refresh };
}
