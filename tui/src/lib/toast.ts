
import { useEffect, useState } from "react";

export type ToastType = "info" | "success" | "error" | "warning";
export interface Toast {
  id: number;
  message: string;
  type: ToastType;
}

let nextId = 1;
let toasts: Toast[] = [];
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((fn) => fn());

export function dismissToast(id: number) {
  toasts = toasts.filter((t) => t.id !== id);
  emit();
}

export function showToast(message: string, type: ToastType = "info", timeout = 4200): number | undefined {
  if (!message) return;
  const id = nextId++;
  toasts = [...toasts, { id, message, type }].slice(-4);
  emit();
  if (timeout > 0) setTimeout(() => dismissToast(id), timeout);
  return id;
}

export function useToasts(): Toast[] {
  const [, force] = useState(0);
  useEffect(() => {
    const fn = () => force((n) => n + 1);
    listeners.add(fn);
    return () => {
      listeners.delete(fn);
    };
  }, []);
  return toasts;
}
