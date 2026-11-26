
import type React from "react";
import { useEffect, useState } from "react";

interface Entry {
  id: number;
  node: React.ReactNode;
}

let nextId = 1;
let stack: Entry[] = [];
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((fn) => fn());

export function openModal(node: React.ReactNode): number {
  const id = nextId++;
  stack = [...stack, { id, node }];
  emit();
  return id;
}

let lastCloseTs = 0;
export function closeModal(id: number) {
  if (!stack.some((e) => e.id === id)) return;
  stack = stack.filter((e) => e.id !== id);
  lastCloseTs = Date.now();
  emit();
}

export function isTopModal(id: number): boolean {
  return stack.length > 0 && stack[stack.length - 1].id === id;
}
export function modalClosedJustNow(): boolean {
  return Date.now() - lastCloseTs < 40;
}

export function useModalStack(): Entry[] {
  const [, force] = useState(0);
  useEffect(() => {
    const fn = () => force((n) => n + 1);
    listeners.add(fn);
    return () => {
      listeners.delete(fn);
    };
  }, []);
  return stack;
}

export function useModalOpen(): boolean {
  return useModalStack().length > 0;
}

export function modalOpenNow(): boolean {
  return stack.length > 0;
}
