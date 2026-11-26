
type Fn = (payload?: any) => void;
const subs = new Map<string, Set<Fn>>();

export function onBus(name: string, fn: Fn): () => void {
  let set = subs.get(name);
  if (!set) subs.set(name, (set = new Set()));
  set.add(fn);
  return () => {
    set!.delete(fn);
  };
}

export function emitBus(name: string, payload?: any) {
  subs.get(name)?.forEach((fn) => fn(payload));
}
