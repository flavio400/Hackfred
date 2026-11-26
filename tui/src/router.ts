import { useState, useCallback } from "react";

export type AreaId = "mission" | "findings" | "arsenal" | "assets";

export interface SectionRef { area: AreaId; section: string; }

export interface RouteState {
  area: AreaId;
  sections: Record<AreaId, number>; // index into area sections
  focusEntity: string | null;
  stack: SectionRef[];
}

export function useRoute(initialArea: AreaId = "mission") {
  const [area, setAreaState] = useState<AreaId>(initialArea);
  const [sections, setSections] = useState<Record<AreaId, number>>({ mission: 0, findings: 0, arsenal: 0, assets: 0 });
  const [focusEntity, setFocusEntity] = useState<string | null>(null);
  const [stack, setStack] = useState<SectionRef[]>([]);

  const setArea = useCallback((a: AreaId) => {
    setAreaState(a);
    setFocusEntity(null);
  }, []);

  const setSection = useCallback((areaId: AreaId, idx: number) => {
    setSections((s) => ({ ...s, [areaId]: Math.max(0, idx) }));
  }, []);

  const stepSection = useCallback((areaId: AreaId, delta: number, max: number) => {
    setSections((s) => {
      const cur = s[areaId] ?? 0;
      const next = Math.max(0, Math.min(max, cur + delta));
      return { ...s, [areaId]: next };
    });
  }, []);

  const push = useCallback((ref: SectionRef) => setStack((s) => [...s, ref]), []);
  const pop = useCallback(() => setStack((s) => s.slice(0, -1)), []);
  const resetStack = useCallback(() => setStack([]), []);

  return {
    area, setArea, sections, setSection, stepSection,
    focusEntity, setFocusEntity, stack, push, pop, resetStack,
  };
}
