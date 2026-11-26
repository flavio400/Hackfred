import React, { useEffect, useState } from "react";
import { useKeyboard, useTerminalDimensions, useRenderer } from "@opentui/react";
import { useGlobalCounters } from "../lib/counters";
import { getStoreState } from "../store";
import { useDrillStack, closeDrill } from "../lib/drill";
import { wsClient } from "../lib/api";
import { useRoute } from "../router";
import { TabStrip } from "./TabStrip";
import { StatusBar } from "./StatusBar";
// Prompt globale rimosso: input unico nella ChatTab
import { Feed } from "./Feed";
import { DecisionQueue } from "./DecisionQueue";
import { AREAS, areaFromIndex } from "../areas";
import { breakpoint } from "../ui/pure";
import { openPalette } from "../components/CommandPalette";
import { openKillSwitch } from "../components/KillSwitch";
import { openShortcuts, type ShortcutSection } from "../components/ShortcutsModal";
import { TAB_SHORTCUTS } from "../lib/shortcuts";
import { useTabHints } from "../lib/hints";
import { copyText } from "../lib/clipboard";
import { theme } from "../lib/theme";

export function Shell(props: { onQuit: () => void }) {
  const counters = useGlobalCounters();
  const tabHints = useTabHints();
  const renderer = useRenderer();
  const [wsConnected, setWsConnected] = useState(wsClient.connected);
  useEffect(() => wsClient.onStatus(setWsConnected), []);
  const dims = useTerminalDimensions();
  const bp = breakpoint(dims.width);
  const route = useRoute("mission");
  const areaDef = AREAS.find((a) => a.id === route.area) || AREAS[0];
  const sectionIdx = (route.sections as any)[route.area] ?? 0;
  const section = areaDef.sections[Math.min(sectionIdx, areaDef.sections.length - 1)];
  const Component = section?.component;

  const [mcIndex, setMcIndex] = useState(0);
  const [nCursor, setNCursor] = useState(0);
  const drill = useDrillStack();

  const gotoArea = (id: string) => route.setArea(id as any);

  const showShortcutsNow = () => {
    const global: ShortcutSection = {
      title: "Globali",
      accent: true,
      items: [
        { key: "1–4", label: "area: Mission · Findings · Arsenal · Assets", onActivate: () => {} },
        { key: "[ / ]", label: "sezione precedente/successiva", onActivate: () => {} },
        { key: "n", label: "prossima cosa che richiede una decisione", onActivate: () => {} },
        { key: "Ctrl+P", label: "questo elenco", onActivate: () => {} },
        { key: "Ctrl+K", label: "kill-switch", onActivate: () => openKillSwitch() },
        { key: "Ctrl+←/→/↑/↓", label: "sezione prec./succ. (alias)", onActivate: () => {} },
        { key: "Ctrl+C", label: "esci", onActivate: props.onQuit },
      ],
    };
    const live = tabHints.filter(([k]) => k !== "auto" && k !== "live");
    const sections: ShortcutSection[] = [
      global,
      { title: `Questa schermata — ${areaDef.label} · ${section?.label}`, accent: true, items: live.map(([k, l]) => ({ key: k, label: l, onActivate: () => {} })) },
    ];
    openShortcuts(sections);
  };

  const openPaletteNow = () => {
    const items: any[] = [];
    AREAS.forEach((a) =>
      a.sections.forEach((s) =>
        items.push({
          id: `${a.id}-${s.id}`,
          group: "Viste",
          label: `${a.label} · ${s.label}`,
          hint: a.label,
          run: () => { gotoArea(a.id); const i = a.sections.findIndex((x) => x.id === s.id); route.setSection(a.id as any, i); },
        }),
      ),
    );
    items.push({ id: "health", group: "Sistema", label: "Stato LLM", hint: "Health", run: () => {} });
    openPalette(items, () => {});
  };

  useKeyboard((key) => {
    const inputFocused = !!renderer.currentFocusedEditor;
    if (drill.length > 0 && key.name === "escape") { closeDrill(); return; }
    if (key.ctrl && key.name === "c") {
      const sel = renderer.getSelection()?.getSelectedText();
      if (sel) { void copyText(renderer, sel); return; }
      props.onQuit();
      return;
    }
    if (key.ctrl && key.name === "k") { openKillSwitch(); return; }
    if (key.ctrl && key.name === "p") { showShortcutsNow(); return; }
    if (!inputFocused && !key.ctrl && !key.meta && !key.option && ["1", "2", "3", "4"].includes(key.sequence || key.name)) {
      const a = areaFromIndex(Number(key.sequence || key.name) - 1);
      gotoArea(a);
      return;
    }
    if (!inputFocused && key.sequence === "[") { route.stepSection(route.area as any, -1, areaDef.sections.length - 1); return; }
    if (!inputFocused && key.sequence === "]") { route.stepSection(route.area as any, 1, areaDef.sections.length - 1); return; }
    if (key.ctrl && (key.name === "right" || key.name === "left" || key.name === "up" || key.name === "down")) {
      const d = (key.name === "right" || key.name === "down") ? 1 : -1;
      route.stepSection(route.area as any, d, areaDef.sections.length - 1);
      return;
    }
    if ((key.meta || key.option) && (key.name === "right" || key.name === "left")) {
      const d = key.name === "right" ? 1 : -1;
      route.stepSection(route.area as any, d, areaDef.sections.length - 1);
      return;
    }
    if (!inputFocused && key.sequence === "n" && !key.ctrl) {
      const st = getStoreState();
      const targets: { area: string; section: string }[] = [];
      if ((st.counters?.opsPending || 0) > 0) targets.push({ area: "arsenal", section: "ops" });
      if ((st.hunts || []).some((h: any) => h.pending_access_matrix)) targets.push({ area: "mission", section: "hunt" });
      if ((st.hunts || []).some((h: any) => h.pending_test_batch)) targets.push({ area: "mission", section: "hunt" });
      if ((st.chainsProposed || []).length > 0) targets.push({ area: "mission", section: "chain" });
      if ((st.pipelineApprovals || []).length > 0) targets.push({ area: "arsenal", section: "pipelines" });
      if ((st.hunts || []).some((h: any) => h.status === "paused" || h.status === "error")) targets.push({ area: "mission", section: "hunt" });
      if (targets.length === 0) targets.push({ area: "mission", section: "approvals" });
      const t = targets[nCursor % targets.length];
      setNCursor((c) => (c + 1) % targets.length);
      gotoArea(t.area);
      const ai = AREAS.find((a) => a.id === t.area)!;
      const si = ai.sections.findIndex((s) => s.id === t.section);
      if (si >= 0) route.setSection(t.area as any, si);
      return;
    }
    if (!inputFocused && bp === "narrow" && route.area === "mission" && section?.id === "hunt" && key.name === "tab" && !key.ctrl) {
      setMcIndex((i) => (i + 1) % 3);
      return;
    }
  });

  const isMissionHunt = route.area === "mission" && section?.id === "hunt";

  const gap = 1;
  let content: React.ReactNode;
  if (isMissionHunt) {
    if (bp === "wide") {
      // ≥140: hunt | feed | da decidere
      content = (
        <box style={{ flexDirection: "row", flexGrow: 1, gap }}>
          <box style={{ width: "36%", flexShrink: 0, flexDirection: "column" }}>
            {Component ? <Component active={true} /> : null}
          </box>
          <box style={{ flexGrow: 1, flexBasis: 0, minWidth: 0, flexDirection: "column" }}>
            <Feed active={true} />
          </box>
          <box style={{ width: "32%", flexShrink: 0, flexDirection: "column" }}>
            <DecisionQueue active={true} />
          </box>
        </box>
      );
    } else if (bp === "normal") {
      // 100–139: hunt | (feed sopra, da decidere sotto)
      content = (
        <box style={{ flexDirection: "row", flexGrow: 1, gap }}>
          <box style={{ width: "46%", flexShrink: 0, flexDirection: "column" }}>
            {Component ? <Component active={true} /> : null}
          </box>
          <box style={{ flexGrow: 1, flexBasis: 0, minWidth: 0, flexDirection: "column", gap }}>
            <box style={{ flexGrow: 1, flexBasis: 0, minHeight: 0, flexDirection: "column" }}>
              <Feed active={true} />
            </box>
            <box style={{ flexGrow: 1, flexBasis: 0, minHeight: 0, flexDirection: "column" }}>
              <DecisionQueue active={true} />
            </box>
          </box>
        </box>
      );
    } else {
      // <100: tutto in colonna, ognuno con la sua quota di altezza
      content = (
        <box style={{ flexDirection: "column", flexGrow: 1, gap }}>
          <box style={{ flexGrow: 3, flexBasis: 0, minHeight: 0, flexDirection: "column" }}>{Component ? <Component active={true} /> : null}</box>
          <box style={{ flexGrow: 2, flexBasis: 0, minHeight: 0, flexDirection: "column" }}><DecisionQueue active={true} /></box>
          <box style={{ height: 5, flexShrink: 0, flexDirection: "column" }}><Feed active={true} /></box>
        </box>
      );
    }
  } else {
    content = Component ? <Component active={true} /> : null;
  }

  return (
    <box style={{ flexDirection: "column", width: "100%", height: "100%", backgroundColor: theme.bg }}>
      <TabStrip area={route.area as any} onSelect={(a) => gotoArea(a)} />
      <box style={{ flexDirection: "row", height: 1, paddingLeft: 1, gap: 1, backgroundColor: theme.bg1 }}>
        {areaDef.sections.map((s, i) => {
          const sel = i === sectionIdx;
          return (
            <box key={s.id} onMouseDown={() => route.setSection(route.area as any, i)} style={{ paddingLeft: 1, paddingRight: 1, backgroundColor: sel ? theme.bg3 : undefined }}>
              <text fg={sel ? theme.area[route.area] : theme.textDim} wrapMode="none">{sel ? <b>{s.label}</b> : s.label}</text>
            </box>
          );
        })}
      </box>
      <box style={{ flexDirection: "column", flexGrow: 1 }}>
        {drill.length > 0 ? drill[drill.length - 1] : content}
      </box>
      <StatusBar counters={counters as any} wsConnected={wsConnected} onKill={() => openKillSwitch()} onApprovals={() => { gotoArea("mission"); route.setSection("mission", AREAS[0].sections.findIndex((x) => x.id === "approvals")); }} />
    </box>
  );
}
