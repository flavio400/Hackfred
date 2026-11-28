import React, { useEffect, useState } from "react";
import { useKeyboard, useRenderer } from "@opentui/react";
import { useGlobalCounters } from "../lib/counters";
import { useDrillStack, closeDrill, clearDrill, openDrill } from "../lib/drill";
import { wsClient } from "../lib/api";
import { StatusBar } from "./StatusBar";
import { ChatTab } from "../tabs/ChatTab";
import { VIEWS, viewFor } from "../views";
import { ViewFrame } from "../components/ViewFrame";
import { openPalette } from "../components/CommandPalette";
import { openKillSwitch } from "../components/KillSwitch";
import { openShortcuts, type ShortcutSection } from "../components/ShortcutsModal";
import { useTabHints } from "../lib/hints";
import { copyText } from "../lib/clipboard";
import { theme } from "../lib/theme";
import { CATALOG_COMMANDS } from "../commands/catalog";
import { emitBus } from "../lib/bus";

export function Shell(props: { onQuit: () => void }) {
  const counters = useGlobalCounters();
  const tabHints = useTabHints();
  const renderer = useRenderer();
  const [wsConnected, setWsConnected] = useState(wsClient.connected);
  useEffect(() => wsClient.onStatus(setWsConnected), []);
  const drill = useDrillStack();

  const showShortcutsNow = () => {
    const global: ShortcutSection = {
      title: "Globali",
      accent: true,
      items: [
        { key: "Ctrl+P", label: "palette comandi", onActivate: () => {} },
        { key: "Ctrl+K", label: "kill-switch", onActivate: () => openKillSwitch() },
        { key: "Ctrl+Q", label: "chiudi vista", onActivate: () => closeDrill() },
        { key: "Ctrl+C", label: "esci (o copia selezione)", onActivate: props.onQuit },
        { key: "Esc", label: "indietro (se nessun input in focus)", onActivate: () => {} },
      ],
    };
    const live = tabHints.filter(([k]) => k !== "auto" && k !== "live");
    const sections: ShortcutSection[] = [
      global,
      { title: "Questa vista", accent: true, items: live.map(([k, l]) => ({ key: k, label: l, onActivate: () => {} })) },
    ];
    openShortcuts(sections);
  };

  const openView = (id: string) => {
    const v = viewFor(id);
    if (!v) return;
    const Component = v.component;
    clearDrill();
    openDrill(
      <ViewFrame key={id} command={v.command} title={v.title}>
        <Component active={true} />
      </ViewFrame>,
    );
  };

  const openPaletteNow = () => {
    const items: any[] = [];
    VIEWS.forEach((v) =>
      items.push({
        id: `view-${v.id}`,
        group: "Viste",
        label: v.title,
        hint: v.command,
        run: () => openView(v.id),
      }),
    );
    CATALOG_COMMANDS.forEach((c) => {
      if (VIEWS.some((v) => v.command.toLowerCase() === c.cmd.toLowerCase())) return;
      const hasArgs = /<|\[/.test(c.cmd);
      items.push({
        id: c.cmd,
        group: "Comandi",
        label: c.cmd,
        hint: c.desc,
        run: () => {
          if (c.cmd === "/help") {
            showShortcutsNow();
            return;
          }
          if (hasArgs) emitBus("chat:prefill", c.cmd);
          else emitBus("chat:prefill", c.cmd);
        },
      });
    });
    openPalette(items, () => {});
  };

  useKeyboard((key) => {
    const inputFocused = !!renderer.currentFocusedEditor;
    if (drill.length > 0 && key.name === "escape" && !inputFocused) {
      closeDrill();
      return;
    }
    if (drill.length > 0 && key.ctrl && key.name === "q") {
      closeDrill();
      return;
    }
    if (key.ctrl && key.name === "c") {
      const sel = renderer.getSelection()?.getSelectedText();
      if (sel) { void copyText(renderer, sel); return; }
      props.onQuit();
      return;
    }
    if (key.ctrl && key.name === "k") { openKillSwitch(); return; }
    if (key.ctrl && key.name === "p") { openPaletteNow(); return; }
    if (key.ctrl && key.name === "h" && key.shift) { showShortcutsNow(); return; }
  });

  const content = drill.length > 0 ? drill[drill.length - 1] : <ChatTab active={true} />;

  return (
    <box style={{ flexDirection: "column", width: "100%", height: "100%", backgroundColor: theme.bg }}>
      {content}
      <StatusBar counters={counters as any} wsConnected={wsConnected} onKill={() => openKillSwitch()} onApprovals={() => openView("approvals")} />
    </box>
  );
}