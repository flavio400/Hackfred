import React, { useEffect, useRef, useState } from "react";
import { useKeyboard, useTerminalDimensions } from "@opentui/react";
import { useChatReasoning } from "../lib/reasoning";
import {
  chatEndpointFor,
  sendChatMessage,
  stepSession,
  useChatStore,
} from "../lib/chat";
import { resolveInput, CATALOG_COMMANDS } from "../commands/catalog";
import { openView } from "../views";
import { getStoreState } from "../store";
import { useGlobalCounters } from "../lib/counters";
import { wsClient, type WsEvent } from "../lib/api";
import { Panel, HintBar } from "../components/Panel";
import { Markdown } from "../components/Markdown";
import { Spinner } from "../ui/Spinner";
import { onBus, emitBus } from "../lib/bus";
import { breakpoint } from "../ui/pure";
import { AsciiTitle } from "../components/AsciiTitle";
import { theme } from "../lib/theme";

const ENDPOINT_LABEL: Record<string, string> = {
  "/chat": "chat libera",
  "/analyze/chat": "analyze",
  "/hunts/chat": "hunt",
};

const CMD_COL = Math.min(
  30,
  CATALOG_COMMANDS.reduce((w, c) => Math.max(w, c.cmd.length), 0),
);

const normCmd = (s: string) => s.toLowerCase().replace(/[<>]/g, "");

function clip(s: string, max: number): string {
  if (max <= 1) return "";
  return s.length > max ? s.slice(0, max - 1) + "…" : s;
}

function CommandRow(props: {
  cmd: string;
  desc: string;
  descWidth: number;
  selected?: boolean;
  onPick?: () => void;
}) {
  return (
    <box
      onMouseDown={props.onPick ? () => props.onPick!() : undefined}
      style={{
        backgroundColor: props.selected ? theme.bgInputFocused : undefined,
        paddingLeft: 1,
        paddingRight: 1,
      }}
    >
      <text wrapMode="none" truncate>
        <span fg={props.selected ? theme.accent : theme.subtle}>
          {props.selected ? "❯ " : "  "}
        </span>
        <span fg={props.selected ? theme.accentText : theme.text}>
          {props.cmd.padEnd(CMD_COL)}
        </span>
        <span fg={props.selected ? theme.textDim : theme.textMuted}>
          {"  "}
          {clip(props.desc, props.descWidth)}
        </span>
      </text>
    </box>
  );
}

// Stato UI preservato tra unmount/remount (apertura viste)
let _draft = "";
let _drawer: boolean | null = null;
let _showCommands = false;

export function ChatTab(props: { active: boolean }) {
  const { active, hydrated } = useChatStore();
  const counters = useGlobalCounters();
  const { width: termWidth } = useTerminalDimensions();
  const [draft, setDraft] = useState(_draft);
  const [showCommands, setShowCommands] = useState(_showCommands);
  const [slashIdx, setSlashIdx] = useState(0);
  const [events, setEvents] = useState<WsEvent[]>([]);
  const [verbose, setVerbose] = useState(false);
  const [nCursor, setNCursor] = useState(0);

  const HIGH_FREQ = ["agent_reasoning", "hunt_reasoning", "llm", "micro_judge", "hunt_telemetry", "chat_update", "hunt_console_update", "analyze_update"];
  const allowedType = (t: string) => {
    if (verbose) return true;
    if (HIGH_FREQ.some((p) => t === p || t.startsWith(p))) return false;
    if (t.startsWith("hunt_")) return true;
    if (t.startsWith("chain_")) return true;
    if (t.startsWith("pipeline_")) return true;
    if (t.endsWith("_proposed")) return true;
    if (t === "node_confirmed") return true;
    if (t.includes("error")) return true;
    if (t.startsWith("payload_")) return true;
    if (t === "operation_update" || t === "mass_analysis_progress") return true;
    return false;
  };

  useEffect(() => {
    const off = wsClient.on((ev: WsEvent) => {
      const t = String((ev as any).type || "");
      if (!allowedType(t)) return;
      setEvents((prev) => [ev, ...prev].slice(0, 200));
    });
    return off;
  }, [verbose]);
  const { text: reasoning, status: rStatus } = useChatReasoning();
  const hasReasoning = reasoning.trim().length > 0;
  // Drawer del ragionamento (Ctrl+R): null = automatico (aperto solo se c'è testo e lo schermo non è stretto)
  const [drawer, setDrawer] = useState<boolean | null>(_drawer);
  useEffect(() => { _draft = draft; }, [draft]);
  useEffect(() => { _drawer = drawer; }, [drawer]);
  useEffect(() => { _showCommands = showCommands; }, [showCommands]);

  const drawerOpen = drawer ?? (hasReasoning && breakpoint(termWidth) !== "narrow");
  const drawerW = Math.max(32, Math.min(60, Math.floor(termWidth * 0.35)));
  const [measuredWidth, setMeasuredWidth] = useState(0);
  const rootRef = useRef<any>(null);
  const measureSize = () => {
    const w = rootRef.current?.width;
    if (typeof w === "number" && w > 0) {
      setMeasuredWidth((prev) => (prev === w ? prev : w));
    }
  };
  useEffect(() => {
    measureSize();
  }, []);

  const q = draft.trim().toLowerCase().replace(/[<>]/g, "");
  const slashOpen = draft.startsWith("/");
  const matches = slashOpen
    ? CATALOG_COMMANDS.filter((c) => normCmd(c.cmd).includes(q))
    : [];
  useEffect(() => setSlashIdx(0), [draft]);
  // La command palette precompila il comando nel prompt
  useEffect(() => onBus("chat:prefill", (c: string) => setDraft(String(c))), []);

  const rawWidth = measuredWidth > 0 ? measuredWidth : Math.max(40, termWidth - 32);
  const availableWidth = Math.max(30, rawWidth - (drawerOpen ? drawerW + 1 : 0));
  const inputWidth = Math.min(availableWidth, Math.max(40, Math.min(112, termWidth - 12)));

  useKeyboard((key) => {
    if (!props.active) return;
    if (key.ctrl && key.name === "r") setDrawer(!drawerOpen);
    else if (key.ctrl && key.name === "o") stepSession(1);
    else if (key.ctrl && key.name === "g") setShowCommands((v) => !v);
    else if (key.ctrl && key.name === "t") setVerbose((v) => !v);
    else if (key.ctrl && key.name === "n") {
      const st = getStoreState();
      const targets: string[] = [];
      if ((st.counters?.opsPending || 0) > 0) targets.push("ops");
      if ((st.hunts || []).some((h: any) => h.pending_access_matrix || h.pending_test_batch)) targets.push("hunts");
      if ((st.chainsProposed || []).length > 0) targets.push("chains");
      if ((st.pipelineApprovals || []).length > 0) targets.push("pipeline");
      if ((st.hunts || []).some((h: any) => h.status === "paused" || h.status === "error")) targets.push("hunts");
      if (targets.length === 0) targets.push("approvals");
      const t = targets[nCursor % targets.length];
      setNCursor((c) => (c + 1) % targets.length);
      openView(t);
    }
    else if (slashOpen && matches.length) {
      if (key.name === "down") setSlashIdx((i) => Math.min(matches.length - 1, i + 1));
      else if (key.name === "up") setSlashIdx((i) => Math.max(0, i - 1));
      else if (key.name === "tab") setDraft(matches[Math.min(slashIdx, matches.length - 1)].cmd);
    }
  });

  const resolvedForRoute = draft.trim() ? resolveInput(draft.trim()) : null;
  const routeInput =
    resolvedForRoute && (resolvedForRoute.kind === "agent" || resolvedForRoute.kind === "chat")
      ? resolvedForRoute.kind === "agent"
        ? resolvedForRoute.message
        : resolvedForRoute.text
      : draft.trim();
  const route = draft.trim() ? ENDPOINT_LABEL[chatEndpointFor(routeInput)] : "";

  const send = () => {
    const text = draft.trim();
    if (!text) return;
    setDraft("");
    const r = resolveInput(text);
    if (r.kind === "view") {
      openView(r.id);
      return;
    }
    if (r.kind === "action") {
      if (r.id === "help") emitBus("help:open");
      return;
    }
    if (r.kind === "agent") {
      void sendChatMessage(r.message);
      return;
    }
    void sendChatMessage(r.text);
  };

  const isEmpty = hydrated && active.messages.length === 0;

  const formWidth = isEmpty ? inputWidth : availableWidth;
  const descWidth = Math.max(20, formWidth - CMD_COL - 7);
  const menuHeight = Math.min(matches.length + 3, 16);

  const inputBox = (
    <box
      style={{
        backgroundColor: props.active ? theme.bgInputFocused : theme.bgInput,
        height: 3,
        flexDirection: "row",
        alignItems: "center",
        paddingLeft: 1,
        paddingRight: 1,
      }}
    >
      {slashOpen && matches.length ? (
        <box
          style={{
            position: "absolute",
            left: 0,
            right: 0,
            bottom: 3,
            zIndex: 40,
            backgroundColor: theme.bgPanelAlt,
            flexDirection: "column",
            maxHeight: menuHeight,
            paddingTop: 1,
            paddingBottom: 1,
          }}
        >
          <box style={{ paddingLeft: 1, paddingRight: 1 }}>
            <text fg={theme.textMuted} wrapMode="none" truncate>
              comandi · ↑/↓ scegli · Tab completa · Invio invia
            </text>
          </box>
          <scrollbox style={{ flexGrow: 1 }}>
            <box style={{ flexDirection: "column" }}>
              {matches.map((c, i) => (
                <CommandRow
                  key={c.cmd}
                  cmd={c.cmd}
                  desc={c.desc}
                  descWidth={descWidth}
                  selected={i === slashIdx}
                  onPick={() => setDraft(c.cmd)}
                />
              ))}
            </box>
          </scrollbox>
        </box>
      ) : null}
      <text fg={theme.text}>{"> "}</text>
      <box style={{ flexGrow: 1, height: 1 }}>
        <input
          placeholder="Comando (/…) o messaggio libero"
          value={draft}
          onInput={setDraft}
          onSubmit={send}
          focused={props.active}
          textColor={theme.text}
          backgroundColor={props.active ? theme.bgInputFocused : theme.bgInput}
          focusedBackgroundColor={props.active ? theme.bgInputFocused : theme.bgInput}
        />
      </box>
    </box>
  );

  const statusLabel = rStatus === "running" ? "in corso" : rStatus === "done" ? "concluso" : "";
  const idleLabel =
    rStatus === "done"
      ? "nessun reasoning emesso in questo turno (il modello non usa il canale di pensiero)"
      : "in attesa del ragionamento dell'orchestratore e delle hunt…";
  const busy = active.messages.some((m) => m.pending);
  const reasoningDrawer = drawerOpen ? (
    <box style={{ width: drawerW, flexShrink: 0, marginLeft: 1, flexDirection: "column" }}>
      <Panel title={`ragionamento${statusLabel ? " · " + statusLabel : ""}`} flexGrow={1}>
        <scrollbox stickyScroll stickyStart="bottom" style={{ flexGrow: 1 }}>
          {hasReasoning ? <Markdown text={reasoning} /> : <text fg={theme.textMuted}>{idleLabel}</text>}
        </scrollbox>
      </Panel>
    </box>
  ) : null;

  return (
    <box ref={rootRef} onSizeChange={measureSize} style={{ flexDirection: "column", flexGrow: 1 }}>
      {showCommands ? (
        <Panel title="Comandi disponibili (Ctrl+G chiude)">
          {CATALOG_COMMANDS.map((c) => (
            <CommandRow
              key={c.cmd}
              cmd={c.cmd}
              desc={c.desc}
              descWidth={Math.max(24, availableWidth - CMD_COL - 8)}
              onPick={() => { setDraft(c.cmd); setShowCommands(false); }}
            />
          ))}
          <text fg={theme.textDim}>(testo libero) chat libera con l'orchestratore, nessun comando.</text>
        </Panel>
      ) : null}

      {isEmpty ? (
        <>
          <box style={{ flexDirection: "column", flexGrow: 1, alignItems: "center", justifyContent: "center", gap: 1 }}>
            <AsciiTitle text="HACKFRED" scaleX={termWidth >= 110 ? 2 : 1} shadowColor={theme.subtle} stops={[theme.logo1, theme.logo2, theme.logo3]} />
            <text fg={theme.textMuted}>Comando (digita "/" per i suggerimenti) o messaggio libero per l'orchestratore</text>
          </box>
          <box style={{ flexDirection: "column", alignItems: "center", flexShrink: 0 }}>
            {counters.approvals > 0 ? <text fg={theme.warning}>{counters.approvals} da decidere · Ctrl+N</text> : null}
            <box style={{ width: inputWidth, flexDirection: "column" }}>{inputBox}</box>
            <text fg={theme.textMuted}>{route ? `${theme.icon.sub} ${route}` : " "}</text>
          </box>
        </>
      ) : (
        <box style={{ flexDirection: "row", flexGrow: 1 }}>
          <box style={{ flexDirection: "column", flexGrow: 1 }}>
            <box style={{ flexDirection: "column", flexGrow: 1, paddingLeft: 1, paddingRight: 1 }}>
              <scrollbox stickyScroll stickyStart="bottom" style={{ flexGrow: 1 }}>
                <box style={{ flexDirection: "column" }}>
                  {active.messages.map((m, i) => (
                    <box
                      key={i}
                      style={{
                        flexDirection: "column",
                        marginBottom: 1,
                        paddingLeft: 1,
                        border: ["left"],
                        borderStyle: "single",
                        borderColor: m.role === "user" ? theme.accent : theme.line,
                      }}
                    >
                      <text>
                        <span fg={theme.accent}>{m.role === "user" ? "> " : theme.icon.dot + " "}</span>
                        <span fg={theme.textMuted}>{m.role === "user" ? "tu" : "hackfred"}</span>
                      </text>
                      {m.role === "user" ? (
                        <text fg={theme.text}>{m.content}</text>
                      ) : m.pending ? (
                        <Spinner label="in elaborazione…" color={theme.textMuted} />
                      ) : (
                        <Markdown text={m.content} />
                      )}
                    </box>
                  ))}
                </box>
              </scrollbox>
            </box>

            {counters.approvals > 0 ? (
              <box style={{ width: inputWidth, paddingLeft: 1 }}>
                <text fg={theme.warning}>{counters.approvals} da decidere · Ctrl+N</text>
              </box>
            ) : null}
            {inputBox}
            {events.length > 0 ? (
              <box style={{ flexDirection: "column", paddingLeft: 1, paddingRight: 1, maxHeight: verbose ? 8 : 5 }}>
                {events.slice(0, verbose ? 8 : 5).map((ev: any, i) => (
                  <text key={i} wrapMode="none" truncate>
                    <span fg={theme.textDim}>{ev.type}</span>
                    {ev.hunt_id ? <span fg={theme.id}> {String(ev.hunt_id).slice(-6)}</span> : null}
                  </text>
                ))}
              </box>
            ) : null}
            {/* Barra sotto il prompt: route a sinistra, stato e drawer a destra */}
            <box style={{ flexDirection: "row", justifyContent: "space-between", paddingLeft: 1, paddingRight: 1 }}>
              <text fg={theme.textMuted}>{route ? `${theme.icon.sub} ${route}` : " "}</text>
              <box style={{ flexDirection: "row", gap: 2 }}>
                {busy ? <Spinner label="in elaborazione" color={theme.textMuted} /> : null}
                <box onMouseDown={() => setDrawer(!drawerOpen)}>
                  <text fg={drawerOpen ? theme.accentText : theme.textMuted}>
                    Ctrl+R ragionamento{hasReasoning ? " " + theme.icon.dot : ""}
                  </text>
                </box>
              </box>
            </box>
          </box>
          {reasoningDrawer}
        </box>
      )}

      <HintBar
        hints={[
          ["Invio", "invia"],
          ["/", "menu comandi"],
          ["Tab", "completa"],
          ["^G", "elenco"],
          ["^R", "ragionamento"],
          ["Esc", "rail"],
        ]}
      />
    </box>
  );
}
