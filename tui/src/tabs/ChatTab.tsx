import React, { useEffect, useRef, useState } from "react";
import { useKeyboard, useTerminalDimensions } from "@opentui/react";
import { useChatReasoning } from "../lib/reasoning";
import {
  CHAT_COMMANDS,
  chatEndpointFor,
  sendChatMessage,
  stepSession,
  useChatStore,
} from "../lib/chat";
import { Panel, HintBar } from "../components/Panel";
import { Markdown } from "../components/Markdown";
import { Spinner } from "../ui/Spinner";
import { onBus } from "../lib/bus";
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
  CHAT_COMMANDS.reduce((w, c) => Math.max(w, c.cmd.length), 0),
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
  const { width: termWidth } = useTerminalDimensions();
  const [draft, setDraft] = useState(_draft);
  const [showCommands, setShowCommands] = useState(_showCommands);
  const [slashIdx, setSlashIdx] = useState(0);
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
    ? CHAT_COMMANDS.filter((c) => normCmd(c.cmd).includes(q))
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
    else if (slashOpen && matches.length) {
      if (key.name === "down") setSlashIdx((i) => Math.min(matches.length - 1, i + 1));
      else if (key.name === "up") setSlashIdx((i) => Math.max(0, i - 1));
      else if (key.name === "tab") setDraft(matches[Math.min(slashIdx, matches.length - 1)].cmd);
    }
  });

  const route = draft.trim() ? ENDPOINT_LABEL[chatEndpointFor(draft)] : "";

  const send = () => {
    const text = draft.trim();
    if (!text) return;
    setDraft("");
    void sendChatMessage(text);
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
          {CHAT_COMMANDS.map((c) => (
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

            {inputBox}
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
