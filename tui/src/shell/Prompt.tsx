import React, { useEffect, useRef, useState } from "react";
import { useKeyboard } from "@opentui/react";
import { theme } from "../lib/theme";
import { parsePrompt, autocompletePrompt } from "../prompt/parse";
import { sendChatMessage } from "../lib/chat";
import { emitBus } from "../lib/bus";

export function Prompt(props: { onVerb: (verb: string, args: string) => void; onPalette: () => void }) {
  const [mode, setMode] = useState<"nav" | "write">("nav");
  const [value, setValue] = useState("");
  const [sugg, setSugg] = useState<string[]>([]);
  const inputRef = useRef<any>(null);

  useEffect(() => {
    setSugg(autocompletePrompt(value));
  }, [value]);

  useKeyboard((key) => {
    if (mode === "nav") {
      if (key.sequence === "/" ) {
        setMode("write");
        setValue("");
        setTimeout(() => inputRef.current?.focus?.(), 10);
        return;
      }
      if (key.sequence === ":" ) {
        props.onPalette();
        return;
      }
      return;
    }
    // write mode
    if (key.name === "escape") {
      setMode("nav");
      setValue("");
      return;
    }
  });

  const submit = async () => {
    const p = parsePrompt(value);
    if (p.kind === "palette") { props.onPalette(); setMode("nav"); setValue(""); return; }
    if (p.kind === "verb") {
      const v = p.verb || "";
      if (v === "go" || v === "findings" || v === "mission" || v === "assets" || v === "arsenal") {
        emitBus("nav:area", v === "go" ? (p.args || "findings") : v);
      } else if (v === "hunt") {
        // convert to slash command
        await sendChatMessage(`/hunt-url-${p.args}`);
      } else if (v === "stop") {
        emitBus("kill:switch");
      } else if (v === "help") {
        emitBus("help:open");
      } else if (v === "status") {
        emitBus("nav:area", "mission");
      } else {
        props.onVerb(v, p.args || "");
      }
      setMode("nav"); setValue(""); return;
    }
    if (p.kind === "slash") {
      await sendChatMessage(p.command || value);
      setMode("nav"); setValue(""); return;
    }
    // chat
    await sendChatMessage(value);
    setMode("nav"); setValue("");
  };

  if (mode === "nav") {
    return (
      <box style={{ height: 1, backgroundColor: theme.bg1, paddingLeft: 1 }}>
        <text fg={theme.textMuted}>NAV  ·  / scrivi  ·  : palette  ·  ? help</text>
      </box>
    );
  }

  return (
    <box style={{ flexDirection: "column", backgroundColor: theme.bg2, paddingLeft: 1, paddingRight: 1 }}>
      <box style={{ flexDirection: "row", height: 1 }}>
        <text fg={theme.accent}>› </text>
        <box style={{ flexGrow: 1, height: 1 }}>
          <input
            ref={inputRef}
            placeholder="testo libero → agente; verbi: hunt <url>, stop, go findings…"
            value={value}
            onInput={setValue}
            onSubmit={submit}
            focused
            textColor={theme.text}
            backgroundColor={theme.bg2}
            focusedBackgroundColor={theme.bg2}
          />
        </box>
      </box>
      {sugg.length > 0 ? (
        <text fg={theme.textMuted}>{sugg.slice(0, 6).join("  ")}</text>
      ) : null}
    </box>
  );
}
