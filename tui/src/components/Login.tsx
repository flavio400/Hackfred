import React, { useEffect, useState } from "react";
import { useTerminalDimensions } from "@opentui/react";
import { api, ApiError } from "../lib/api";
import { theme } from "../lib/theme";
import { BACKEND_URL, DEFAULT_PASSWORD } from "../config";
import { Logo } from "./Logo";
import { Spinner } from "../ui/Spinner";
import { Gradient } from "./Gradient";
import { clip } from "../lib/format";

export function Login(props: { onLoggedIn: () => void }) {
  const [password, setPassword] = useState(DEFAULT_PASSWORD);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const { width: termW } = useTerminalDimensions();
  // Indicatore backend: qualunque risposta HTTP = raggiungibile (nessuna dipendenza da endpoint specifici)
  const [backend, setBackend] = useState<"check" | "ok" | "down">("check");
  useEffect(() => {
    let alive = true;
    const ping = async () => {
      const ctl = new AbortController();
      const t = setTimeout(() => ctl.abort(), 3000);
      try {
        await fetch(BACKEND_URL, { method: "GET", signal: ctl.signal });
        if (alive) setBackend("ok");
      } catch {
        if (alive) setBackend("down");
      } finally {
        clearTimeout(t);
      }
    };
    void ping();
    const id = setInterval(() => void ping(), 8000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, []);
  // Card responsive: tra 44 e 64 colonne, sempre dentro lo schermo
  const cardW = Math.max(44, Math.min(64, termW - 4));
  // Spazio massimo per i pallini (card - padding - prompt - cursore - input nascosto)
  const maxDots = Math.max(8, cardW - 4 - 2 - 2 - 2);

  const submit = async () => {
    if (!password || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.login(password);
      props.onLoggedIn();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Impossibile contattare il backend.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <box
      style={{
        width: "100%",
        height: "100%",
        justifyContent: "center",
        alignItems: "center",
        backgroundColor: theme.bg,
      }}
    >
      <box
        border
        borderStyle="rounded"
        borderColor={theme.lineFocus}
        style={{
          backgroundColor: theme.bgPanel,
          paddingLeft: 2,
          paddingRight: 2,
          paddingTop: 1,
          paddingBottom: 1,
          width: cardW,
          flexShrink: 0,
          flexDirection: "column",
          gap: 1,
        }}
      >
        <box style={{ flexDirection: "row", gap: 2, alignItems: "center", height: 3, flexShrink: 0 }}>
          <text fg={theme.accent}><b>✻</b></text>
          <box style={{ flexDirection: "column", justifyContent: "center" }}>
            <Gradient text="✻ Benvenuto in Hackfred" bold stops={[theme.white, theme.white, theme.gray, theme.accentText]} />
            <text><b fg={theme.gray}>console operativa</b></text>
            <text>
              <span fg={backend === "ok" ? theme.success : backend === "down" ? theme.danger : theme.subtle}>{theme.icon.dot} </span>
              <span fg={theme.grayDeep}>{clip(BACKEND_URL, Math.max(12, cardW - 20))}</span>
              <span fg={theme.textMuted}>{backend === "ok" ? " raggiungibile" : backend === "down" ? " non raggiungibile" : " verifica…"}</span>
            </text>
          </box>
        </box>
        <text fg={theme.gray}>Accesso protetto: inserisci la password per continuare.</text>
        <box
          style={{
            backgroundColor: theme.bgInputFocused,
            height: 3,
            flexShrink: 0,
            flexDirection: "row",
            alignItems: "center",
            paddingLeft: 1,
            paddingRight: 1,
          }}
        >
          <text fg={theme.text}>{"> "}</text>
          {/* La password non viene mai mostrata: solo pallini. Il valore reale resta nello stato. */}
          <text fg={password ? theme.text : theme.textMuted}>
            {password ? "•".repeat(Math.min(password.length, maxDots)) : "password"}
          </text>
          <text fg={theme.accent}>▏</text>
          {/* Input reale invisibile (testo, cursore e sfondo dello stesso colore): riceve tastiera e incolla */}
          <box style={{ width: 1, height: 1, flexShrink: 0 }}>
            <input
              value={password}
              onInput={setPassword}
              onSubmit={submit}
              focused
              textColor={theme.bgInputFocused}
              cursorColor={theme.bgInputFocused}
              backgroundColor={theme.bgInputFocused}
              focusedBackgroundColor={theme.bgInputFocused}
            />
          </box>
        </box>
        {error ? <text fg={theme.danger}>{theme.icon.sub} {error}</text> : <text></text>}
        {busy ? <Spinner label="accesso in corso…" /> : <text fg={theme.textMuted}>Invio per accedere · Esc per uscire</text>}
      </box>
    </box>
  );
}
