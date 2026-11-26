import React, { useEffect, useRef, useState } from "react";
import { useKeyboard, useRenderer } from "@opentui/react";
import { api, wsClient } from "./lib/api";
import { theme } from "./lib/theme";
import { DEFAULT_PASSWORD } from "./config";
import { Spinner } from "./ui/Spinner";
import { useModalOpen } from "./lib/modal";
import { copyText } from "./lib/clipboard";
import { ToastHost } from "./components/ToastHost";
import { ModalHost } from "./components/Modal";
import { Login } from "./components/Login";
import { startSwarmStore } from "./lib/swarmStore";
import { startChatStore } from "./lib/chat";
import { startNotifications } from "./lib/notifications";
import { Shell } from "./shell/Shell";

export type TabComponent = (props: { active: boolean }) => React.ReactNode;

export function App(props: { onQuit: () => void }) {
  const [authenticated, setAuthenticated] = useState(api.authenticated);
  const [booting, setBooting] = useState(!!DEFAULT_PASSWORD);
  const modalOpen = useModalOpen();
  const renderer = useRenderer();
  const manualLogout = useRef(false);

  useEffect(() => {
    if (!DEFAULT_PASSWORD) return;
    let alive = true;
    const tryLogin = () =>
      api.login(DEFAULT_PASSWORD).catch(() => {}).finally(() => { if (alive) setBooting(false); });
    tryLogin();
    let failed = false;
    const off = api.onAuthChange((ok) => {
      if (!ok && !failed && !manualLogout.current) {
        failed = true;
        tryLogin().finally(() => { failed = false; });
      }
    });
    return () => { alive = false; off(); };
  }, []);

  useEffect(() => api.onAuthChange(setAuthenticated), []);

  useEffect(() => {
    if (authenticated) {
      startSwarmStore();
      startNotifications();
      startChatStore();
      wsClient.start();
    } else wsClient.stop();
  }, [authenticated]);

  // Uscita da login / accesso automatico: la Shell (che gestisce Ctrl+C) esiste solo dopo il login,
  // e con exitOnCtrlC:false + exitSignals:[] senza questo handler il terminale resterebbe bloccato.
  useKeyboard((key) => {
    if (authenticated) return;
    if ((key.ctrl && key.name === "c") || key.name === "escape") props.onQuit();
  });

  if (booting) {
    return (
      <box style={{ width: "100%", height: "100%", justifyContent: "center", alignItems: "center", backgroundColor: theme.bg }}>
        <Spinner label="accesso automatico in corso…  (Esc per uscire)" />
      </box>
    );
  }

  if (!authenticated) {
    return <Login onLoggedIn={() => { manualLogout.current = false; }} />;
  }

  return (
    <box style={{ flexDirection: "column", width: "100%", height: "100%", backgroundColor: theme.bg }}>
      <Shell onQuit={props.onQuit} />
      <ToastHost />
      <ModalHost />
    </box>
  );
}
