import React, { useEffect } from "react";

import { api, wsClient } from "./lib/api";
import { DEFAULT_PASSWORD } from "./config";
import { theme } from "./lib/theme";
import { ToastHost } from "./components/ToastHost";
import { ModalHost } from "./components/Modal";
import { startSwarmStore } from "./lib/swarmStore";
import { startChatStore } from "./lib/chat";
import { startNotifications } from "./lib/notifications";
import { Shell } from "./shell/Shell";

export type TabComponent = (props: { active: boolean }) => React.ReactNode;

export function App(props: { onQuit: () => void }) {
  useEffect(() => {
    const password = DEFAULT_PASSWORD || "hackfred";
    let alive = true;
    api
      .login(password)
      .catch(() => {})
      .finally(() => {
        if (!alive) return;
        startSwarmStore();
        startNotifications();
        startChatStore();
        wsClient.start();
      });
    return () => {
      alive = false;
      wsClient.stop();
    };
  }, []);

  return (
    <box style={{ flexDirection: "column", width: "100%", height: "100%", backgroundColor: theme.bg }}>
      <Shell onQuit={props.onQuit} />
      <ToastHost />
      <ModalHost />
    </box>
  );
}