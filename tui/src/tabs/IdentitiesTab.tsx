import React, { useEffect, useState } from "react";
import { useKeyboard } from "@opentui/react";
import { api } from "../lib/api";
import { useListNav, useWsEvent, usePolling } from "../lib/useListNav";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { ListRow, EmptyState, FieldList } from "../components/DataViews";
import { confirmYN } from "../components/Modal";
import { showToast } from "../lib/toast";
import { theme } from "../lib/theme";

interface Identity {
  id: string;
  name: string;
  [k: string]: any;
}

type Focus = "list" | "name" | "cookie" | "hunt";

export function IdentitiesTab(props: { active: boolean }) {
  const [focus, setFocus] = useState<Focus>("list");
  const [name, setName] = useState("");
  const [cookie, setCookie] = useState("");
  const [cookieSet, setCookieSet] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [huntId, setHuntId] = useState("");
  const [injectEnabled, setInjectEnabled] = useState(true);

  const { data, refresh } = usePolling(() => api.get<{ identities: Identity[] }>("/identities"), [], 8000);
  const identities = data?.identities || [];

  const loadCookie = () => {
    api
      .get<{ set: boolean; cookie: string }>("/session-cookie")
      .then((d) => {
        setCookieSet(d.set);
        if (d.set) setCookie(d.cookie);
      })
      .catch((e) => setError(e.message));
  };
  useEffect(loadCookie, []);

  useWsEvent((ev) => {
    if (ev.type === "identities_update") refresh();
    if (ev.type === "session_cookie_update") loadCookie();
  });

  const listActive = props.active && focus === "list";
  const { index, setIndex, selected } = useListNav(identities, listActive);

  useKeyboard((key) => {
    if (!props.active) return;
    if (key.name === "escape" && focus === "hunt") {
      setFocus("list");
      return;
    }
    if (key.name === "tab") {
      setFocus((f) => (f === "list" ? "name" : f === "name" ? "cookie" : "list"));
      return;
    }
    if (focus === "list" && selected && (key.sequence === "i" || key.sequence === "u")) {
      setInjectEnabled(key.sequence === "i");
      setError(null);
      setFocus("hunt");
      return;
    }
    if (focus === "list" && selected && (key.sequence === "x" || key.name === "delete")) {
      api.delete(`/identities/${selected.id}`).then(refresh).catch((e) => setError(e.message));
    }
    if (focus === "list" && key.sequence === "k") {
      clearCookie();
    }
  });

  const addIdentity = async () => {
    if (!name.trim()) return;
    try {
      await api.post("/identities", { name: name.trim(), headers: {}, cookies: {}, notes: "aggiunta da TUI" });
      setName("");
      refresh();
    } catch (e: any) {
      setError(e.message);
    }
  };

  const submitInjection = async () => {
    const hid = huntId.trim();
    if (!hid || !selected) return;
    const ok = await confirmYN(
      `${injectEnabled ? "Abilitare" : "Disabilitare"} l'identity injection sulla hunt ${hid}?`,
      [`Identità selezionata: ${selected.name}`, "Il flag vale per l'intera hunt, non solo per questa identità."],
      !injectEnabled,
    );
    if (!ok) return;
    try {
      const r = await api.post<{ identity_injection_enabled: boolean }>(`/hunts/${encodeURIComponent(hid)}/identity-injection`, { enabled: injectEnabled });
      setInfo(`Hunt ${hid}: identity injection ${r.identity_injection_enabled ? "abilitata" : "disabilitata"}`);
      showToast("Identity injection aggiornata", "success", 2500);
      setHuntId("");
      setFocus("list");
    } catch (e: any) {
      setError("Errore: " + e.message);
    }
  };

  const saveCookie = async () => {
    try {
      await api.post("/session-cookie", { cookie });
      loadCookie();
    } catch (e: any) {
      setError(e.message);
    }
  };

  const clearCookie = async () => {
    try {
      await api.delete("/session-cookie");
      setCookie("");
      loadCookie();
    } catch (e: any) {
      setError(e.message);
    }
  };

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
        <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
          <Panel title={`Identità note (${identities.length})`} flexGrow={1}>
            {identities.length === 0 ? (
              <EmptyState label="nessuna identità salvata" />
            ) : (
              <scrollbox style={{ flexGrow: 1 }}>
                <box style={{ flexDirection: "column" }}>
                  {identities.map((id, i) => (
                    <ListRow key={id.id} selected={i === index} onClick={() => setIndex(i)}>
                      <text fg={theme.text}>{id.name}</text>
                    </ListRow>
                  ))}
                </box>
              </scrollbox>
            )}
          </Panel>
          <Panel title={`Nuova identità (solo nome) ${focus === "name" ? "◀" : ""}`} height={3}>
            <input
              placeholder="nome identità"
              value={name}
              onInput={setName}
              onSubmit={addIdentity}
              focused={props.active && focus === "name"}
              textColor={theme.text}
            />
          </Panel>
        </box>
        <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
          <Panel title="Dettaglio identità" flexGrow={1}>
            {selected ? <FieldList obj={selected} /> : <EmptyState label="seleziona un'identità" />}
          </Panel>
          {focus === "hunt" ? (
            <Panel title={`Identity injection (${injectEnabled ? "abilita" : "disabilita"}) ◀`} height={3}>
              <input placeholder="hunt_id, Invio conferma, Esc annulla" value={huntId} onInput={setHuntId} onSubmit={submitInjection} focused={props.active} textColor={theme.text} />
            </Panel>
          ) : null}
          <Panel title={`Cookie di sessione globale (${cookieSet ? "impostato" : "assente"})${focus === "cookie" ? " ◀" : ""}`} height={4}>
            <input
              placeholder="header Cookie completo"
              value={cookie}
              onInput={setCookie}
              onSubmit={saveCookie}
              focused={props.active && focus === "cookie"}
              textColor={theme.text}
            />
          </Panel>
        </box>
      </box>
      <StatusLine error={error} info={info} />
      <HintBar
        hints={[
          ["Tab", "lista → nome → cookie"],
          ["x/Del", "rimuovi identità (lista)"],
          ["i/u", "injection on/off su hunt"],
          ["Invio", "salva (nome/cookie)"],
          ["Ctrl+Backspace", "usa /identities o /session-cookie per i dettagli"],
        ]}
      />
      {cookieSet ? (
        <text fg={theme.textMuted}>suggerimento: svuota il campo e premi Invio, oppure elimina con l'endpoint DELETE /session-cookie — premi "c" qui sotto</text>
      ) : null}
    </box>
  );
}
