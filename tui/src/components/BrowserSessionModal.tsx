import React, { useEffect, useRef, useState } from "react";
import { api, apiErrorText } from "../lib/api";
import { downloadDir, downloadTo, openExternal, tmpDir } from "../lib/files";
import { fmtTimeShort } from "../lib/format";
import { closeModal, openModal } from "../lib/modal";
import { showToast } from "../lib/toast";
import { theme } from "../lib/theme";
import { ModalFrame, useModalKeys } from "./Modal";


interface Shot {
  filename: string;
  url: string;
}
interface Session {
  hop_index: number;
  technique_id?: string;
  run_id?: string;
  ok?: boolean;
  status?: string;
  failure_reason?: string;
  verification_outcome?: string;
  timestamp?: number;
  events?: any[];
  screenshots?: Shot[];
}

const EVENT_ROWS = 10;
const SHOT_ROWS = 5;

function formatEvent(raw: any): string {
  if (!raw || typeof raw !== "object") return String(raw ?? "");
  if (raw.type === "navigate") return `navigazione (${raw.phase || "?"}) → ${raw.url || "?"}`;
  if (raw.type === "tool_blocked") {
    const t = Array.isArray(raw.targets) ? raw.targets.join(", ") : "";
    return `BLOCCATO: ${raw.reason || "fuori scope"}${t ? " — " + t : ""}`;
  }
  if (typeof raw.source === "string") {
    const mu = raw.method && raw.url ? `${raw.method} ${raw.url}` : "";
    return `[${raw.source}] ${mu || raw.text || raw.message || raw.detail || JSON.stringify(raw)}`;
  }
  if (raw.failure_reason || raw.type === "worker_crashed") return `errore worker: ${raw.failure_reason || raw.error || JSON.stringify(raw)}`;
  const { run_id, ...rest } = raw;
  return JSON.stringify(rest);
}

function window_(len: number, pos: number, rows: number): number {
  return Math.max(0, Math.min(pos - Math.floor(rows / 2), len - rows));
}

function BrowserSessionBody(props: { id: () => number; chainId: string; hopIndex?: number }) {
  const { chainId } = props;
  const [sessions, setSessions] = useState<Session[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [sIdx, setSIdx] = useState(0);
  const [zone, setZone] = useState<"events" | "shots">("events");
  const [evIdx, setEvIdx] = useState(0);
  const [shotIdx, setShotIdx] = useState(0);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const load = () => {
    const q = props.hopIndex != null ? `?hop_index=${encodeURIComponent(String(props.hopIndex))}` : "";
    return api
      .get<{ sessions: Session[] }>(`/chains/${encodeURIComponent(chainId)}/browser-session${q}`)
      .then((d) => alive.current && (setSessions(d.sessions || []), setError(null)))
      .catch((e) => alive.current && setError("Errore: " + apiErrorText(e)))
      .finally(() => alive.current && setLoaded(true));
  };
  useEffect(() => {
    void load();
  }, []);

  const sess = sessions[Math.min(sIdx, Math.max(0, sessions.length - 1))];
  const events = sess?.events || [];
  const shots = sess?.screenshots || [];
  const shot = shots[Math.min(shotIdx, Math.max(0, shots.length - 1))];

  const shotApiPath = (s: Session, sh: Shot) =>
    `/chains/${encodeURIComponent(chainId)}/browser-session/${s.hop_index}/screenshots/${encodeURIComponent(sh.filename)}`;
  const fileName = (s: Session, sh: Shot) => `${chainId}_hop${s.hop_index}_${sh.filename}`;

  const act = async (mode: "save" | "open") => {
    if (busy || !sess || !shot) return;
    setBusy(true);
    setError(null);
    try {
      const path = await downloadTo(shotApiPath(sess, shot), fileName(sess, shot), mode === "save" ? downloadDir() : tmpDir());
      if (mode === "open") openExternal(path);
      const msg = mode === "save" ? `Salvato in ${path}` : `Aperto: ${path}`;
      if (alive.current) setInfo(msg);
      showToast(msg, "success", 3500);
    } catch (e) {
      if (alive.current) setError("Errore: " + apiErrorText(e));
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  const changeSession = (d: number) => {
    setSIdx((i) => Math.max(0, Math.min(sessions.length - 1, i + d)));
    setEvIdx(0);
    setShotIdx(0);
  };

  useModalKeys(props.id, (key) => {
    if (key.name === "escape" || key.sequence === "q") return closeModal(props.id());
    if (key.name === "tab") return setZone((z) => (z === "events" ? "shots" : "events"));
    if (key.name === "left" || key.sequence === "h") return changeSession(-1);
    if (key.name === "right" || key.sequence === "l") return changeSession(1);
    if (key.sequence === "r") return void load();
    if (key.sequence === "s") return void act("save");
    if (key.sequence === "o" || key.name === "return") return void act("open");
    const down = key.name === "down" || key.sequence === "j";
    const up = key.name === "up" || key.sequence === "k";
    if (zone === "events") {
      if (down) setEvIdx((i) => Math.min(events.length - 1, i + 1));
      else if (up) setEvIdx((i) => Math.max(0, i - 1));
    } else if (down) setShotIdx((i) => Math.min(shots.length - 1, i + 1));
    else if (up) setShotIdx((i) => Math.max(0, i - 1));
  });

  const evPos = Math.min(evIdx, Math.max(0, events.length - 1));
  const evStart = window_(events.length, evPos, EVENT_ROWS);
  const shPos = Math.min(shotIdx, Math.max(0, shots.length - 1));
  const shStart = window_(shots.length, shPos, SHOT_ROWS);
  const outcome = String(sess?.verification_outcome || "?").toUpperCase();
  const clip = (s: string) => (s.length > 104 ? s.slice(0, 104) + "…" : s);

  return (
    <ModalFrame title={`Sessione browser — chain ${chainId}${props.hopIndex != null ? ` · hop ${props.hopIndex}` : ""}`} width={112}>
      {!loaded ? <text fg={theme.textMuted}>caricamento…</text> : null}
      {loaded && sessions.length === 0 && !error ? <text fg={theme.textMuted}>Nessuna sessione browser registrata per questa catena.</text> : null}
      {sess ? (
        <>
          <text>
            <span fg={theme.accentText}>hop {sess.hop_index}</span>{" "}
            <span fg={sess.ok ? theme.success : theme.danger}>[{outcome}]</span>{" "}
            <span fg={theme.textMuted}>
              {sess.technique_id || "-"} · run {sess.run_id || "-"} · {sess.timestamp ? fmtTimeShort(sess.timestamp) : "-"}
              {sessions.length > 1 ? ` · sessione ${Math.min(sIdx, sessions.length - 1) + 1}/${sessions.length} (←/→)` : ""}
            </span>
          </text>
          {sess.failure_reason ? <text fg={theme.warning}>motivo fallimento: {sess.failure_reason}</text> : null}
          <text> </text>
          <text fg={zone === "events" ? theme.accentText : theme.textDim}>Eventi ({events.length}){zone === "events" ? " ◀" : ""}</text>
          {events.length === 0 ? <text fg={theme.textMuted}>  nessun evento registrato</text> : null}
          {evStart > 0 ? <text fg={theme.textMuted}>  ↑ {evStart} precedenti</text> : null}
          {events.slice(evStart, evStart + EVENT_ROWS).map((e, i) => (
            <text key={evStart + i} fg={evStart + i === evPos && zone === "events" ? theme.accentText : theme.text}>
              {evStart + i === evPos ? "❯ " : "  "}
              {clip(formatEvent(e))}
            </text>
          ))}
          {evStart + EVENT_ROWS < events.length ? <text fg={theme.textMuted}>  ↓ {events.length - evStart - EVENT_ROWS} successivi</text> : null}
          <text> </text>
          <text fg={zone === "shots" ? theme.accentText : theme.textDim}>Screenshot ({shots.length}){zone === "shots" ? " ◀" : ""}</text>
          {shots.length === 0 ? <text fg={theme.textMuted}>  nessuno screenshot per questo hop</text> : null}
          {shStart > 0 ? <text fg={theme.textMuted}>  ↑ {shStart} precedenti</text> : null}
          {shots.slice(shStart, shStart + SHOT_ROWS).map((sh, i) => (
            <text key={sh.filename} fg={shStart + i === shPos ? (zone === "shots" ? theme.accentText : theme.text) : theme.textDim}>
              {shStart + i === shPos ? "❯ " : "  "}
              {sh.filename}
            </text>
          ))}
          {shStart + SHOT_ROWS < shots.length ? <text fg={theme.textMuted}>  ↓ {shots.length - shStart - SHOT_ROWS} successivi</text> : null}
        </>
      ) : null}
      <text fg={error ? theme.danger : busy ? theme.warning : theme.success}>{error ? "⚠ " + error : busy ? "download in corso…" : info ? theme.icon.ok + " " + info : " "}</text>
      <text>
        <span fg={theme.textDim}>Tab</span> <span fg={theme.textMuted}>eventi ↔ screenshot</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>↑/↓</span> <span fg={theme.textMuted}>scegli</span><span fg={theme.subtle}> · </span>
        <span fg={theme.success}>o/Invio</span> <span fg={theme.textMuted}>apri</span><span fg={theme.subtle}> · </span>
        <span fg={theme.success}>s</span> <span fg={theme.textMuted}>salva</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>r</span> <span fg={theme.textMuted}>ricarica</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>Esc</span> <span fg={theme.textMuted}>chiudi</span>
      </text>
    </ModalFrame>
  );
}

export function openBrowserSession(chainId: string, hopIndex?: number) {
  let id = 0;
  id = openModal(<BrowserSessionBody id={() => id} chainId={chainId} hopIndex={hopIndex} />);
}
