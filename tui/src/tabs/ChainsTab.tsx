import React, { useEffect, useMemo, useRef, useState } from "react";
import { useKeyboard, useTerminalDimensions } from "@opentui/react";
import { api } from "../lib/api";
import { useListNav, useWsEvent, usePolling } from "../lib/useListNav";
import { chainEntryTimestamp, followChain, stopChainRequest, stopMessage, useFollowedChain } from "../lib/chains";
import { showToast } from "../lib/toast";
import { fmtTimeShort } from "../lib/format";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { ListRow, EmptyState } from "../components/DataViews";
import { confirmYN } from "../components/Modal";
import { openBrowserSession } from "../components/BrowserSessionModal";
import { theme } from "../lib/theme";
import { hopStates, type HopState } from "../ui/pure";

interface ChainNode {
  id?: string;
  target?: string;
  capability_type?: string;
}
interface Chain {
  id: string;
  status: string;
  hunt_id?: string;
  score?: number;
  nodes?: ChainNode[];
  technique_ids?: string[];
  budget?: { max_requests?: number | null; max_duration_seconds?: number | null } | null;
  [k: string]: any;
}
type Focus = "list" | "req" | "sec" | "hops" | "id";

function chainPath(c: Chain): string {
  const root = c.nodes?.[0];
  const seq = (c.nodes || []).map((n) => n.capability_type || "?").join(" → ");
  return `${root?.target || "-"} · ${seq || "-"}`;
}
function budgetLabel(c: Chain): string {
  return c.budget ? `${c.budget.max_requests ?? "∞"} req / ${c.budget.max_duration_seconds ?? "∞"}s` : "— (da assegnare)";
}
function outcomeColor(o: string): string {
  const u = o.toUpperCase();
  if (u === "SUCCESS") return theme.statusDone;
  if (u === "FAILURE" || u === "ERROR") return theme.statusError;
  if (u === "REROUTED") return theme.statusCancelled;
  return theme.statusPending;
}
function pretty(v: unknown): string {
  if (v == null || (typeof v === "object" && Object.keys(v as object).length === 0)) return "(vuoto)";
  try {
    const s = JSON.stringify(v, null, 2);
    return s.length > 6000 ? s.slice(0, 6000) + "\n…(troncato)" : s;
  } catch {
    return String(v);
  }
}

const HOP_COLOR: Record<HopState, string> = {
  done: theme.statusDone,
  fail: theme.statusError,
  current: theme.statusRunning,
  todo: theme.textMuted,
};

// Percorso come pipeline: [tipo] ──▶ [tipo] ──▶ [tipo], ogni nodo colorato per stato
function ChainPipeline(props: { nodes: ChainNode[]; states?: HopState[] }) {
  const spans: React.ReactNode[] = [];
  props.nodes.forEach((n, i) => {
    if (i > 0) spans.push(<span key={`a${i}`} fg={theme.subtle}>{" ──▶ "}</span>);
    const color = props.states ? HOP_COLOR[props.states[i] ?? "todo"] : theme.statusPending; // proposta = in attesa
    spans.push(<span key={`n${i}`} fg={color}>{`[${n.capability_type || "?"}]`}</span>);
  });
  return (
    <text wrapMode="none" truncate>
      {spans}
    </text>
  );
}

// Hop-stepper: ●──●──◉──○ (✕ = hop fallito)
function HopStepper(props: { states: HopState[] }) {
  const spans: React.ReactNode[] = [];
  props.states.forEach((st, i) => {
    if (i > 0) spans.push(<span key={`l${i}`} fg={theme.subtle}>{"──"}</span>);
    const glyph = st === "done" ? theme.icon.dot : st === "fail" ? theme.icon.err : st === "current" ? theme.icon.run : theme.icon.idle;
    spans.push(<span key={`s${i}`} fg={HOP_COLOR[st]}>{glyph}</span>);
  });
  return (
    <text wrapMode="none" truncate>
      {spans}
    </text>
  );
}

export function ChainsTab(props: { active: boolean }) {
  const { width: termW } = useTerminalDimensions();
  const listW = Math.max(34, Math.min(50, Math.floor(termW * 0.4)));
  const [focus, setFocus] = useState<Focus>("list");
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [reqText, setReqText] = useState("");
  const [secText, setSecText] = useState("");
  const [idText, setIdText] = useState("");
  const [hopIdx, setHopIdx] = useState(0);
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  const followed = useFollowedChain();

  const { data, refresh } = usePolling(() => api.get<{ chains: Chain[] }>("/chains?status=proposed"), [], 5000);
  const chains = useMemo(
    () => [...(data?.chains || [])].sort((a, b) => (Number(b.score) || 0) - (Number(a.score) || 0)),
    [data],
  );
  // Ricorda i nodi delle catene viste come proposte: dopo l'approvazione non sono più in lista
  const nodesCache = useRef<Record<string, ChainNode[]>>({});
  useEffect(() => {
    chains.forEach((c) => {
      if (c.nodes) nodesCache.current[c.id] = c.nodes;
    });
  }, [chains]);
  useWsEvent((ev) => {
    if (ev.type === "chain_proposed" || ev.type === "chain_status") refresh();
  });

  const listActive = props.active && focus === "list";
  const { index, setIndex, selected } = useListNav(chains, listActive);

  const selId = selected?.id;
  useEffect(() => {
    setReqText(selected?.budget?.max_requests != null ? String(selected.budget.max_requests) : "");
    setSecText(selected?.budget?.max_duration_seconds != null ? String(selected.budget.max_duration_seconds) : "");
  }, [selId]);

  const { data: replay, error: replayError } = usePolling(
    async () => (followed ? (await api.get<{ entries: any[] }>(`/chains/${followed}/replay-log`)).entries || [] : []),
    [followed],
    2500,
  );
  const entries = replay || [];
  useEffect(() => {
    setHopIdx(0);
    setExpanded(new Set());
  }, [followed]);

  const first = entries.length ? chainEntryTimestamp(entries[0]) : null;
  const last = entries.length ? chainEntryTimestamp(entries[entries.length - 1]) : null;
  const elapsed = first != null && last != null ? `${Math.max(0, Math.round(last - first))}s` : "n/d";
  const lastEntry = entries[entries.length - 1];
  const outcomes = entries.map((e) => String(e.verification_outcome || "stubbed"));
  const followNodes: ChainNode[] =
    (followed && nodesCache.current[followed]) || Array.from({ length: entries.length + 1 }, () => ({}));
  const followStates = hopStates(followNodes.length, outcomes, !outcomes.some((o) => ["FAILURE", "ERROR"].includes(o.toUpperCase())) && entries.length < followNodes.length - 1);

  const parseBudget = (): { ok: true; body: any } | { ok: false; msg: string } => {
    const req = reqText.trim();
    const sec = secText.trim();
    const reqVal = req === "" ? null : Number(req);
    const secVal = sec === "" ? null : Number(sec);
    if (reqVal !== null && (!Number.isInteger(reqVal) || reqVal <= 0)) return { ok: false, msg: "max richieste: intero > 0 (o vuoto)" };
    if (secVal !== null && (!Number.isFinite(secVal) || secVal <= 0)) return { ok: false, msg: "max durata: numero > 0 (o vuoto)" };
    return { ok: true, body: { max_requests: reqVal, max_duration_seconds: secVal, budget_explicit: req !== "" || sec !== "" } };
  };

  const approve = async () => {
    if (!selected) return;
    const b = parseBudget();
    if (!b.ok) return setError(b.msg);
    setError(null);
    const label = b.body.budget_explicit
      ? `budget: ${b.body.max_requests ?? "∞"} req / ${b.body.max_duration_seconds ?? "∞"}s`
      : "budget: quello proposto dal backend";
    const ok = await confirmYN(`Approvare la catena ${selected.id}?`, [chainPath(selected), `score ${selected.score ?? "-"}`, label]);
    if (!ok) return;
    try {
      const chain = await api.post<Chain>(`/chains/${selected.id}/approve`, b.body);
      setInfo(`Catena approvata (status: ${chain.status}). Esecuzione accodata al worker pool.`);
      showToast("Catena approvata, esecuzione avviata", "success", 2500);
      followChain(chain.id);
      setFocus("hops");
      refresh();
    } catch (e: any) {
      setError("Errore nell'approvazione: " + e.message);
      showToast("Errore nell'approvazione: " + e.message, "error");
    }
  };

  const deny = async () => {
    if (!selected) return;
    const ok = await confirmYN(`Rifiutare la catena ${selected.id}?`, [chainPath(selected)], true);
    if (!ok) return;
    try {
      await api.post(`/chains/${selected.id}/deny`, { reason: "" });
      showToast("Catena rifiutata", "info", 2500);
      refresh();
    } catch (e: any) {
      setError("Errore nel rifiuto: " + e.message);
    }
  };

  const stopFollowed = async () => {
    if (!followed) return;
    const ok = await confirmYN(`Fermare la catena ${followed}?`, ["Alza il kill-switch: si ferma al prossimo hop."], true);
    if (!ok) return;
    try {
      setInfo(stopMessage(await stopChainRequest(followed)));
    } catch (e: any) {
      setError("Errore: " + e.message);
    }
  };

  useKeyboard((key) => {
    if (!props.active) return;
    if (key.name === "tab") {
      const order: Focus[] = ["list", "req", "sec", "hops"];
      setFocus((f) => order[(Math.max(0, order.indexOf(f)) + 1) % order.length]);
      return;
    }
    if (focus === "id") {
      if (key.name === "escape") setFocus("list");
      return;
    }
    if (focus === "req" || focus === "sec") return; // gli input consumano i caratteri
    if (focus === "list") {
      if (key.sequence === "a") void approve();
      else if (key.sequence === "d") void deny();
      else if (key.sequence === "f" && selected) followChain(selected.id);
      else if (key.sequence === "i") setFocus("id");
    } else if (focus === "hops") {
      if (key.name === "down" || key.sequence === "j") setHopIdx((i) => Math.min(entries.length - 1, i + 1));
      else if (key.name === "up" || key.sequence === "k") setHopIdx((i) => Math.max(0, i - 1));
      else if (key.name === "return" || key.sequence === "e") {
        setExpanded((s) => {
          const n = new Set(s);
          if (n.has(hopIdx)) n.delete(hopIdx);
          else n.add(hopIdx);
          return n;
        });
      } else if (key.sequence === "i") setFocus("id");
      else if (key.sequence === "b" && followed) {
        const e = entries[hopIdx];
        openBrowserSession(followed, e?.response?.browser_session === true ? (e.hop_index ?? hopIdx) : undefined);
      }
    }
    if (key.sequence === "x") void stopFollowed();
  });

  const followId = () => {
    const id = idText.trim();
    if (!id) return;
    followChain(id);
    setIdText("");
    setFocus("hops");
  };

  return (
    <box style={{ flexDirection: "column", flexGrow: 1 }}>
      <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
        <Panel title={`Proposte per score (${chains.length})${focus === "list" ? " ◀" : ""}`} width={listW}>
          {chains.length === 0 ? (
            <EmptyState title="Nessuna catena proposta" description="Una catena viene proposta quando un hop è confermato." action="conferma un hop dalla Capability (tasto c)" />
          ) : (
            <scrollbox style={{ flexGrow: 1 }}>
              <box style={{ flexDirection: "column" }}>
                {chains.map((c, i) => (
                  <ListRow key={c.id} selected={i === index} onClick={() => { setIndex(i); setFocus("list"); }}>
                    <text>
                      <span fg={theme.accentText}>{typeof c.score === "number" ? c.score.toFixed(2) : c.score}</span>{" "}
                      <span fg={theme.text}>{chainPath(c)}</span>{" "}
                      <span fg={theme.textMuted}>{budgetLabel(c)}</span>
                    </text>
                  </ListRow>
                ))}
              </box>
            </scrollbox>
          )}
        </Panel>

        <box style={{ flexDirection: "column", flexGrow: 1, gap: 0 }}>
          <Panel title="Approvazione">
            {selected ? (
              <>
                <text fg={theme.text}>{selected.id}</text>
                <text fg={theme.textDim}>
                  {selected.nodes?.[0]?.target || "-"} ({selected.nodes?.[0]?.capability_type || "-"}) →{" "}
                  {selected.nodes?.[selected.nodes.length - 1]?.capability_type || "-"}
                </text>
                <text fg={theme.textDim}>tecniche: {(selected.technique_ids || []).join(" → ") || "-"}</text>
                {selected.nodes?.length ? <ChainPipeline nodes={selected.nodes} /> : null}
                <box style={{ flexDirection: "row", gap: 1, height: 3 }}>
                  <box style={{ backgroundColor: focus === "req" ? theme.bgInputFocused : theme.bgInput, width: 26 }}>
                    <input placeholder="max richieste" value={reqText} onInput={setReqText} focused={props.active && focus === "req"} textColor={theme.text} />
                  </box>
                  <box style={{ backgroundColor: focus === "sec" ? theme.bgInputFocused : theme.bgInput, width: 26 }}>
                    <input placeholder="max durata (s)" value={secText} onInput={setSecText} focused={props.active && focus === "sec"} textColor={theme.text} />
                  </box>
                </box>
                <text fg={theme.textMuted}>Budget vuoto = quello proposto dal backend; compilato = budget esplicito.</text>
              </>
            ) : (
              <EmptyState label="seleziona una catena proposta" />
            )}
          </Panel>

          <Panel title={`Esecuzione live${focus === "hops" ? " ◀" : ""}`} flexGrow={1}>
            {!followed ? (
              <text fg={theme.textMuted}>Nessuna catena seguita: approva una proposta, premi f su una riga o i per seguire un id.</text>
            ) : (
              <>
                <text>
                  <span fg={theme.accentText}>{followed}</span> <span fg={theme.textDim}>hop: </span>
                  <span fg={theme.text}>{entries.length}</span> <span fg={theme.textDim}>tempo: </span>
                  <span fg={theme.text}>{elapsed}</span> <span fg={theme.textDim}>ultimo: </span>
                  <span fg={theme.text}>{lastEntry ? lastEntry.verification_outcome || lastEntry.outcome || "ok" : "-"}</span>
                </text>
                <ChainPipeline nodes={followNodes} states={followStates} />
                <HopStepper states={followStates} />
                {replayError ? <text fg={theme.danger}>{theme.icon.warn} replay log: {replayError}</text> : null}
                <scrollbox style={{ flexGrow: 1 }}>
                  <box style={{ flexDirection: "column" }}>
                    {entries.length === 0 ? <text fg={theme.textMuted}>Nessun hop registrato ancora per questa catena.</text> : null}
                    {entries.map((e, i) => {
                      const outcome = String(e.verification_outcome || "stubbed");
                      const open = expanded.has(i);
                      return (
                        <box key={i} style={{ flexDirection: "column" }}>
                          <ListRow selected={focus === "hops" && i === hopIdx} onClick={() => { setHopIdx(i); setFocus("hops"); }}>
                            <text>
                              <span fg={theme.textDim}>hop {(e.hop_index ?? i) + 1}</span>{" "}
                              <span fg={outcomeColor(outcome)}>{outcome.toUpperCase()}</span>{" "}
                              <span fg={theme.textMuted}>{e.technique_id || ""} {e.timestamp ? fmtTimeShort(e.timestamp) : ""}</span>
                              {e.response?.browser_session === true ? <span fg={theme.violet}> ⌘ sessione browser</span> : null}
                            </text>
                          </ListRow>
                          {open ? (
                            <box style={{ flexDirection: "column", paddingLeft: 4 }}>
                              <text fg={theme.textDim}>request:</text>
                              <text fg={theme.code}>{pretty(e.request)}</text>
                              <text fg={theme.textDim}>response:</text>
                              <text fg={theme.code}>{pretty(e.response)}</text>
                            </box>
                          ) : null}
                        </box>
                      );
                    })}
                  </box>
                </scrollbox>
              </>
            )}
            {focus === "id" ? (
              <box style={{ backgroundColor: theme.bgInputFocused, height: 3 }}>
                <input placeholder="id catena da seguire, Invio conferma, Esc annulla" value={idText} onInput={setIdText} onSubmit={followId} focused={props.active} textColor={theme.text} />
              </box>
            ) : null}
          </Panel>
        </box>
      </box>
      <StatusLine error={error} info={info} />
      <HintBar
        hints={[
          ["a", "approva"],
          ["d", "nega"],
          ["f/i", "segui sel./id"],
          ["x", "stop seguita"],
          ["Tab", "lista/req/durata/hop"],
          ["Invio/e", "espandi hop"],
          ["b", "sessione browser"],
          ["^K", "kill-switch"],
        ]}
      />
    </box>
  );
}
