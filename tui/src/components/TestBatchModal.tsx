import React, { useEffect, useState } from "react";
import { api } from "../lib/api";
import { closeModal, openModal } from "../lib/modal";
import { showToast } from "../lib/toast";
import { useWsEvent } from "../lib/useListNav";
import { statusColor, theme } from "../lib/theme";
import { editJson } from "./JsonEditorModal";
import { ModalFrame, confirmYN, useModalKeys } from "./Modal";

interface Candidate {
  id: string;
  status: string;
  tool_name: string;
  target: string;
  rationale?: string;
  args: Record<string, any>;
  result_preview?: unknown;
}

const STATUS_LABEL: Record<string, string> = {
  proposed: "proposto", approved: "approvato", denied: "rifiutato", removed: "rimosso",
  done: "concluso", error: "errore", analyzed: "analizzato",
};

function TestBatchBody(props: { id: () => number; huntId: string }) {
  const [cands, setCands] = useState<Candidate[]>([]);
  const [origin, setOrigin] = useState<string | null>(null);
  const [sel, setSel] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [loaded, setLoaded] = useState(false);

  const load = () =>
    api
      .get<{ candidates: Candidate[]; origin: string | null }>(`/hunts/${props.huntId}/test-batch`)
      .then((d) => {
        setCands(d.candidates || []);
        setOrigin(d.origin || null);
        setError(null);
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoaded(true));
  useEffect(() => {
    void load();
  }, []);
  useWsEvent((ev) => {
    if ((ev.type === "hunt_test_batch_item_update" || ev.type === "hunt_test_batch_proposed") && ev.hunt_id === props.huntId) void load();
  });

  const cur = cands[Math.min(sel, Math.max(0, cands.length - 1))] as Candidate | undefined;
  const proposed = cands.filter((c) => c.status === "proposed");
  const base = `/hunts/${props.huntId}/test-batch`;

  const run = async (fn: () => Promise<unknown>, okMsg?: string) => {
    setBusy(true);
    try {
      await fn();
      if (okMsg) showToast(okMsg, "success", 2000);
      setError(null);
    } catch (e: any) {
      setError("Errore: " + e.message);
    } finally {
      setBusy(false);
      void load();
    }
  };

  useModalKeys(props.id, (key) => {
    if (key.name === "escape" || key.sequence === "q") return closeModal(props.id());
    if (busy) return;
    if (key.name === "down" || key.sequence === "j") return setSel((i) => Math.min(cands.length - 1, i + 1));
    if (key.name === "up" || key.sequence === "k") return setSel((i) => Math.max(0, i - 1));
    if (key.sequence === "A") {
      if (!proposed.length) return setError("Nessun candidato in stato proposto.");
      void confirmYN(`Approvare TUTTI i ${proposed.length} candidati proposti?`, proposed.slice(0, 8).map((c) => `${c.tool_name} → ${c.target}`)).then((ok) => {
        if (ok) void run(() => api.post(`${base}/approve-all`), "Candidati approvati");
      });
      return;
    }
    if (key.sequence === "D") {
      if (!proposed.length) return setError("Nessun candidato in stato proposto.");
      void confirmYN(`Rifiutare TUTTI i ${proposed.length} candidati proposti?`, [], true).then((ok) => {
        // Il backend legge `reason` come query param (non dal body).
        if (ok) void run(() => api.post(`${base}/deny-all?reason=${encodeURIComponent("negato da TUI")}`), "Candidati rifiutati");
      });
      return;
    }
    if (!cur || cur.status !== "proposed") return;
    if (key.sequence === "e") {
      editJson(`Args — ${cur.tool_name} → ${cur.target}`, cur.args, async (args) => {
        await api.patch(`${base}/${cur.id}`, { args });
        showToast("Modifiche salvate", "success", 1500);
        void load();
      });
    } else if (key.sequence === "p") {
      void confirmYN(`Approvare ${cur.tool_name} → ${cur.target}?`, [JSON.stringify(cur.args).slice(0, 200)]).then((ok) => {
        if (ok) void run(() => api.post(`${base}/${cur.id}/approve`));
      });
    } else if (key.sequence === "x") {
      void confirmYN(`Rimuovere il candidato ${cur.tool_name} → ${cur.target}?`, [], true).then((ok) => {
        if (ok) void run(() => api.delete(`${base}/${cur.id}`));
      });
    } else if (key.sequence === "d") {
      void confirmYN(`Rifiutare ${cur.tool_name} → ${cur.target}?`, [], true).then((ok) => {
        if (ok) void run(() => api.post(`${base}/${cur.id}/deny?reason=${encodeURIComponent("negato da TUI")}`));
      });
    }
  });

  return (
    <ModalFrame title={`Test-batch — hunt ${props.huntId}`} width={110}>
      {origin === "auto_coverage" ? <text fg={theme.warning}>Proposto automaticamente alla pausa, per colmare lacune di copertura.</text> : null}
      {!loaded ? <text fg={theme.textMuted}>caricamento…</text> : null}
      {loaded && !cands.length ? <text fg={theme.textMuted}>Nessun candidato nel batch pendente.</text> : null}
      {cands.map((c, i) => (
        <box key={c.id} onMouseDown={() => setSel(i)} style={{ flexDirection: "row", backgroundColor: i === sel ? theme.bgInputFocused : undefined }}>
          <text fg={i === sel ? theme.accentText : theme.text}>{i === sel ? "❯ " : "  "}</text>
          <text fg={statusColor(c.status)}>{`[${(STATUS_LABEL[c.status] || c.status).toUpperCase()}] `}</text>
          <text fg={theme.text}>{c.tool_name} </text>
          <text fg={theme.textDim}>{c.target}</text>
        </box>
      ))}
      {cur ? (
        <box style={{ flexDirection: "column", marginTop: 1 }}>
          {cur.rationale ? <text fg={theme.textDim}>{cur.rationale}</text> : null}
          <text fg={theme.textDim}>args:</text>
          <text fg={theme.code}>{JSON.stringify(cur.args, null, 2)}</text>
          {cur.status !== "proposed" && cur.result_preview ? <text fg={theme.textDim}>{JSON.stringify(cur.result_preview).slice(0, 300)}</text> : null}
        </box>
      ) : null}
      <text fg={error ? theme.danger : theme.textMuted}>{error ? "⚠ " + error : busy ? "in corso…" : " "}</text>
      <text>
        <span fg={theme.textDim}>↑/↓</span> <span fg={theme.textMuted}>scegli</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>e</span> <span fg={theme.textMuted}>modifica args</span><span fg={theme.subtle}> · </span>
        <span fg={theme.success}>p</span> <span fg={theme.textMuted}>approva</span><span fg={theme.subtle}> · </span>
        <span fg={theme.danger}>d</span> <span fg={theme.textMuted}>nega</span><span fg={theme.subtle}> · </span>
        <span fg={theme.danger}>x</span> <span fg={theme.textMuted}>rimuovi</span><span fg={theme.subtle}> · </span>
        <span fg={theme.success}>A</span> <span fg={theme.textMuted}>approva tutti</span><span fg={theme.subtle}> · </span>
        <span fg={theme.danger}>D</span> <span fg={theme.textMuted}>rifiuta tutti</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>Esc</span> <span fg={theme.textMuted}>chiudi</span>
      </text>
    </ModalFrame>
  );
}

export function openTestBatch(huntId: string) {
  let id = 0;
  id = openModal(<TestBatchBody id={() => id} huntId={huntId} />);
}
