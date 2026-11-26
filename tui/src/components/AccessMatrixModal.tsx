import React, { useEffect, useState } from "react";
import { api } from "../lib/api";
import { closeModal, openModal } from "../lib/modal";
import { showToast } from "../lib/toast";
import { useWsEvent } from "../lib/useListNav";
import { theme } from "../lib/theme";
import { ModalFrame, confirmYN, useModalKeys } from "./Modal";

interface Cell {
  id: string;
  identity_name: string;
  endpoint_url: string;
  selected: boolean;
  expected_access?: boolean | null;
  in_sitemap?: boolean;
}
interface Matrix {
  id: string;
  rationale?: string;
  cells: Cell[];
  warnings?: { unresolved_identities?: string[]; unresolved_endpoints?: unknown[] };
}

function AccessMatrixBody(props: { id: () => number; huntId: string }) {
  const [matrix, setMatrix] = useState<Matrix | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [pos, setPos] = useState({ r: 0, c: 0 });
  const [loaded, setLoaded] = useState(false);

  const load = () =>
    api
      .get<{ matrix: Matrix | null }>(`/hunts/${props.huntId}/access-matrix`)
      .then((d) => {
        setMatrix(d.matrix || null);
        setError(null);
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoaded(true));
  useEffect(() => {
    void load();
  }, []);
  useWsEvent((ev) => {
    if (ev.type === "hunt_access_matrix_update" && ev.hunt_id === props.huntId) void load();
  });

  const cells = matrix?.cells || [];
  const identities = [...new Set(cells.map((c) => c.identity_name))];
  const endpoints = [...new Set(cells.map((c) => c.endpoint_url))];
  const byKey = new Map(cells.map((c) => [c.identity_name + "|" + c.endpoint_url, c]));
  const selectedCount = cells.filter((c) => c.selected).length;
  const cur = byKey.get((identities[pos.r] ?? "") + "|" + (endpoints[pos.c] ?? ""));

  const patchCell = (cell: Cell, selected: boolean) =>
    api.patch(`/hunts/${props.huntId}/access-matrix/${matrix!.id}/cells/${cell.id}`, { selected });

  const toggle = async () => {
    if (!matrix || !cur) return;
    const next = !cur.selected;
    setMatrix({ ...matrix, cells: matrix.cells.map((c) => (c.id === cur.id ? { ...c, selected: next } : c)) });
    try {
      await patchCell(cur, next);
    } catch (e: any) {
      showToast("Errore nel salvare la selezione: " + e.message, "error");
      void load();
    }
  };

  const setAll = async (selected: boolean) => {
    if (!matrix) return;
    setMatrix({ ...matrix, cells: matrix.cells.map((c) => ({ ...c, selected })) });
    const results = await Promise.allSettled(matrix.cells.map((c) => patchCell(c, selected)));
    const failed = results.filter((r) => r.status === "rejected").length;
    if (failed) showToast(`${failed} celle non aggiornate`, "error");
    void load();
  };

  const approve = async () => {
    if (!matrix) return;
    if (selectedCount === 0) return setError("Nessuna cella selezionata: niente da approvare.");
    const ok = await confirmYN(
      `Approvare ${selectedCount} celle della matrice?`,
      [`${selectedCount}/${cells.length} celle selezionate verranno eseguite.`, `Identità: ${identities.length} · endpoint: ${endpoints.length}`],
    );
    if (!ok) return;
    setBusy(true);
    try {
      await api.post(`/hunts/${props.huntId}/access-matrix/${matrix.id}/approve`);
      showToast("Celle selezionate in esecuzione", "success", 2500);
      closeModal(props.id());
    } catch (e: any) {
      setError("Errore: " + e.message);
    } finally {
      setBusy(false);
    }
  };

  const deny = async () => {
    if (!matrix) return;
    const ok = await confirmYN("Rifiutare la matrice di accesso?", ["Nessuna cella verrà eseguita."], true);
    if (!ok) return;
    setBusy(true);
    try {
      await api.post(`/hunts/${props.huntId}/access-matrix/${matrix.id}/deny`, { reason: "" });
      showToast("Matrice rifiutata", "info", 2500);
      closeModal(props.id());
    } catch (e: any) {
      setError("Errore: " + e.message);
    } finally {
      setBusy(false);
    }
  };

  useModalKeys(props.id, (key) => {
    if (key.name === "escape" || key.sequence === "q") return closeModal(props.id());
    if (busy || !matrix) return;
    if (key.name === "left" || key.sequence === "h") setPos((p) => ({ ...p, c: Math.max(0, p.c - 1) }));
    else if (key.name === "right" || key.sequence === "l") setPos((p) => ({ ...p, c: Math.min(endpoints.length - 1, p.c + 1) }));
    else if (key.name === "up" || key.sequence === "k") setPos((p) => ({ ...p, r: Math.max(0, p.r - 1) }));
    else if (key.name === "down" || key.sequence === "j") setPos((p) => ({ ...p, r: Math.min(identities.length - 1, p.r + 1) }));
    else if (key.name === "space" || key.sequence === " ") void toggle();
    else if (key.sequence === "a") void setAll(true);
    else if (key.sequence === "n") void setAll(false);
    else if (key.sequence === "p") void approve();
    else if (key.sequence === "d") void deny();
  });

  const w = matrix?.warnings || {};
  const warn = [
    w.unresolved_identities?.length ? `Identità non risolte: ${w.unresolved_identities.join(", ")}` : "",
    w.unresolved_endpoints?.length ? `Endpoint non validi: ${w.unresolved_endpoints.length}` : "",
  ].filter(Boolean).join(" · ");

  return (
    <ModalFrame title={`Access matrix — hunt ${props.huntId}`} width={110}>
      {!loaded ? <text fg={theme.textMuted}>caricamento…</text> : null}
      {loaded && !matrix ? <text fg={theme.textMuted}>Nessuna access matrix per questa hunt.</text> : null}
      {matrix ? (
        <>
          {matrix.rationale ? <text fg={theme.textDim}>— {matrix.rationale}</text> : null}
          {warn ? <text fg={theme.warning}>⚠ {warn}</text> : null}
          <text fg={theme.text}>{selectedCount}/{cells.length} celle selezionate</text>
          <box style={{ flexDirection: "row", marginTop: 1 }}>
            <text fg={theme.textMuted}>{"".padEnd(22)}</text>
            {endpoints.map((_, c) => (
              <text key={c} fg={c === pos.c ? theme.accentText : theme.textDim}>{(" E" + (c + 1)).padEnd(5)}</text>
            ))}
          </box>
          {identities.map((idn, r) => (
            <box key={idn} style={{ flexDirection: "row" }}>
              <text fg={r === pos.r ? theme.accentText : theme.text}>{(r === pos.r ? "❯ " : "  ") + idn.slice(0, 20).padEnd(20)}</text>
              {endpoints.map((ep, c) => {
                const cell = byKey.get(idn + "|" + ep);
                if (!cell) return <text key={c} fg={theme.textMuted}>{"  -  "}</text>;
                const exp = cell.expected_access === true ? theme.icon.ok : cell.expected_access === false ? theme.icon.err : theme.icon.sep;
                const here = r === pos.r && c === pos.c;
                const color = here ? theme.accentText : !cell.selected ? theme.textMuted : cell.expected_access === true ? theme.success : cell.expected_access === false ? theme.danger : theme.text;
                return (
                  <text key={c} fg={color}>
                    {(here ? "<" : "[") + (cell.selected ? "x" : " ") + exp + (here ? ">" : "]") + " "}
                  </text>
                );
              })}
            </box>
          ))}
          <text> </text>
          <text fg={theme.textDim}>{`Endpoint (${theme.icon.ok} atteso accessibile · ${theme.icon.err} atteso negato · ${theme.icon.sep} nessuna aspettativa):`}</text>
          {endpoints.slice(0, 12).map((ep, c) => {
            const sample = cells.find((x) => x.endpoint_url === ep);
            return (
              <text key={c} fg={c === pos.c ? theme.accentText : theme.textDim}>
                E{c + 1} {ep.length > 90 ? ep.slice(0, 90) + "…" : ep}{sample && sample.in_sitemap === false ? "  (non in sitemap)" : ""}
              </text>
            );
          })}
          {endpoints.length > 12 ? <text fg={theme.textMuted}>… +{endpoints.length - 12} endpoint</text> : null}
        </>
      ) : null}
      <text fg={error ? theme.danger : theme.textMuted}>{error ? "⚠ " + error : busy ? "in corso…" : " "}</text>
      <text>
        <span fg={theme.textDim}>←↑↓→</span> <span fg={theme.textMuted}>cella</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>Spazio</span> <span fg={theme.textMuted}>toggle</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>a/n</span> <span fg={theme.textMuted}>tutte/nessuna</span><span fg={theme.subtle}> · </span>
        <span fg={theme.success}>p</span> <span fg={theme.textMuted}>approva selezionate</span><span fg={theme.subtle}> · </span>
        <span fg={theme.danger}>d</span> <span fg={theme.textMuted}>nega</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>Esc</span> <span fg={theme.textMuted}>chiudi</span>
      </text>
    </ModalFrame>
  );
}

export function openAccessMatrix(huntId: string) {
  let id = 0;
  id = openModal(<AccessMatrixBody id={() => id} huntId={huntId} />);
}
