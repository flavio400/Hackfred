import React, { useState } from "react";
import { api } from "../lib/api";
import { usePolling } from "../lib/useListNav";
import { getFollowedChain, stopBatchRequest, stopChainRequest } from "../lib/chains";
import { closeModal, openModal } from "../lib/modal";
import { showToast } from "../lib/toast";
import { theme } from "../lib/theme";
import { ModalFrame, confirmYN, useModalKeys } from "./Modal";

interface Item {
  kind: "chain" | "batch";
  id: string;
  label: string;
  detail: string;
}

function KillSwitchBody(props: { id: () => number }) {
  const [sel, setSel] = useState(0);
  const [busy, setBusy] = useState(false);

  const { data, error, refresh } = usePolling(
    async () => {
      const [ex, ap, ba] = await Promise.all([
        api.get<{ chains: any[] }>("/chains?status=executing"),
        api.get<{ chains: any[] }>("/chains?status=approved"),
        api.get<{ batches: any[] }>("/batches"),
      ]);
      const items: Item[] = [];
      const seen = new Set<string>();
      for (const c of [...ex.chains, ...ap.chains]) {
        if (seen.has(c.id)) continue;
        seen.add(c.id);
        items.push({
          kind: "chain",
          id: c.id,
          label: `chain ${c.id}`,
          detail: `${c.status} · hunt=${c.hunt_id || "—"}${c.id === getFollowedChain() ? " · seguita" : ""}`,
        });
      }
      for (const b of ba.batches || []) {
        const st = b.aggregate_status;
        if (st !== "executing" && st !== "approved") continue;
        items.push({ kind: "batch", id: b.id, label: `batch ${b.id}`, detail: `${st} · ${(b.chain_ids || []).length} catene` });
      }
      return items;
    },
    [],
    2500,
  );
  const items = data || [];
  const cur = Math.min(sel, Math.max(0, items.length - 1));

  useModalKeys(props.id, (key) => {
    if (key.name === "escape" || key.sequence === "q") {
      closeModal(props.id());
      return;
    }
    if (key.name === "down" || key.sequence === "j") setSel((i) => Math.min(items.length - 1, i + 1));
    else if (key.name === "up" || key.sequence === "k") setSel((i) => Math.max(0, i - 1));
    else if (key.sequence === "x" && items[cur] && !busy) {
      const it = items[cur];
      setBusy(true);
      void confirmYN(`Fermare ${it.label}?`, ["Alza il kill-switch: l'esecuzione si ferma al prossimo hop."], true)
        .then(async (ok) => {
          if (!ok) return;
          try {
            if (it.kind === "chain") await stopChainRequest(it.id);
            else await stopBatchRequest(it.id);
            refresh();
          } catch (e: any) {
            showToast("Errore nello stop: " + e.message, "error");
          }
        })
        .finally(() => setBusy(false));
    }
  });

  return (
    <ModalFrame title="Kill-switch — esecuzioni in corso" borderColor={theme.danger} width={84}>
      {error ? <text fg={theme.danger}>⚠ {error}</text> : null}
      {items.length === 0 ? (
        <text fg={theme.textMuted}>Nessuna catena o batch in esecuzione. (Il backend non ha uno stop globale: solo stop per catena/batch.)</text>
      ) : (
        items.map((it, i) => (
          <box key={it.kind + it.id} onMouseDown={() => setSel(i)} style={{ flexDirection: "row", backgroundColor: i === cur ? theme.bgInputFocused : undefined }}>
            <text fg={i === cur ? theme.accentText : theme.text}>{i === cur ? "❯ " : "  "}{it.label}</text>
            <text fg={theme.textDim}>  {it.detail}</text>
          </box>
        ))
      )}
      <text> </text>
      <text>
        <span fg={theme.danger}>x</span> <span fg={theme.textMuted}>ferma selezionato (conferma)</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>↑/↓</span> <span fg={theme.textMuted}>scegli</span><span fg={theme.subtle}> · </span>
        <span fg={theme.textDim}>Esc</span> <span fg={theme.textMuted}>chiudi</span>
      </text>
    </ModalFrame>
  );
}

export function openKillSwitch() {
  let id = 0;
  id = openModal(<KillSwitchBody id={() => id} />);
}
