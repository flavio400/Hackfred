import React, { useEffect, useReducer } from "react";
import { subscribeSwarm, swarmState, swarmTotals, lastEscalation, SWARM_ROLES } from "../lib/swarmStore";
import { fmtTime } from "../lib/format";
import { Panel, HintBar } from "../components/Panel";
import { EmptyState } from "../components/DataViews";
import { theme } from "../lib/theme";

export function SwarmTab(_props: { active: boolean }) {
  const [, force] = useReducer((n: number) => n + 1, 0);
  useEffect(() => subscribeSwarm(force), []);
  useEffect(() => {
    const id = setInterval(() => {
      if (swarmTotals().active > 0) force();
    }, 1000);
    return () => clearInterval(id);
  }, []);

  const totals = swarmTotals();
  const rejPct = totals.ended ? Math.round((totals.rejected / totals.ended) * 100) + "%" : "—";
  const now = Date.now() / 1000;

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      <Panel title="Sciame — pool di micro-giudici">
        <text>
          <span fg={theme.textDim}>task in volo:</span> <span fg={theme.accentText}>{totals.active}</span>
          {"   "}
          <span fg={theme.textDim}>escalation:</span> {totals.escalations}
          {"   "}
          <span fg={theme.textDim}>rigetti:</span> {rejPct}
          {"   "}
          <span fg={theme.textDim}>task conclusi:</span> {totals.ended}
        </text>
        {lastEscalation ? (
          <text fg={theme.violet}>
            ⇢ arbitraggio 20B su {lastEscalation.instance_id} da {SWARM_ROLES[lastEscalation.from_role] || lastEscalation.from_role}
            {lastEscalation.agreement != null ? ` (accordo ${Number(lastEscalation.agreement).toFixed(2)})` : ""} ·{" "}
            {fmtTime(lastEscalation.ts)}
          </text>
        ) : null}
      </Panel>
      <scrollbox style={{ flexGrow: 1 }}>
        <box style={{ flexDirection: "column", gap: 1 }}>
          {totals.ended === 0 && totals.active === 0 ? (
            <EmptyState label="nessuna attività dello sciame ancora: gli eventi micro_judge_* compaiono qui in tempo reale" />
          ) : null}
          {Object.keys(SWARM_ROLES).map((role) => {
            const st = swarmState[role];
            const act = Array.from(st.active.values());
            const label = act.length ? `${act.length} in volo` : st.started ? "inattiva" : "mai usata";
            return (
              <Panel key={role} title={SWARM_ROLES[role]}>
                <text>
                  <span fg={act.length ? theme.accentText : theme.textMuted}>{act.length ? "◉" : "○"}</span>{" "}
                  <span fg={theme.textDim}>{label}</span>
                  {st.escalations ? <span fg={theme.violet}> · {st.escalations} escalation</span> : null}
                  {st.errors ? <span fg={theme.danger}> · {st.errors} errori</span> : null}
                </text>
                {act.map((t) => (
                  <text key={t.instance_id} fg={theme.text}>
                    {"  "}▸ {t.instance_id} <span fg={theme.textDim}>{t.model}</span>{" "}
                    {Math.max(0, now - t.started_ts).toFixed(1)}s
                    {t.ensemble_n > 1 ? ` ×${t.ensemble_n}` : ""}
                  </text>
                ))}
                {st.history.slice(0, 4).map((h, i) => (
                  <text key={i} fg={h.ok ? theme.success : theme.dangerText}>
                    {"  "}
                    {h.ok ? "✓" : "✕"} {h.instance_id} {h.outcome || (h.ok ? "ok" : "rigetto")}
                    {h.escalated ? " [escalation]" : ""}
                    {h.elapsed != null ? ` ${Number(h.elapsed).toFixed(1)}s` : ""}
                  </text>
                ))}
              </Panel>
            );
          })}
        </box>
      </scrollbox>
      <HintBar hints={[["live", "aggiornamento in tempo reale via websocket"]]} />
    </box>
  );
}
