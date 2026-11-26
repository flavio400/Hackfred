import React, { useEffect, useRef, useState } from "react";
import { useKeyboard, useTerminalDimensions } from "@opentui/react";
import { api, apiErrorText } from "../lib/api";
import { useListNav } from "../lib/useListNav";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { ListRow, EmptyState } from "../components/DataViews";
import { TextEditor } from "../components/TextEditor";
import { theme } from "../lib/theme";

interface PipelineSummary {
  name: string;
  description?: string;
  version?: number;
  trigger?: string;
  tags?: string[];
  steps?: number;
  path?: string;
  error?: string;
}

interface RunSummary {
  run_id: string;
  pipeline: string;
  status: string;
  started_at?: number;
  finished_at?: number;
  dry_run?: boolean;
  steps_total?: number;
  steps_done?: number;
  steps_error?: number;
  steps_skipped?: number;
  error?: string | null;
}

interface PendingApproval {
  run_id: string;
  step_id: string;
  description: string;
  created_at?: number;
}

function statusColor(status: string): string {
  if (status === "done") return theme.success;
  if (status === "error") return theme.danger;
  if (status === "cancelled") return theme.warning;
  if (status === "running" || status === "pending") return theme.accentText;
  return theme.textDim;
}

export function PipelinesTab(props: { active: boolean }) {
  const [pipelines, setPipelines] = useState<PipelineSummary[]>([]);
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [approvals, setApprovals] = useState<PendingApproval[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [yamlText, setYamlText] = useState<string>("");
  const [target, setTarget] = useState<string>("");
  const [running, setRunning] = useState(false);
  const [focus, setFocus] = useState<"list" | "yaml" | "target">("list");
  const { width: termWidth, height: termHeight } = useTerminalDimensions();
  const rootRef = useRef<any>(null);
  const [measuredWidth, setMeasuredWidth] = useState(0);
  const [measuredHeight, setMeasuredHeight] = useState(0);
  const measureSize = () => {
    const w = rootRef.current?.width;
    const h = rootRef.current?.height;
    if (typeof w === "number" && w > 0) setMeasuredWidth((p) => (p === w ? p : w));
    if (typeof h === "number" && h > 0) setMeasuredHeight((p) => (p === h ? p : h));
  };
  useEffect(() => { measureSize(); }, []);
  const availWidth = measuredWidth > 0 ? measuredWidth : Math.max(40, termWidth);
  const availHeight = measuredHeight > 0 ? measuredHeight : Math.max(20, termHeight);
  const sidebarWidth = Math.max(22, Math.min(30, Math.floor(availWidth * 0.2)));
  const editorHeight = Math.max(5, availHeight - 23);

  const refresh = () => {
    setError(null);
    api
      .get<{ pipelines: PipelineSummary[] }>("/pipelines")
      .then((d) => setPipelines(d.pipelines || []))
      .catch((e) => setError(apiErrorText(e)));
  };

  const refreshRuns = () => {
    api
      .get<{ runs?: RunSummary[] }>("/pipeline-runs?limit=12")
      .then((d) => setRuns(d.runs || []))
      .catch(() => undefined);
    api
      .get<{ approvals?: PendingApproval[] }>("/pipeline-approvals")
      .then((d) => setApprovals(d.approvals || []))
      .catch(() => undefined);
  };

  useEffect(() => {
    if (!props.active) return;
    refresh();
    refreshRuns();
    const id = setInterval(refreshRuns, 3000);
    return () => clearInterval(id);
  }, [props.active]);

  const { index, setIndex, selected } = useListNav(pipelines, props.active && focus === "list");

  useEffect(() => {
    if (!selected) return;
    api
      .get<any>(`/pipelines/${encodeURIComponent(selected.name)}/raw`)
      .then((d) => setYamlText(d?.text || ""))
      .catch((e) => setError(apiErrorText(e)));
  }, [selected?.name]);

  const save = () => {
    setError(null);
    api
      .post<any>("/pipelines", { yaml_text: yamlText })
      .then((d) => {
        setInfo(`Salvata: ${d.name} (${d.path})`);
        refresh();
      })
      .catch((e) => setError("Salvataggio: " + apiErrorText(e)));
  };

  const run = () => {
    if (!selected) return;
    setRunning(true);
    setError(null);
    api
      .post<any>("/pipelines/run", { name: selected.name, target: target || undefined, dry_run: false })
      .then((d) => {
        setInfo(`Avviata: ${selected.name} (run ${d?.run_id || "?"})`);
        refreshRuns();
      })
      .catch((e) => setError("Esecuzione: " + apiErrorText(e)))
      .finally(() => setRunning(false));
  };

  const runDry = () => {
    if (!selected) return;
    setRunning(true);
    setError(null);
    api
      .post<any>("/pipelines/run", { name: selected.name, target: target || undefined, dry_run: true, wait: true })
      .then((d) => {
        const n = Object.keys(d?.step_status || {}).length;
        setInfo(`Dry-run: ${selected.name} — ${n} step pianificati`);
        refreshRuns();
      })
      .catch((e) => setError("Dry-run: " + apiErrorText(e)))
      .finally(() => setRunning(false));
  };

  const cancelRun = () => {
    const activeRun = runs.find((r) => r.status === "running" || r.status === "pending");
    if (!activeRun) {
      setInfo("Nessuna run attiva da annullare.");
      return;
    }
    api
      .post<any>(`/pipeline-runs/${encodeURIComponent(activeRun.run_id)}/cancel`)
      .then(() => {
        setInfo(`Annullamento richiesto per ${activeRun.pipeline} (${activeRun.run_id})`);
        refreshRuns();
      })
      .catch((e) => setError("Annullamento: " + apiErrorText(e)));
  };

  const decideApproval = (approve: boolean) => {
    const first = approvals[0];
    if (!first) {
      setInfo("Nessuna approvazione pipeline in attesa.");
      return;
    }
    const verb = approve ? "approve" : "deny";
    api
      .post<any>(`/pipeline-approvals/${encodeURIComponent(first.run_id)}/${encodeURIComponent(first.step_id)}/${verb}`)
      .then(() => {
        setInfo(`${approve ? "Approvato" : "Negato"}: ${first.step_id}`);
        refreshRuns();
      })
      .catch((e) => setError("Approvazione: " + apiErrorText(e)));
  };

  useKeyboard((key) => {
    if (!props.active) return;
    if (key.name === "tab") {
      setFocus((f) => (f === "list" ? "yaml" : f === "yaml" ? "target" : "list"));
      return;
    }
    if (key.name === "escape") {
      setFocus("list");
      return;
    }
    if (key.ctrl && key.name === "s") {
      save();
      return;
    }
    if (key.ctrl && key.name === "n") {
      setYamlText(
        "name: \"nuova-pipeline\"\ndescription: \"\"\ntrigger: on_demand\nsteps:\n  - id: notify_start\n    type: notify\n    message: \"Inizio su {target_host}\"\n"
      );
      setFocus("yaml");
      setInfo("Nuova pipeline: modifica il YAML e premi Ctrl+S per salvare.");
      return;
    }
    // Le scorciatoie "singolo tasto" valgono solo con la lista a fuoco:
    // altrimenti "d"/"x"/"r"/"a"/"N" finirebbero nel target o nell'editor.
    if (focus !== "list") return;
    if (key.sequence === "d" && selected && !running) {
      runDry();
      return;
    }
    if ((key.name === "return" || key.name === "enter") && selected && !running) {
      run();
      return;
    }
    if (key.sequence === "r") {
      refresh();
      refreshRuns();
      return;
    }
    if (key.sequence === "a") {
      decideApproval(true);
      return;
    }
    if (key.sequence === "N") {
      decideApproval(false);
      return;
    }
    if (key.sequence === "c") {
      cancelRun();
      return;
    }
    if (key.sequence === "x" && selected) {
      api
        .delete(`/pipelines/${encodeURIComponent(selected.name)}`)
        .then(() => {
          setInfo(`Eliminata: ${selected.name}`);
          refresh();
        })
        .catch((e) => setError(apiErrorText(e)));
    }
  });

  const visibleRuns = runs.slice(0, 3);
  const visibleApprovals = approvals.slice(0, 2);

  return (
    <box ref={rootRef} onSizeChange={measureSize} style={{ flexDirection: "column", flexGrow: 1, gap: 1, overflow: "hidden" }}>
      <box style={{ paddingLeft: 1, overflow: "hidden" }}>
        <text fg={theme.accentText} wrapMode="word" maxWidth="100%">Pipeline — crea, esegui e approva pipeline YAML</text>
      </box>
      <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
        <Panel title={`Pipeline (${pipelines.length})`} width={sidebarWidth}>
          {pipelines.length === 0 ? (
            <EmptyState label="nessuna pipeline" />
          ) : (
            <scrollbox style={{ flexGrow: 1 }}>
              <box style={{ flexDirection: "column" }}>
                {pipelines.map((p, i) => (
                  <ListRow key={p.name} selected={i === index} onClick={() => setIndex(i)}>
                    <text wrapMode="none" truncate>
                      <span fg={theme.code}>{p.name}</span>{" "}
                      <span fg={theme.textDim}>[{p.trigger || "on_demand"} · {p.steps ?? 0} step]</span>
                      {p.error ? <span fg={theme.danger}> !</span> : null}
                    </text>
                  </ListRow>
                ))}
              </box>
            </scrollbox>
          )}
        </Panel>
        <Panel title="Editor YAML" flexGrow={1}>
          <TextEditor value={yamlText} onChange={setYamlText} focused={props.active && focus === "yaml"} height={editorHeight} tabInserts={false} />
        </Panel>
      </box>
      <Panel title={`Target${focus === "target" ? " ◀" : ""}`} height={4}>
        <text fg={theme.textDim}>target (host o URL):</text>
        <input placeholder="https://target.example.com" value={target} onInput={setTarget} onSubmit={run} focused={props.active && focus === "target"} textColor={theme.text} />
      </Panel>
      <Panel title={`Run & approvazioni${approvals.length ? ` — ${approvals.length} in attesa` : ""}`} height={8}>
        <box style={{ flexDirection: "column" }}>
          {visibleApprovals.length > 0 ? (
            visibleApprovals.map((a) => (
              <text key={`${a.run_id}:${a.step_id}`} wrapMode="none" truncate>
                <span fg={theme.warning}>[approva]</span>{" "}
                <span fg={theme.text}>{a.description}</span>{" "}
                <span fg={theme.textDim}>({a.run_id}/{a.step_id})</span>
              </text>
            ))
          ) : (
            <text fg={theme.textDim}>Nessuna approvazione in attesa (a = approva, N = nega).</text>
          )}
          {visibleRuns.length > 0 ? (
            visibleRuns.map((r) => (
              <text key={r.run_id} wrapMode="none" truncate>
                <span fg={statusColor(r.status)}>{r.status.padEnd(9)}</span>{" "}
                <span fg={theme.code}>{r.pipeline}</span>{" "}
                <span fg={theme.textDim}>
                  {r.steps_done ?? 0}/{r.steps_total ?? 0} done
                  {r.steps_error ? ` · ${r.steps_error} err` : ""}
                  {r.dry_run ? " · dry" : ""} · {r.run_id}
                </span>
              </text>
            ))
          ) : (
            <text fg={theme.textDim}>Nessuna run recente.</text>
          )}
        </box>
      </Panel>
      <StatusLine error={error} info={info || (running ? "esecuzione in corso..." : null)} />
      <HintBar
        hints={[
          ["Tab", "lista ↔ editor ↔ target"],
          ["Esc", "torna alla lista"],
          ["r", "aggiorna"],
          ["Ctrl+S", "salva YAML"],
          ["Ctrl+N", "nuova pipeline"],
          ["Invio", "esegui"],
          ["d", "dry-run"],
          ["a / N", "approva / nega"],
          ["c", "annulla run"],
          ["x", "elimina"],
        ]}
      />
    </box>
  );
}
