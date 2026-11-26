import React, { useEffect, useState } from "react";
import { useKeyboard } from "@opentui/react";
import { api, apiErrorText } from "../lib/api";
import { openTextViewer } from "../components/TextViewerModal";
import { useListNav } from "../lib/useListNav";
import { Panel, HintBar, StatusLine } from "../components/Panel";
import { ListRow, EmptyState, FieldList } from "../components/DataViews";
import { Markdown } from "../components/Markdown";
import { theme } from "../lib/theme";

interface Technique {
  id: string;
  capability_type?: string;
  name?: string;
  [k: string]: any;
}

export function TechniquesTab(props: { active: boolean }) {
  const [techniques, setTechniques] = useState<Technique[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [detail, setDetail] = useState<{ technique: any; yaml_source: string; stats: any } | null>(null);
  const [healthSummary, setHealthSummary] = useState<string>("");
  const [sourcePath, setSourcePath] = useState<string>("");
  const [pathInput, setPathInput] = useState<string>("");
  const [pathInfo, setPathInfo] = useState<string>("");

  useEffect(() => {
    api
      .get<{ techniques: Technique[] }>("/techniques")
      .then((d) => setTechniques(d.techniques || []))
      .catch((e) => setError(e.message));
    api
      .get<any>("/techniques/health")
      .then((d) => {
        const s = d?.summary || {};
        setHealthSummary(`lib:${s.total ?? "?"} untested:${s.untested ?? "?"} tested:${s.tested ?? 0} quar:${s.quarantined ?? 0}`);
      })
      .catch(() => {});
    api
      .get<any>("/techniques/path")
      .then((d) => {
        setSourcePath(d?.path || "");
        setPathInput(d?.path || "");
        const r = d?.report || {};
        setPathInfo(`caricate:${r.loaded_count ?? "?"} scartate:${r.discarded_count ?? "?"} issue:${(r.issues || []).length}`);
      })
      .catch(() => {});
  }, []);

  const reloadTechniques = () => {
    setError(null);
    api
      .post<any>("/techniques/path", { path: pathInput })
      .then((d) => {
        setSourcePath(d?.path || pathInput);
        const r = d?.report || {};
        setPathInfo(`caricate:${r.loaded_count ?? "?"} scartate:${r.discarded_count ?? "?"} issue:${(r.issues || []).length}`);
        return api.get<{ techniques: Technique[] }>("/techniques");
      })
      .then((d) => setTechniques(d?.techniques || []))
      .catch((e) => setError("Path: " + (e?.message || String(e))));
  };

  const { index, setIndex, selected } = useListNav(techniques, props.active);

  const [auditing, setAuditing] = useState(false);
  const [healthLoading, setHealthLoading] = useState(false);
  useKeyboard((key) => {
    if (!props.active || auditing || healthLoading) return;
    if (key.sequence === "a") {
      setAuditing(true);
      setError(null);
      api
        .get("/techniques/coverage-audit")
        .then((d) => openTextViewer("Technique coverage audit", JSON.stringify(d, null, 2)))
        .catch((e) => setError("Audit: " + apiErrorText(e)))
        .finally(() => setAuditing(false));
    } else if (key.sequence === "h") {
      setHealthLoading(true);
      setError(null);
      api
        .get("/techniques/health")
        .then((d) => openTextViewer("Technique health", JSON.stringify(d, null, 2)))
        .catch((e) => setError("Health: " + apiErrorText(e)))
        .finally(() => setHealthLoading(false));
    }
  });

  useEffect(() => {
    if (!selected) return;
    api
      .get(`/techniques/${encodeURIComponent(selected.id)}`)
      .then(setDetail)
      .catch((e) => setError(e.message));
  }, [selected?.id]);

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      <Panel title={`Sorgente tecniche  —  ${sourcePath || "(default)"}  —  ${pathInfo}`} height={4}>
        <text fg={theme.textDim}>path file YAML (Invio per caricare):</text>
        <input placeholder="/percorso/techniques.yaml" value={pathInput} onInput={setPathInput} onSubmit={reloadTechniques} focused={props.active} textColor={theme.text} />
      </Panel>
      <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
        <Panel title={`Tecniche (${techniques.length})${healthSummary ? "  |  " + healthSummary : ""}  — 'a' audit, 'h' health`} flexGrow={1}>
          {techniques.length === 0 ? (
            <EmptyState label="libreria vuota" />
          ) : (
            <scrollbox style={{ flexGrow: 1 }}>
              <box style={{ flexDirection: "column" }}>
                {techniques.map((t, i) => (
                  <ListRow key={t.id} selected={i === index} onClick={() => setIndex(i)}>
                    <text>
                      <span fg={theme.code}>{t.capability_type || ""}</span>{" "}
                      <span fg={theme.text}>{t.id}</span>
                    </text>
                  </ListRow>
                ))}
              </box>
            </scrollbox>
          )}
        </Panel>
        <Panel title="Dettaglio tecnica" flexGrow={2}>
          <scrollbox style={{ flexGrow: 1 }}>
            {detail ? (
              <box style={{ flexDirection: "column" }}>
                <FieldList obj={detail.stats} />
                <text fg={theme.textDim}>── yaml</text>
                <Markdown text={"```yaml\n" + (detail.yaml_source || "") + "\n```"} />
              </box>
            ) : (
              <EmptyState label="seleziona una tecnica" />
            )}
          </scrollbox>
        </Panel>
      </box>
      <StatusLine error={error} loading={auditing || healthLoading} />
      <HintBar hints={[["↑/↓", "naviga"], ["a", "coverage audit"], ["h", "health"]]} />
    </box>
  );
}
