import React, { useEffect, useState } from "react";
import { useKeyboard } from "@opentui/react";
import { theme } from "../lib/theme";
import { getState, setState } from "../lib/state";
import { HintBar, Panel } from "../components/Panel";
import { ListRow } from "../components/DataViews";
import { TextEditor } from "../components/TextEditor";
import {
  SCAN_CATEGORY_LABEL,
  SCAN_TOOLS,
  buildParams,
  defaultValues,
  findScanTool,
  scanToolMatchesFilter,
  type FieldValues,
  type ScanField,
} from "../lib/manualTools";
import { clearManualRun, startManualRun, stopManualRun, useManualRun } from "../lib/manualRun";


const TOOL_ROWS = 12; // righe visibili della lista tool (finestra manuale)
const OUT_ROWS = 12; // righe visibili dell'output (finestra manuale)
const OUT_MAX_LINES = 5000; // oltre, l'output viene troncato a video

const savedValues: Record<string, FieldValues> = {};
const savedAdvanced: Record<string, string> = {};

export function ManualScanTab(props: { active: boolean }) {
  const run = useManualRun();
  const [, tick] = useState(0);
  const [filter, setFilter] = useState("");
  const [selKey, setSelKey] = useState<string>(() => findScanTool(getState<string>("manualScan.tool", ""))?.key ?? SCAN_TOOLS[0].key);
  const [slot, setSlot] = useState<string>("tools");
  const [formError, setFormError] = useState<string | null>(null);
  const [outTop, setOutTop] = useState(0);

  const visible = SCAN_TOOLS.filter((t) => scanToolMatchesFilter(t, filter));
  const tool = visible.find((t) => t.key === selKey) ?? visible[0];
  const toolIndex = tool ? visible.indexOf(tool) : -1;

  useEffect(() => {
    if (tool) setState("manualScan.tool", tool.key);
  }, [tool?.key]);

  const vals: FieldValues = tool ? (savedValues[tool.key] ??= defaultValues(tool)) : {};
  const advanced = tool ? savedAdvanced[tool.key] ?? "" : "";
  const setVal = (name: string, v: string | boolean) => {
    if (!tool) return;
    savedValues[tool.key] = { ...vals, [name]: v };
    setFormError(null);
    tick((n) => n + 1);
  };
  const setAdvanced = (v: string) => {
    if (!tool) return;
    savedAdvanced[tool.key] = v;
    setFormError(null);
    tick((n) => n + 1);
  };

  const slots = ["filter", "tools", ...(tool ? tool.fields.map((f) => "f:" + f.name) : []), "adv", "run", "out"];
  const curSlot = slots.includes(slot) ? slot : "tools";
  const isFocused = (s: string) => props.active && curSlot === s;

  const outLines = run.output ? run.output.split("\n") : [];
  const outTruncated = outLines.length > OUT_MAX_LINES;
  const outShown = outTruncated ? outLines.slice(0, OUT_MAX_LINES) : outLines;
  const outMaxTop = Math.max(0, outShown.length - OUT_ROWS);
  const outStart = Math.min(outTop, outMaxTop);
  useEffect(() => setOutTop(0), [run.runId, run.phase === "finished"]);

  const launch = async () => {
    if (!tool) return;
    const r = buildParams(tool, vals, advanced);
    if (!r.ok) {
      setFormError(r.error);
      return;
    }
    setFormError(null);
    await startManualRun(tool.key, r.params);
  };

  const selectTool = (i: number) => {
    const t = visible[Math.max(0, Math.min(visible.length - 1, i))];
    if (t) setSelKey(t.key);
  };

  const cycleOption = (f: ScanField, dir: number) => {
    const opts = f.options || [];
    if (!opts.length) return;
    const cur = Math.max(0, opts.indexOf(String(vals[f.name])));
    setVal(f.name, opts[(cur + dir + opts.length) % opts.length]);
  };

  useKeyboard((key) => {
    if (!props.active) return;
    if (key.ctrl && key.name === "r") {
      void launch();
      return;
    }
    if (key.ctrl && key.name === "x") {
      void stopManualRun();
      return;
    }
    if (key.ctrl && key.name === "l") {
      clearManualRun();
      return;
    }
    if (key.name === "tab") {
      const i = slots.indexOf(curSlot);
      setSlot(slots[(i + (key.shift ? -1 : 1) + slots.length) % slots.length]);
      return;
    }
    if (curSlot === "tools") {
      if (key.name === "down" || key.sequence === "j") selectTool(toolIndex + 1);
      else if (key.name === "up" || key.sequence === "k") selectTool(toolIndex - 1);
      else if (key.name === "home") selectTool(0);
      else if (key.name === "end") selectTool(visible.length - 1);
      else if (key.name === "return" && tool) setSlot(slots[2]);
    } else if (curSlot.startsWith("f:") && tool) {
      const f = tool.fields.find((x) => "f:" + x.name === curSlot);
      if (!f) return;
      if (f.type === "checkbox") {
        if (key.name === "space" || key.sequence === " " || key.name === "return") setVal(f.name, !vals[f.name]);
      } else if (f.type === "select" || f.type === "flagselect") {
        if (key.name === "right" || key.name === "down" || key.name === "space" || key.sequence === " ") cycleOption(f, 1);
        else if (key.name === "left" || key.name === "up") cycleOption(f, -1);
        else if (key.name === "return") void launch();
      }
    } else if (curSlot === "run") {
      if (key.name === "return") void launch();
    } else if (curSlot === "out") {
      if (key.name === "down" || key.sequence === "j") setOutTop(Math.min(outMaxTop, outStart + 1));
      else if (key.name === "up" || key.sequence === "k") setOutTop(Math.max(0, outStart - 1));
      else if (key.name === "pagedown") setOutTop(Math.min(outMaxTop, outStart + OUT_ROWS));
      else if (key.name === "pageup") setOutTop(Math.max(0, outStart - OUT_ROWS));
      else if (key.name === "home") setOutTop(0);
      else if (key.name === "end") setOutTop(outMaxTop);
    }
  });

  const winStart = Math.max(0, Math.min(toolIndex - Math.floor(TOOL_ROWS / 2), visible.length - TOOL_ROWS));
  const winTools = visible.slice(winStart, winStart + TOOL_ROWS);

  const renderField = (f: ScanField) => {
    const id = "f:" + f.name;
    const foc = isFocused(id);
    const label = (f.required ? "* " : "  ") + f.label;
    const labelEl = (
      <box style={{ width: 36 }}>
        <text fg={foc ? theme.accentText : theme.label}>{(foc ? "❯ " : "  ") + label.slice(0, 33)}</text>
      </box>
    );
    let control: React.ReactNode;
    let height = 1;
    if (f.type === "checkbox") {
      const on = !!vals[f.name];
      control = <text fg={foc ? theme.accentText : on ? theme.success : theme.textDim}>{on ? "[x] sì" : "[ ] no"}{foc ? "   (Spazio)" : ""}</text>;
    } else if (f.type === "select" || f.type === "flagselect") {
      control = (
        <text>
          {(f.options || []).map((o, i) => (
            <span key={o} fg={o === vals[f.name] ? theme.accentText : theme.textMuted}>
              {(i ? "  " : "") + (o === vals[f.name] ? "[" + o + "]" : " " + o + " ")}
            </span>
          ))}
          {foc ? <span fg={theme.textMuted}>   (←/→)</span> : null}
        </text>
      );
    } else if (f.type === "textarea") {
      height = 3;
      control = <TextEditor value={String(vals[f.name] ?? "")} onChange={(v) => setVal(f.name, v)} focused={foc} height={3} tabInserts={false} />;
    } else {
      control = (
        <input
          placeholder={f.placeholder || ""}
          value={String(vals[f.name] ?? "")}
          onInput={(v: string) => setVal(f.name, v)}
          onSubmit={() => void launch()}
          focused={foc}
          textColor={theme.text}
        />
      );
    }
    return (
      <box key={id} onMouseDown={() => setSlot(id)} style={{ flexDirection: "row", height }}>
        {labelEl}
        <box style={{ flexGrow: 1 }}>{control}</box>
      </box>
    );
  };

  const busy = run.phase === "starting" || run.phase === "running";
  const fbColor = formError ? theme.danger : run.feedbackKind === "err" ? theme.danger : run.feedbackKind === "ok" ? theme.success : theme.textDim;
  const fbText = formError ?? run.feedback;

  return (
    <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
      <box style={{ flexDirection: "row", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
        <box style={{ flexDirection: "column", width: 36 }}>
          <Panel title={`Tool (${visible.length}/${SCAN_TOOLS.length})`} flexGrow={1}>
            <box onMouseDown={() => setSlot("filter")} style={{ flexDirection: "column" }}>
              <text fg={isFocused("filter") ? theme.accentText : theme.textDim}>filtro:</text>
              <input
                placeholder="nome o descrizione…"
                value={filter}
                onInput={(v: string) => setFilter(v)}
                onSubmit={() => setSlot("tools")}
                focused={isFocused("filter")}
                textColor={theme.text}
              />
            </box>
            {visible.length === 0 ? <text fg={theme.textMuted}>Nessun tool corrisponde al filtro</text> : null}
            {winStart > 0 ? <text fg={theme.textMuted}>  ↑ {winStart} sopra</text> : null}
            {winTools.map((t, i) => (
              <ListRow key={t.key} selected={winStart + i === toolIndex} onClick={() => { setSelKey(t.key); setSlot("tools"); }}>
                <text>
                  <span fg={t.category === "offensive" ? theme.categoryOffensive : theme.categoryRecon}>{t.category === "offensive" ? "⚔" : "◎"}</span>{" "}
                  <span fg={winStart + i === toolIndex && curSlot === "tools" ? theme.accentText : theme.text}>{t.label}</span>
                </text>
              </ListRow>
            ))}
            {winStart + TOOL_ROWS < visible.length ? <text fg={theme.textMuted}>  ↓ {visible.length - winStart - TOOL_ROWS} sotto</text> : null}
          </Panel>
        </box>

        <box style={{ flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, minHeight: 0, gap: 1 }}>
          {tool ? (
            <Panel title={`Parametri · ${tool.label}`}>
              <text fg={theme.textDim}>
                [{SCAN_CATEGORY_LABEL[tool.category]}] {tool.desc}
              </text>
              <text> </text>
              {tool.fields.map(renderField)}
              <text> </text>
              <box onMouseDown={() => setSlot("adv")} style={{ flexDirection: "column" }}>
                <text fg={isFocused("adv") ? theme.accentText : theme.textDim}>
                  {(isFocused("adv") ? "❯ " : "  ") + "Parametri avanzati (JSON, opzionale) — oggetto fuso nei parametri sopra"}
                </text>
                <TextEditor value={advanced} onChange={setAdvanced} focused={isFocused("adv")} height={3} tabInserts={false} />
              </box>
              <box onMouseDown={() => { setSlot("run"); void launch(); }} style={{ marginTop: 1 }}>
                <text fg={isFocused("run") ? theme.accentText : busy ? theme.warning : theme.success}>
                  {(isFocused("run") ? "❯ " : "  ") + (busy ? "[ scan in corso… ]" : "[ Lancia scan ]  (Invio / Ctrl+R)")}
                </text>
              </box>
            </Panel>
          ) : (
            <Panel title="Parametri">
              <text fg={theme.textMuted}>Nessun tool selezionato.</text>
            </Panel>
          )}

          <text fg={fbColor}>{fbText ? (formError || run.feedbackKind === "err" ? "⚠ " : "") + fbText : " "}</text>

          <Panel title={`Output${run.tool ? " · " + run.tool : ""}${isFocused("out") ? " ◀" : ""}`} flexGrow={1}>
            {run.output === null ? (
              <text fg={theme.textMuted}>{busy ? "in attesa del risultato…" : "nessun output"}</text>
            ) : (
              <box style={{ flexDirection: "column" }}>
                <text fg={theme.textMuted}>
                  righe {outStart + 1}–{Math.min(outShown.length, outStart + OUT_ROWS)} / {outLines.length}
                  {outTruncated ? ` (mostrate le prime ${OUT_MAX_LINES})` : ""}
                </text>
                {outShown.slice(outStart, outStart + OUT_ROWS).map((l, i) => (
                  <text key={outStart + i} fg={theme.text}>
                    {l || " "}
                  </text>
                ))}
              </box>
            )}
          </Panel>
        </box>
      </box>
      <HintBar
        hints={[
          ["Tab/⇧Tab", "campo"],
          ["↑/↓", "tool · output"],
          ["Spazio", "checkbox/select"],
          ["^R", "lancia"],
          ["^X", "ferma"],
          ["^L", "pulisci"],
        ]}
      />
    </box>
  );
}
