// Funzioni pure della libreria UI (nessuna dipendenza da OpenTUI: testabili con bun test).

// ---------- Breakpoint ----------
export type Breakpoint = "narrow" | "normal" | "wide";
/** stretto < 100 colonne, normale 100-139, largo >= 140 */
export function breakpoint(width: number): Breakpoint {
  return width < 100 ? "narrow" : width < 140 ? "normal" : "wide";
}

// ---------- Larghezza colonne ----------
export interface ColumnSpec {
  width?: number | "flex";
}

/**
 * Calcola le larghezze delle colonne su `avail` celle (spazio tra colonne = `gap`).
 * Le colonne con larghezza numerica sono fisse (ridotte se non c'è spazio),
 * le colonne "flex" (o senza width) si dividono il resto. Somma + gap <= avail.
 */
export function computeColumnWidths(cols: ColumnSpec[], avail: number, gap = 1): number[] {
  const n = cols.length;
  if (n === 0) return [];
  const usable = Math.max(n, Math.floor(avail) - gap * (n - 1));
  const isFlex = cols.map((c) => c.width === undefined || c.width === "flex");
  const flexCount = isFlex.filter(Boolean).length;
  const MIN_FLEX = 4;
  const widths = cols.map((c, i) => (isFlex[i] ? 0 : Math.max(1, Math.floor(c.width as number))));
  const fixedSum = widths.reduce((a, b) => a + b, 0);

  // spazio riservato alle colonne flex (almeno MIN_FLEX ciascuna)
  const budgetFixed = Math.max(n - flexCount, usable - MIN_FLEX * flexCount);
  if (fixedSum > budgetFixed) {
    const scale = budgetFixed / fixedSum;
    let acc = 0;
    widths.forEach((w, i) => {
      if (isFlex[i]) return;
      widths[i] = Math.max(1, Math.floor(w * scale));
      acc += widths[i];
    });
    // se per gli arrotondamenti si supera ancora il budget, toglie dalle più larghe
    while (acc > budgetFixed) {
      let k = -1;
      widths.forEach((w, i) => { if (!isFlex[i] && w > 1 && (k < 0 || w > widths[k])) k = i; });
      if (k < 0) break;
      widths[k]--; acc--;
    }
  }
  if (flexCount > 0) {
    const used = widths.reduce((a, b) => a + b, 0);
    const rest = Math.max(flexCount, usable - used);
    const share = Math.floor(rest / flexCount);
    let extra = rest - share * flexCount;
    widths.forEach((_, i) => {
      if (!isFlex[i]) return;
      widths[i] = Math.max(1, share + (extra > 0 ? 1 : 0));
      if (extra > 0) extra--;
    });
  }
  return widths;
}

/** Tronca con "…" e allinea (padding) a `width` celle. */
export function fitCell(text: string, width: number, align: "left" | "right" = "left"): string {
  const s = String(text ?? "").replace(/\s+/g, " ");
  const t = s.length > width ? (width <= 1 ? "…".slice(0, width) : s.slice(0, width - 1) + "…") : s;
  return align === "right" ? t.padStart(width) : t.padEnd(width);
}

// ---------- Severità ----------
export type Sev = "critical" | "high" | "medium" | "low" | "info";
export const SEV_ORDER: Sev[] = ["critical", "high", "medium", "low", "info"];
const SEV_LABEL: Record<Sev, string> = { critical: "Critica", high: "Alta", medium: "Media", low: "Bassa", info: "Info" };
export function normSev(s: string | undefined | null): Sev {
  const v = String(s ?? "").toLowerCase();
  return (SEV_ORDER as string[]).includes(v) ? (v as Sev) : "info";
}
export function sevLabel(s: string | undefined | null): string {
  return SEV_LABEL[normSev(s)];
}

// ---------- Grafici testuali ----------
const SPARK = "▁▂▃▄▅▆▇█";

/** Sparkline: se `width` è dato, usa gli ultimi `width` valori. Serie vuota = "". */
export function sparkline(values: number[], width?: number): string {
  let v = values.filter((x) => typeof x === "number" && isFinite(x));
  if (width !== undefined && width > 0 && v.length > width) v = v.slice(v.length - width);
  if (!v.length) return "";
  const min = Math.min(...v);
  const max = Math.max(...v);
  if (max === min) return (max === 0 ? SPARK[0] : SPARK[3]).repeat(v.length);
  return v.map((x) => SPARK[Math.min(7, Math.floor(((x - min) / (max - min)) * 8))]).join("");
}

/** Raggruppa timestamp (secondi) in `buckets` intervalli uguali tra start ed end. */
export function bucketize(timestamps: number[], buckets: number, start: number, end: number): number[] {
  const out = new Array(Math.max(1, buckets)).fill(0);
  const span = end - start;
  if (span <= 0) return out;
  for (const t of timestamps) {
    if (t < start || t > end) continue;
    out[Math.min(out.length - 1, Math.floor(((t - start) / span) * out.length))]++;
  }
  return out;
}

/** Gauge: celle piene/vuote e percentuale (0-100, limitata). */
export function gaugeParts(pct: number, width: number): { filled: number; empty: number; pct: number } {
  const p = Math.max(0, Math.min(100, isFinite(pct) ? pct : 0));
  const w = Math.max(1, Math.floor(width));
  const filled = Math.round((p / 100) * w);
  return { filled, empty: w - filled, pct: Math.round(p) };
}

/** Barra impilata: ripartisce `width` celle tra i segmenti (metodo del resto maggiore). */
export function stackedBarSegments<K extends string>(
  items: { key: K; value: number }[],
  width: number,
): { key: K; len: number }[] {
  const w = Math.max(0, Math.floor(width));
  const vals = items.map((it) => ({ key: it.key, value: Math.max(0, isFinite(it.value) ? it.value : 0) }));
  const total = vals.reduce((a, b) => a + b.value, 0);
  if (total <= 0 || w === 0) return vals.map((v) => ({ key: v.key, len: 0 }));
  const raw = vals.map((v) => (v.value / total) * w);
  const len = raw.map(Math.floor);
  // chi ha valore > 0 ma 0 celle ne riceve almeno 1 (se c'è spazio)
  const nonZero = vals.filter((v) => v.value > 0).length;
  if (w >= nonZero) vals.forEach((v, i) => { if (v.value > 0 && len[i] === 0) len[i] = 1; });
  let diff = w - len.reduce((a, b) => a + b, 0);
  const byRem = raw.map((r, i) => ({ i, rem: r - Math.floor(r) })).sort((a, b) => b.rem - a.rem);
  for (let k = 0; diff > 0 && byRem.length; k = (k + 1) % byRem.length) {
    if (vals[byRem[k].i].value > 0) { len[byRem[k].i]++; diff--; }
  }
  while (diff < 0) {
    let j = -1;
    len.forEach((l, i) => { if (l > 1 && (j < 0 || l > len[j])) j = i; });
    if (j < 0) break;
    len[j]--; diff++;
  }
  return vals.map((v, i) => ({ key: v.key, len: len[i] }));
}

// ---------- Spinner ----------
export const SPINNER_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
export function spinnerFrame(tick: number): string {
  return SPINNER_FRAMES[((tick % SPINNER_FRAMES.length) + SPINNER_FRAMES.length) % SPINNER_FRAMES.length];
}

// ---------- Larghezza toast ----------
/** min(60, 40% del terminale), con un minimo leggibile. */
export function toastWidth(termWidth: number): number {
  return Math.max(28, Math.min(60, Math.floor(termWidth * 0.4)));
}

// ---------- Ricerca fuzzy (command palette) ----------
/** Punteggio di una sottosequenza: -1 = nessun match; più alto = meglio. */
export function fuzzyScore(query: string, text: string): number {
  const q = query.toLowerCase().replace(/\s+/g, "");
  const t = text.toLowerCase();
  if (!q) return 0;
  let ti = 0;
  let prev = -2;
  let score = 0;
  for (const ch of q) {
    const i = t.indexOf(ch, ti);
    if (i < 0) return -1;
    score += 1;
    if (i === prev + 1) score += 3; // caratteri consecutivi
    if (i === 0 || " -_/·:".includes(t[i - 1])) score += 2; // inizio parola
    prev = i;
    ti = i + 1;
  }
  return score - t.length / 100;
}

/** Filtra e ordina per punteggio (stabile); query vuota = ordine originale. */
export function fuzzyFilter<T>(items: T[], query: string, text: (it: T) => string): T[] {
  if (!query.trim()) return items;
  return items
    .map((it, i) => ({ it, i, s: fuzzyScore(query, text(it)) }))
    .filter((x) => x.s >= 0)
    .sort((a, b) => b.s - a.s || a.i - b.i)
    .map((x) => x.it);
}

// ---------- Pipeline chain ----------
export type HopState = "done" | "fail" | "current" | "todo";

/**
 * Stato di ogni nodo della catena. Il nodo 0 è la radice (sempre "done");
 * il nodo i prende l'esito dell'hop i-1. Primo hop senza esito = "current" se in corso.
 */
export function hopStates(nodeCount: number, outcomes: string[], running: boolean): HopState[] {
  const out: HopState[] = [];
  let currentAssigned = false;
  for (let i = 0; i < Math.max(0, nodeCount); i++) {
    if (i === 0) {
      out.push("done");
      continue;
    }
    const o = outcomes[i - 1];
    if (o === undefined) {
      if (running && !currentAssigned) {
        out.push("current");
        currentAssigned = true;
      } else out.push("todo");
      continue;
    }
    const u = String(o).toUpperCase();
    out.push(u === "FAILURE" || u === "ERROR" || u === "REROUTED" ? "fail" : "done");
  }
  return out;
}

// ---------- Contatori globali ----------
export interface ApprovalCounts {
  opsPending: number;
  matrixPending: number;
  batchPending: number;
  chainsProposed: number;
  pipelinePending: number;
}
/** Tutto ciò che attende un umano. */
export function approvalsTotal(c: ApprovalCounts): number {
  return (c.opsPending || 0) + (c.matrixPending || 0) + (c.batchPending || 0) + (c.chainsProposed || 0) + (c.pipelinePending || 0);
}
