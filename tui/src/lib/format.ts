
export function fmtTime(ts: number | null | undefined): string {
  if (typeof ts !== "number" || !isFinite(ts)) return "-";
  return new Date(ts * 1000).toLocaleString();
}

export function fmtTimeShort(ts: number | null | undefined): string {
  if (typeof ts !== "number" || !isFinite(ts)) return "--:--:--";
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

// Tempo relativo breve: "3s", "12m", "2h", "ieri", "4g". ts in secondi (o ms se > 1e12).
export function relTime(ts: number | null | undefined, nowMs: number = Date.now()): string {
  if (typeof ts !== "number" || !isFinite(ts)) return "-";
  const ms = ts > 1e11 ? ts : ts * 1000; // > 1e11 = già in millisecondi
  const s = Math.max(0, Math.floor((nowMs - ms) / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h`;
  const d = Math.floor(h / 24);
  return d === 1 ? "ieri" : `${d}g`;
}

// Tronca a max colonne con "…".
export function clip(s: string, max: number): string {
  const str = String(s ?? "");
  if (max <= 0) return "";
  if (str.length <= max) return str;
  if (max === 1) return "…";
  return str.slice(0, max - 1) + "…";
}

const STATUS_IT: Record<string, string> = {
  running: "in corso",
  pending: "in attesa",
  done: "concluso",
  error: "errore",
  dead_end: "vicolo cieco",
  approved: "approvato",
  denied: "negato",
  cancelled: "annullato",
  paused: "in pausa",
  proposed: "proposta",
  confirmed: "confermato",
  executing: "in esecuzione",
};

// Traduce gli stati del backend in italiano; stato sconosciuto = stringa originale.
export function statusLabelIt(status: string | undefined | null): string {
  if (status === undefined || status === null || status === "") return "?";
  return STATUS_IT[String(status).toLowerCase()] ?? String(status);
}
