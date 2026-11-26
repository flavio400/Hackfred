// Tema: token semantici + vecchie chiavi mantenute come alias (non rompere gli import).
// Tema scelto UNA volta all'avvio con HACKFRED_THEME = dark | light | contrast.

export type ThemeName = "dark" | "light" | "contrast";

interface Palette {
  bg0: string; bg1: string; bg2: string; bg3: string; scrim: string;
  line: string; accent: string; accentText: string;
  critical: string; high: string; medium: string; low: string; info: string;
  textBright: string; text: string; textDim: string; textMuted: string; subtle: string;
  white: string; gray: string; grayDeep: string;
  success: string; warning: string; danger: string; dangerText: string;
  code: string; violet: string; offensive: string; recon: string;
  title: string; label: string; link: string; id: string; num: string;
  areaMission: string; areaFindings: string; areaArsenal: string; areaAssets: string;
  codeBg: string; codeComment: string; codeString: string; codeNumber: string; codeKeyword: string; codeFunction: string;
}

// Palette "brace e ghiaccio": arancione (marchio, titoli, selezione) · rosso corallo (pericolo, offensivo)
// · blu (link, dati, strumenti) · ambra (attenzione), più neutri. Il verde resta SOLO per "ok/live".
const PALETTES: Record<ThemeName, Palette> = {
  dark: {
    bg0: "#07080b", bg1: "#0b0d11", bg2: "#12151b", bg3: "#1a1e26", scrim: "#000000",
    line: "#1e222a", accent: "#ff9a3c", accentText: "#ffb870",
    critical: "#ff5a52", high: "#ff8a1c", medium: "#ffc857", low: "#6ea8ff", info: "#8b93a1",
    textBright: "#ffffff", text: "#e6e8ec", textDim: "#aab0bc", textMuted: "#757c8a", subtle: "#4a505c",
    white: "#f5f5f5", gray: "#a3a8b4", grayDeep: "#6f7480",
    success: "#7ad9a0", warning: "#ffc857", danger: "#ff6b6b", dangerText: "#ff9a94",
    code: "#8fbaff", violet: "#a9b8d8", offensive: "#ff6f59", recon: "#8fbaff",
    title: "#ff9a3c", label: "#8fa0bd", link: "#6ea8ff", id: "#ffb870", num: "#f2f4f7",
    areaMission: "#ff9a3c", areaFindings: "#6ea8ff", areaArsenal: "#ff6f59", areaAssets: "#ffc857",
    codeBg: "#040507", codeComment: "#5f6573", codeString: "#ffc857", codeNumber: "#ff8a1c", codeKeyword: "#ff6f59", codeFunction: "#6ea8ff",
  },
  light: {
    bg0: "#f8f9fb", bg1: "#ffffff", bg2: "#f0f2f6", bg3: "#e4e7ed", scrim: "#c8ccd4",
    line: "#d4d8e0", accent: "#d4580a", accentText: "#b34700",
    critical: "#c62828", high: "#d4580a", medium: "#a87400", low: "#1f5fbf", info: "#667085",
    textBright: "#000000", text: "#1c2430", textDim: "#3d4757", textMuted: "#667085", subtle: "#98a2b3",
    white: "#ffffff", gray: "#475467", grayDeep: "#667085",
    success: "#2a7a54", warning: "#a87400", danger: "#c62828", dangerText: "#a61e1e",
    code: "#1f5fbf", violet: "#4a5f8a", offensive: "#c2410c", recon: "#1f5fbf",
    title: "#c2570a", label: "#52627f", link: "#1f5fbf", id: "#a8620f", num: "#1c2430",
    areaMission: "#c2570a", areaFindings: "#1f5fbf", areaArsenal: "#c62828", areaAssets: "#9a6a00",
    codeBg: "#eef1f6", codeComment: "#8792a2", codeString: "#9a6a00", codeNumber: "#c2410c", codeKeyword: "#c62828", codeFunction: "#1f5fbf",
  },
  contrast: {
    bg0: "#050505", bg1: "#101010", bg2: "#1e1e1e", bg3: "#323232", scrim: "#000000",
    line: "#9a9a9a", accent: "#ffb061", accentText: "#ffc88a",
    critical: "#ff7a72", high: "#ffa04d", medium: "#ffd966", low: "#8fbaff", info: "#c4c4c4",
    textBright: "#ffffff", text: "#ffffff", textDim: "#e0e0e0", textMuted: "#bdbdbd", subtle: "#9e9e9e",
    white: "#ffffff", gray: "#d0d0d0", grayDeep: "#a8a8a8",
    success: "#7ae8a8", warning: "#ffd966", danger: "#ff8a8a", dangerText: "#ffb0b0",
    code: "#a8cbff", violet: "#c0cff0", offensive: "#ff8a73", recon: "#a8cbff",
    title: "#ffb061", label: "#b8c6e0", link: "#8fbaff", id: "#ffc88a", num: "#ffffff",
    areaMission: "#ffb061", areaFindings: "#8fbaff", areaArsenal: "#ff8a73", areaAssets: "#ffd966",
    codeBg: "#000000", codeComment: "#9e9e9e", codeString: "#ffd966", codeNumber: "#ffa04d", codeKeyword: "#ff8a73", codeFunction: "#8fbaff",
  },
};

// Letto una sola volta all'avvio.
function readThemeName(): ThemeName {
  const raw = (process.env.HACKFRED_THEME || "").trim().toLowerCase();
  return raw === "light" || raw === "contrast" ? raw : "dark";
}
export const themeName: ThemeName = readThemeName();
const P = PALETTES[themeName];

export const theme = {
  // Brand: resta solo nel logo
  logo1: "#ff8a1c",
  logo2: "#f4561b",
  logo3: "#d3281a",
  logo4: "#8e1212",

  // Elevazione: 4 livelli
  bg0: P.bg0, // fondo
  bg1: P.bg1, // card / pannelli
  bg2: P.bg2, // riga selezionata, popover
  bg3: P.bg3, // elementi in evidenza, hover
  scrim: P.scrim, // sfondo dietro le finestre modali (più scuro del contenuto)
  line: P.line, // bordi
  lineFocus: P.accent, // bordo con focus = accento

  // Severità (oggetto) + alias piatti storici
  sev: { critical: P.critical, high: P.high, medium: P.medium, low: P.low, info: P.info },
  sevCritical: P.critical,
  sevHigh: P.high,
  sevMedium: P.medium,
  sevLow: P.low,
  sevInfo: P.info,

  // Alias delle vecchie chiavi di superficie
  bg: P.bg0,
  bgPanel: P.bg1,
  bgPanelAlt: P.bg2,
  bgInput: P.bg1,
  bgInputFocused: P.bg2,
  border: P.line,
  borderSoft: P.line,
  borderFocus: P.accent,
  subtle: P.subtle,

  textBright: P.textBright,
  text: P.text,
  textDim: P.textDim,
  textMuted: P.textMuted,

  white: P.white,
  gray: P.gray,
  grayDeep: P.grayDeep,
  green: P.success,
  greenDeep: P.low,

  // Accento arancione (marchio); rosso/ambra/blu per significati e ruoli
  accent: P.accent,
  accentOrange: P.accent, // DEPRECATO: ora uguale a accent
  accentText: P.accentText,
  success: P.success,
  warning: P.warning,
  danger: P.danger,
  dangerText: P.dangerText,

  // Ruoli colore: rendono distinguibili titoli, etichette, id, url e numeri
  title: P.title,
  label: P.label,
  link: P.link,
  id: P.id,
  num: P.num,
  area: { mission: P.areaMission, findings: P.areaFindings, arsenal: P.areaArsenal, assets: P.areaAssets } as Record<string, string>,

  code: P.code, // valori tecnici
  violet: P.violet,
  magenta: P.violet, // DEPRECATO: alias di violet (prima era viola con nome sbagliato)
  cyan: P.code, // DEPRECATO: alias di code (prima era verde con nome sbagliato)

  codeBg: P.codeBg,
  codeComment: P.codeComment,
  codeString: P.codeString,
  codeNumber: P.codeNumber,
  codeKeyword: P.codeKeyword,
  codeFunction: P.codeFunction,

  categoryRecon: P.recon,
  categoryOffensive: P.offensive, // magenta dedicato, distinto da sev.high

  statusPending: P.medium,
  statusRunning: P.accent,
  statusDone: P.success,
  statusError: P.danger,
  statusCancelled: P.grayDeep,
  statusPaused: P.violet,

  // Un solo set di glifi
  icon: { ok: "✓", err: "✕", warn: "▲", run: "◉", idle: "○", sel: "❯", dot: "●", sub: "⎿", sep: "·" },
};

export function statusColor(status: string | undefined | null): string {
  switch ((status || "").toLowerCase()) {
    case "pending":
    case "proposed":
      return theme.statusPending;
    case "running":
    case "executing":
    case "approved":
      return theme.statusRunning;
    case "done":
    case "confirmed":
    case "ready":
      return theme.statusDone;
    case "error":
    case "failed":
    case "dead_end":
      return theme.statusError;
    case "cancelled":
    case "denied":
    case "stopped":
      return theme.statusCancelled;
    case "paused":
      return theme.statusPaused;
    default:
      return theme.text;
  }
}
