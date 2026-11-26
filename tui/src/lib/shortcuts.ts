import type { Hint } from "./hints";

export const TAB_SHORTCUTS: Record<string, Hint[]> = {
  approvals: [["a", "approva"], ["d", "nega"], ["Invio", "apri"]],
  capability: [["Tab", "lista ↔ filtro"], ["c", "conferma (confirmed)"], ["x", "segna dead-end"], ["H", "coverage hunt"]],
  chains: [["a", "approva"], ["d", "nega"], ["f/i", "segui sel./id"], ["x", "stop seguita"], ["Tab", "lista/req/durata/hop"], ["Invio/e", "espandi hop"], ["b", "sessione browser"]],
  chat: [["Invio", "invia"], ["/", "menu comandi"], ["Tab", "completa"], ["^L", "elenco"], ["^N/^W/^O", "nuova/chiudi/prossima chat"], ["^R", "ragionamento"]],
  digest: [["Tab", "storico ↔ dettaglio"], ["Invio", "apri dallo storico"], ["L", "ultimo"], ["r", "genera digest"], ["f", "ricarica"]],
  curation: [["a", "accetta"], ["r", "rifiuta"]],
  activity: [["↑/↓", "naviga"], ["/", "testo"], ["f", "hunt_id"], ["l", "solo LLM"], ["c", "svuota vista"], ["m", "carica altri eventi"], ["z", "reset filtri"]],
  files: [["Tab", "lista ↔ upload"], ["v", "anteprima contenuto (lista)"], ["Invio", "carica file"]],
  health: [["↑/↓", "naviga"]],
  hunt: [["i/Invio", "inspector hunt"], ["m", "apri access matrix"], ["b", "apri test-batch"]],
  identities: [["Tab", "lista → nome → cookie"], ["x/Del", "rimuovi identità (lista)"], ["i/u", "injection on/off su hunt"], ["Invio", "salva (nome/cookie)"]],
  scan: [["Tab/⇧Tab", "campo"], ["↑/↓", "tool · output"], ["Spazio", "checkbox/select"], ["^R", "lancia"], ["^X", "ferma"], ["^L", "pulisci"]],
  ops: [["a/d/x", "approva/nega/cancella"]],
  report: [["↑/↓", "naviga"], ["r", "ricarica"], ["b", "sessione browser"], ["e", "esporta bundle (zip)"]],
  scope: [["Tab", "lista → pattern → nota → upload"], ["x/Del", "rimuovi selezionato (lista)"], ["Invio", "aggiungi target"]],
  sitemap: [["Tab", "lista ↔ filtro"], ["r", "ricarica"], ["↑/↓", "naviga"]],
  library: [["↑/↓", "naviga"], ["a", "coverage audit"]],
};
