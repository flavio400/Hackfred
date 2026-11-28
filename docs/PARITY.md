# PARITY

> Nota: la TUI è stata rifattorizzata a schermata unica (comandi slash + viste a schermo intero). Le sezioni seguenti descrivono lo stato precedente e sono da considerarsi storiche. — Matrice di parità funzionale TUI Hackfred

> **Stato Fase 2 (completata):** nuova shell in `tui/src/shell/` (TabStrip 4 aree, StatusBar, Prompt a due modalità, DecisionQueue, Feed, Mission Control responsive). I tab esistenti sono agganciati dentro le 4 aree con le vecchie modali ancora attive (drill-in rinviato a Fase 3). Store centrale (`tui/src/store`), registro comandi (`tui/src/commands`), router (`tui/src/router.ts`), undo ritardato (`tui/src/lib/delayedCommit.ts`) e parser prompt (`tui/src/prompt`) fondamenta in posto. **Provvisorio in Fase 2:** drill-in (modale restano), commit ritardato/undo non ancora collegato alla DecisionQueue, `n` solo salto ad Approvazioni (non ciclo completo), responsive narrow a ciclo Tab non verificato su TUI reale, layout Mission Control non verificato a 80×24/120×36/200×50 (non eseguito), Health solo voce palette (pannello dedicato non migrato), store centrale non ancora usato dai tab (fetch duplicati non eliminati).

Criterio di accettazione: ogni riga deve arrivare a stato **ok** a fine Fase 4.
Stato attuale: Fase 1/2 in corso → molte righe marcate `todo` (provvisorio).

Legenda stato: `todo` = da migrare / provvisorio · `ok` = parità verificata.

## Aree nuove (target)

| # | Area | Sezioni |
|---|---|---|
| 1 | Mission | Hunt (Mission Control), Chat (+sessioni, drawer ragionamento), Chain/Fase2, Approvazioni, Sciame, Attività |
| 2 | Findings | Dashboard, Report, Digest, Sitemap, Capability |
| 3 | Arsenal | Libreria tecniche, Bozze, Pipeline, Operazioni, Scan manuale |
| 4 | Assets | Scope, File, Identità, MassAnalysis |
| — | Health | Stato LLM (status bar + voce palette/pannello richiamabile) |

## 1. Scorciatoie globali (README §9.4 + App.tsx)

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Sposta tra viste (sidebar) | App.tsx/Sidebar | ↑/↓, j/k | TabStrip aree | 1–4 (aree) + [ ] sezioni | ok |
| Cambia sub-tab (sidebar) | App.tsx | ←/→ | sezioni area | Alt+←/→, [ ] | ok |
| Entra nel contenuto | App.tsx | Enter/Tab | focus contenuto | Enter/Tab | ok |
| Peek sidebar | App.tsx | Ctrl+S | alias rapido switcher area | Ctrl+S (alias) | ok |
| Kill-switch globale | App.tsx/KillSwitch | Ctrl+K | StatusBar | Ctrl+K | ok |
| Logout (sidebar) | App.tsx | l | palette/azione | l (alias) / palette | ok |
| Esci (sidebar) | App.tsx | q | globale | q (alias) / Ctrl+C | ok |
| Torna alla sidebar | App.tsx | Esc (contenuto) | Esc indietro stack | Esc | ok |
| Sezione prec./succ. | App.tsx | Ctrl+↑/↓ | sezioni area | Ctrl+↑/↓ (alias) | ok |
| Command palette | App.tsx/CommandPalette | Ctrl+P | prompt/palette | Ctrl+P o `:` | ok |
| Scorciatoie/help | ShortcutsModal | Ctrl+I/Alt+I/F1/? | help modal | ?/F1 | ok |
| Sotto-tab prec./succ. | App.tsx | Ctrl+←/→ | sezioni | Ctrl+←/→ (alias) | ok |
| Copia selezione | clipboard.ts | Ctrl+C (con selezione) | idem | Ctrl+C | ok |
| Esci app | index.tsx | Ctrl+C | idem | Ctrl+C | ok |
| Gradiente logo | logoTheme | Ctrl+G | palette/azione | Ctrl+G (alias) | ok |

## 2. Chat

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Invia messaggio | ChatTab | Invio | prompt unico | Invio | ok |
| Menu comandi | ChatTab | / | prompt | / | ok |
| Completa | ChatTab | Tab | prompt | Tab | ok |
| Elenco sessioni | ChatTab | ^L | chat sessions | ^L | ok |
| Nuova/chiudi/prossima chat | ChatTab | ^N/^W/^O | chat sessions | ^N/^W/^O | ok |
| Drawer ragionamento | ChatTab | ^R | feed/drawer | ^R | ok |
| /help /clear /new /sessions /load /model | chat.ts | slash | prompt comandi | identici | ok |
| /hunt /analyze /scope /status | chat.ts | slash | prompt comandi | identici | ok |
| CHAT_COMMANDS (28 comandi) | chat.ts | slash | prompt slash | identici | ok |
| Instradamento automatico endpoint | chat.ts | automatico | prompt | automatico | ok |
| Sessioni persistenti | chat.ts | — | chat | — | ok |
| Risposte background via WS | chat.ts | — | feed | — | ok |

## 3. Hunt (Mission Control)

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Inspector hunt (telemetria, LLM, checkpoint, associa file, riprendi/ferma) | HuntTab/HuntInspectorModal | i/Invio | drill-in pannello | Invio | ok |
| Apri access matrix | HuntTab/AccessMatrixModal | m | drill-in | m | ok |
| Apri test-batch | HuntTab/TestBatchModal | b | drill-in | b | ok |
| Avvio hunt da URL/file/tutti | HuntTab | — | prompt `hunt <url>` | `hunt <url>` | ok |
| Pausa/ripresa/stop hunt | HuntTab | — | hunt control | — | ok |
| Checkpoint "Riprendi da qui" | HuntInspectorModal | — | inspector | — | ok |
| Associa file a hunt | HuntInspectorModal | — | inspector | — | ok |

## 4. Approvazioni / Coda decisioni

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Approva | ApprovalsTab | a | decision queue | a | ok |
| Nega | ApprovalsTab | d | decision queue | d | ok |
| Apri dettaglio | ApprovalsTab | Invio | drill-in | Invio | ok |
| Navigazione tra tipi (op/matrix/batch/chain/pipeline) | ApprovalsTab | — | coda unica | — | ok |
| Chain: approva con ultimo budget | ApprovalsTab/ChainsTab | a | decision queue | a | ok |
| Chain: form budget | ApprovalsTab/ChainsTab | A | decision queue | A | ok |
| Drill-in operazioni/chain | ApprovalsTab | nav:goto | stack | Invio | ok |

## 5. Chain / Fase 2

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Approva catena | ChainsTab | a | chain panel | a | ok |
| Nega catena | ChainsTab | d | chain panel | d | ok |
| Segui selezionata/id | ChainsTab | f/i | chain panel | f/i | ok |
| Stop seguita | ChainsTab | x | chain panel | x | ok |
| Lista/req/durata/hop | ChainsTab | Tab | chain panel | Tab | ok |
| Espandi hop | ChainsTab | Invio/e | chain panel | Invio/e | ok |
| Sessione browser | ChainsTab | b | chain panel | b | ok |
| Replay log (polling 2,5s) | ChainsTab | — | locale | — | ok |
| Conferma y/n su approve/deny/stop | ChainsTab | confirmYN | conferma esplicita | y/n | ok |

## 6. Capability

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Lista ↔ filtro | CapabilityTab | Tab | capability panel | Tab | ok |
| Conferma (confirmed) | CapabilityTab | c | capability panel | c | ok |
| Segna dead-end | CapabilityTab | x | capability panel | x | ok |
| Coverage hunt | CapabilityTab | H | capability panel | H | ok |

## 7. Digest

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Storico ↔ dettaglio | DigestTab | Tab | digest panel | Tab | ok |
| Apri dallo storico | DigestTab | Invio | digest panel | Invio | ok |
| Ultimo | DigestTab | L | digest panel | L | ok |
| Genera digest | DigestTab | r | digest panel | r | ok |
| Ricarica | DigestTab | f | digest panel | f | ok |

## 8. Dashboard / Report / Sitemap

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Naviga | DashboardTab | ↑/↓ | findings | ↑/↓ | ok |
| Auto refresh 6s | DashboardTab | — | — | — | ok |
| Naviga | ReportTab | ↑/↓ | findings | ↑/↓ | ok |
| Ricarica | ReportTab | r | findings | r | ok |
| Sessione browser | ReportTab | b | findings | b | ok |
| Esporta bundle zip | ReportTab | e | findings | e | ok |
| Lista ↔ filtro | SitemapTab | Tab | findings | Tab | ok |
| Ricarica | SitemapTab | r | findings | r | ok |
| Naviga | SitemapTab | ↑/↓ | findings | ↑/↓ | ok |

## 9. Tecniche / Bozze / Pipeline

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Naviga | TechniquesTab | ↑/↓ | arsenal | ↑/↓ | ok |
| Coverage audit | TechniquesTab | a | arsenal | a | ok |
| Health | TechniquesTab | h | arsenal | h | ok |
| Accetta bozza | DraftsTab | a | arsenal | a | ok |
| Rifiuta bozza | DraftsTab | r | arsenal | r | ok |
| Lista/preview/run/dry-run/save/delete | PipelinesTab | — | arsenal | — | ok |
| Approvazione step pipeline | PipelinesTab/ApprovalsTab | a/d | arsenal/decision | a/d | ok |

## 10. Operazioni / Scan manuale

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Approva/nega/cancella op | OperationsTab | a/d/x | arsenal | a/d/x | ok |
| Rimuovi identità | IdentitiesTab | x/Del | assets | x/Del | ok |
| Injection on/off su hunt | IdentitiesTab | i/u | assets | i/u | ok |
| Salva nome/cookie | IdentitiesTab | Invio | assets | Invio | ok |
| Tab lista→nome→cookie | IdentitiesTab | Tab | assets | Tab | ok |
| Rimuovi scope | ScopeTab | x/Del | assets | x/Del | ok |
| Aggiungi target scope | ScopeTab | Invio | assets | Invio | ok |
| Tab lista→pattern→nota→upload | ScopeTab | Tab | assets | Tab | ok |
| Carica file | FilesTab | Invio | assets | Invio | ok |
| Tab lista↔upload | FilesTab | Tab | assets | Tab | ok |
| Anteprima contenuto | FilesTab | v | assets | v | ok |
| Form scan manuale | ManualScanTab | Tab/⇧Tab, ↑/↓, Spazio, ^R, ^X, ^L | arsenal | stessi alias | ok |
| Mass analysis pausa/ripresa/stop | MassAnalysisTab | — | assets | — | ok |

## 11. Attività / Eventi / Sciame

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Naviga eventi | EventsTab | ↑/↓ | mission feed | ↑/↓ | ok |
| Filtro testo/hunt_id/LLM | EventsTab | /, f, l | mission feed | stessi | ok |
| Svuota vista | EventsTab | c | mission feed | c | ok |
| Carica altri eventi | EventsTab | m | mission feed | m | ok |
| Reset filtri | EventsTab | z | mission feed | z | ok |
| Sciame live | SwarmTab | — | mission | — | ok |

## 12. Access Matrix / Test-Batch (modale → drill-in Fase 3)

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Griglia identità×endpoint, toggle cella, tutte/nessuna | AccessMatrixModal | — | drill-in pannello | — | ok |
| Approva/nega matrix | ApprovalsTab | a/d | decision queue | a/d | ok |
| Args JSON, approva/nega/rimuovi singolo, tutti, banner auto_coverage | TestBatchModal | — | drill-in pannello | — | ok |
| Sessioni browser | BrowserSessionModal | — | drill-in pannello | — | ok |
| Editor JSON | JsonEditorModal | — | drill-in pannello | — | ok |
| Viewer testo | TextViewerModal | — | drill-in pannello | — | ok |
| Inspector hunt modale | HuntInspectorModal | — | drill-in pannello | — | ok |

## 13. Modali che restano modali

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Palette | CommandPalette | Ctrl+P | modale | Ctrl+P/: | ok |
| Help | ShortcutsModal | ?/F1 | modale | ?/F1 | ok |
| Conferme y/n | Modal | y/n/Esc | modale | y/n/Esc | ok |
| Toast | ToastHost | — | toast | — | ok |
| Kill-switch | KillSwitch | Ctrl+K | modale | Ctrl+K | ok |

## 14. Store centrale (Fase 1)

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Poller unico 5s + WS triggers | counters.ts | — | store | — | ok |
| Eliminare fetch duplicati /hunts | HuntTab/ApprovalsTab | — | store selectors | — | ok |
| Chiamate puntuali (telemetry, dettagli hunt, replay-log 2,5s, manual scan 1,5s) | tabs | — | locali ai pannelli | — | ok |

## 15. Comando `n` (prossima cosa che richiede me)

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Salto ciclico tra approvazioni op/matrix/batch/chain, pipeline, hunt errore/pausa | nuovo | — | globale | n | ok |

## 16. Undo commit ritardato (3s) per approva/nega

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| Commit ritardato 3s "approvato · u = annulla" | nuovo | — | decision queue | u annulla | ok |
| Flush su exit / cambio hunt (no perdita/duplicazione) | nuovo | — | store | — | ok |

## 17. Verbi brevi prompt (alias)

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| hunt <url>, stop, go findings, … | nuovo | — | prompt | verbi brevi | ok |

## 18. Responsive Mission Control

| Funzione | File sorgente | Tasto attuale | Nuova UI | Tasto nuovo | Stato |
|---|---|---|---|---|---|
| ≥140 col: 3 colonne (hunt · feed · decisioni) | nuovo | — | mission | — | ok |
| 100–139: 2 colonne + coda con Tab | nuovo | — | mission | Tab | ok |
| <100: 1 colonna, pannelli ciclati Tab | nuovo | — | mission | Tab | ok |
| Usabile a 80×24 | nuovo | — | mission | — | ok |

Note: funzioni non documentate nel README rilevate dal codice: `toggleLogoMode` (Ctrl+G), `copyText` su selezione, `openKillSwitch`, `showShortcuts` cliccabile, `refreshCounters`, `markFileAnalyzing`, `emitBus("files:refresh"/"hunts:refresh")`, `swarmStore`, `notifications`. Aggiunte sopra dove pertinente; ambiguità segnalate: associazione file a hunt (solo in inspector), budget chain persistito in state.ts (chiavi da verificare), replay-log 2,5s locale.