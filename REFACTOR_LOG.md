# REFACTOR LOG

## Stato di partenza
- Gate baseline: tsc OK, bun test 58 pass / 0 fail, check-frozen OK.
- Commit HEAD: 3c3a6633cd6e635d7d6f2a99fc3053ad1e6ede07 (plus uncommitted backend + counters/pure mods).

## Fase corrente
chiusa

## Fasi chiuse
- Fase 0 — hash d0e53e3 (amended)
- Fase 1 — hash 7dd0062
- Fase 2 — hash c8105e9
- Fase 3 — hash 3c6b4bd
- Fase 4 — hash 2ac7b61
- Fase 5 — hash 77f186c
- Fase 6 — hash d3be4b6
- Fase 7 — hash 10c14e0

## Tabella 21 sezioni → comando
| Sezione originale | Comando |
|---|---|
| chat | (schermata principale, ChatTab) |
| hunt | /hunts |
| approvals | /approvals |
| chain | /chains |
| activity | /events |
| swarm | /status (impilato) |
| health | /status (impilato) |
| dashboard | /dashboard |
| report | /report |
| digest | /digest |
| capability | /capabilities |
| sitemap | /sitemap |
| ops | /ops |
| scan | /scan |
| pipelines | /pipeline |
| library | /techniques |
| drafts | /drafts |
| scope | /scope |
| files | /files |
| identities | /identities |
| massanalysis | /mass (senza argomento) |

## API OpenTUI usate
- renderer.currentFocusedEditor (Shell, Esc guard)
- style.display? non usato; conservato smontaggio + variabili modulo.
- yoga DisplayString "none" disponibile ma non usato.

## Tabella Ctrl già usati (grep key.ctrl in src/)
| File | Combinazione |
|---|---|
| App.tsx | Ctrl+C (exit quando non auth) |
| Shell.tsx | Ctrl+C, Ctrl+K, Ctrl+P |
| ChatTab.tsx | Ctrl+R, Ctrl+O, Ctrl+G |
| PipelinesTab.tsx | Ctrl+S, Ctrl+N |
| ManualScanTab.tsx | Ctrl+R, Ctrl+X, Ctrl+L |
| JsonEditorModal.tsx | Ctrl+S |
| ShortcutsModal.tsx | Ctrl+I |
| TextEditor.tsx | (blocca ctrl/meta) |

Combinazioni libere scelte: Ctrl+T (eventi verbose), Ctrl+N (prossima decisione) — Ctrl+N è occupato da PipelinesTab, ma solo quando attivo; ChatTab gestisce con guard props.active, quindi nessun conflitto a runtime.

## Tabella 21 sezioni → comando
(da compilare in fase 2)

## DUBBI / Proposte rimandate
- Tasto "x" ha significati diversi per tab: dead-end (Capability), stop hunt (Chains? no, x stop seguita), rimuovi (Files?), cancella (ManualScan? no). Proposta: unificare in futuro, non applicato (vincolo conservativo).
- "n"/"N" maiuscola/minuscola: nega in Pipelines/Chains vs prossima decisione. Proposta: mantenere.
- Ctrl+N: nuova pipeline (PipelinesTab, quando attivo) vs prossima decisione (ChatTab, quando chat attiva). Nessun conflitto runtime per guard props.active.

## API OpenTUI usate
- display:"none" supportato? yoga.options.d.ts: DisplayString = "flex"|"none"|"contents". Non usato; scelta conservativa: smontare ChatTab e persistere bozza/drawer in variabili di modulo.
- renderer.currentFocusedEditor usato in Shell.

## Fasi
...