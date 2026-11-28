# TUI

> Layout, viste e comandi slash della TUI Hackfred.

La TUI è l'unica interfaccia (non esiste più frontend web). È a **schermata unica**:
transcript della chat, prompt sempre in focus e status line di una riga. Ogni altra
funzione si apre come vista a schermo intero tramite comando slash e si chiude con
`Esc` (o `Ctrl+Q`). Elenco comandi e tasti: `/help` o `Ctrl+P`.

## Comandi che aprono viste
`/hunts`, `/approvals`, `/chains`, `/events`, `/status`, `/dashboard`, `/report`,
`/digest`, `/capabilities`, `/sitemap`, `/ops`, `/scan`, `/pipeline`, `/techniques`,
`/drafts`, `/scope`, `/files`, `/identities`, `/mass`.

## Comandi backend (passano invariati)
`/pipelines`, `/create-pipeline`, `/run-pipeline`, `/set-pipeline`, `/mcp`,
`/set-mcp-*`, `/clear`, `/delete`, `/refresh`, `/analyze-*`, `/hunt-*`,
`/mass-analyze-*`, `/stop-mass-analysis-*`, `/continue-mass-analysis-*`.

## Alias (nuova sintassi)
`/hunt <url>`, `/hunt from <id|all>`, `/hunt continue <id>`, `/hunt stop <id>`,
`/analyze <all|op_id>`, `/analyze dump <id>`, `/analyze js <id>`,
`/mass <path>`, `/mass stop <id>`, `/mass continue <id>`.

Attenzione alle collisioni di prefisso: `/pipeline` (vista) ≠ `/pipelines` (backend);
`/hunts` (vista) ≠ `/hunt-url-…` (backend); `/mass` (vista) ≠ `/mass-analyze-…` (backend).
Il match è sul primo token esatto, mai per prefisso.

## Tasti globali
`Ctrl+P` palette, `Ctrl+K` kill-switch, `Ctrl+C` copia selezione/esci,
`Ctrl+R` ragionamento, `Ctrl+O` cambia sessione chat, `Ctrl+G` elenco comandi,
`Ctrl+T` eventi verbose, `Ctrl+N` prossima decisione, `Esc`/`Ctrl+Q` indietro.

## Avvio
```bash
cd tui
bun install
bun run start     # oppure: bun run dev (watch mode)
```

## Dettagli
Vedi `README.md` per avvio, variabili d'ambiente, scorciatoie e sviluppo.