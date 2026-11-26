# TUI

> Layout, sezioni e comandi slash della TUI Hackfred.

La TUI è l'unica interfaccia (non esiste più frontend web). Navigazione a 4 aree
in alto definite in `tui/src/areas.tsx`, con tab strip (`tui/src/shell/TabStrip.tsx`)
e scorciatoie `Ctrl+1..4`.

## Aree e sezioni

- **Mission**: Chat, Hunt, Approvazioni, Chain, Attività, Sciame, Stato LLM
- **Findings**: Dashboard, Report, Digest, Capability, Sitemap
- **Arsenal**: Operazioni, Scan manuale, Pipeline, Libreria, Bozze
- **Assets**: Scope, File, Identità, MassAnalysis

## Avvio

```bash
cd tui
bun install
bun run start     # oppure: bun run dev (watch mode)
```

## Comandi slash

La chat è instradata su tre endpoint distinti: `/chat`, `/analyze/chat`, `/hunts/chat`.
I comandi slash disponibili sono elencati in `tui/src/lib/chat.ts` (`CHAT_COMMANDS`),
inclusi `/clear`, `/delete`, `/refresh`, `/hunt-*`, `/analyze-*`, `/run-pipeline`,
`/mcp`, ecc.

## Dettagli

Vedi `tui/README.md` per avvio, variabili d'ambiente, scorciatoie e sviluppo.