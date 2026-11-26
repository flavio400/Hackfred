# Hackfred — TUI

Interfaccia a terminale (OpenTUI + React, runtime **Bun**) per il backend Hackfred.
Navigazione a 4 aree in alto (Mission, Findings, Arsenal, Assets) definite in
`src/areas.tsx`, con tab strip in alto (`src/shell/TabStrip.tsx`) e scorciatoie
`Ctrl+1..4`. Nessun frontend web: la TUI è l'unica UI.

## Requisiti

- [Bun](https://bun.sh) ≥ 1.1 (OpenTUI richiede Bun, non Node)
- Un terminale con supporto true-color e Unicode
- Backend Hackfred raggiungibile via HTTP

## Avvio

```bash
bun install
cp .env.example .env     # poi modifica PENTEST_BACKEND_URL
bun run start            # oppure: bun run dev (riavvio automatico)
```

Variabili d'ambiente (`.env`, lette automaticamente da Bun):

| Variabile | Default | Descrizione |
|---|---|---|
| `PENTEST_BACKEND_URL` | `http://127.0.0.1:8089` | URL del backend FastAPI. La websocket è derivata (`http→ws`, path `/ws`). |
| `PENTEST_PASSWORD` | _(vuota)_ | Opzionale: login automatico all'avvio e rinnovo silenzioso del token su 401. |
| `HACKFRED_THEME` | `dark` | `dark` / `light` / `contrast`. |

## Aree e sezioni

- **Mission**: Chat, Hunt, Approvazioni, Chain, Attività, Sciame, Stato LLM
- **Findings**: Dashboard, Report, Digest, Capability, Sitemap
- **Arsenal**: Operazioni, Scan manuale, Pipeline, Libreria, Bozze
- **Assets**: Scope, File, Identità, MassAnalysis

## Scorciatoie

`Ctrl+1..4` cambia area, `Ctrl+P` command palette, `Ctrl+S` rail laterale,
`Ctrl+K` kill-switch, `Ctrl+C` esci. Dettagli in `docs/TUI.md`.

## Sviluppo

- Typecheck: `bunx tsc --noEmit`
- Test: `bun test`