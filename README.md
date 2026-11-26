# Hackfred (ANCORA WORK IN PROGRESS, NON DEL TUTTO FUNZIONANTE)

<p align="center">
  <img src="screenshots/Screenshot_2026-11-26_20-41-30.png" alt="Chat dell'orchestratore, schermata iniziale con il logo ASCII HACKFRED" width="800">
</p>
<p align="center"><em>Chat dell'orchestratore</em></p>

<p align="center">
  <img src="logo/hackfred_logo.png" alt="Hackfred" width="180">
</p>

<p align="center">
  <b>Hackbot pensato appositamente per modelli piccoli, con pianificatore LLM, livello di esecuzione deterministico e reportistica evidence-first.</b><br>
  Backend Python/FastAPI · TUI Bun/React · tooling MCP · pipeline dichiarative
</p>

> **Solo test autorizzati.** Hackfred lancia strumenti reali di ricognizione e offensivi
> (`nmap`, `nuclei`, `sqlmap`, `katana`, `dirsearch`, …). Usalo solo contro
> sistemi di tua proprietà o per i quali hai un'autorizzazione scritta esplicita.
> L'enforcement dello scope è un guardrail, non un sistema di permessi: sei
> responsabile di ciò che esegui.

## Cos'è Hackfred

Hackfred è un assistente di pentest **guidato dall'operatore**: un pianificatore LLM
propone azioni, ma l'esecuzione di strumenti reali passa sempre per code di
approvazione, matrici di accesso e bundle di evidenza. Niente test alla cieca:
ogni finding nasce solo da catene **CONFIRMED** con evidenza verificabile.

Aree principali (TUI a 4 aree: Mission, Findings, Arsenal, Assets):

- **Mission** — chat, hunt, approvazioni, chain, attività, sciame, stato LLM.
- **Findings** — dashboard, report, digest, capability graph, sitemap.
- **Arsenal** — operazioni, scan manuale, pipeline, libreria tecniche, bozze.
- **Assets** — scope, file, identità, analisi massiva.

<p align="center">
  <img src="screenshots/Screenshot_2026-11-26_20-42-37.png" alt="Libreria tecniche YAML: elenco a sinistra, dettaglio della tecnica a destra" width="800">
</p>
<p align="center"><em>Libreria tecniche (area Arsenal)</em></p>

## Modalità d'uso consigliata

Il design prevede due fasi distinte, da eseguire in quest'ordine:

1. **ANALISI** — ingerisci dump HTTP, bundle JS, scan o URL live e costruisci il
   modello (endpoint, parametri, tecnologie, segreti, capability graph) tramite
   hunt loop e analisi. In questa fase **non viene eseguito nulla di attivo**.

<p align="center">
  <img src="screenshots/Screenshot_2026-11-26_20-42-11.png" alt="Pannello dei comandi slash disponibili (/analyze-*, /hunt-*, /mass-analyze-*, /pipelines, /mcp)" width="800">
</p>
<p align="center"><em>Comandi slash usati nella fase di analisi: /hunt-*, /analyze-*, /mass-analyze-*</em></p>

2. **TEST** — solo dopo che la fase di analisi ha prodotto capability/chain
   proposte, l'operatore approva (via coda operazioni, access-matrix, test-batch
   o chain) e Hackfred esegue gli strumenti reali, raccoglie evidenze e produce
   finding solo per chain CONFIRMED con evidence bundle.

Saltare la fase di analisi e lanciare test alla cieca va contro il design:
operatore nel loop, evidenza o silenzio.

## Requisiti essenziali

- Python 3.11+ (testato su 3.14)
- Bun (per la TUI)
- Un provider LLM OpenAI-compatible (Ollama, llama.cpp o OpenAI)
- Binari esterni opzionali (nmap, nuclei, …) — vedi `mcp/install-default-mcp-binaries.sh`

## Avvio rapido

```bash
python3 -m venv .venv2
./.venv2/bin/pip install -r requirements.txt
./.venv2/bin/python -m playwright install chromium
./.venv2/bin/python hackfred.py   # avvia backend + TUI
```

Dettagli (variabili d'ambiente, auth, profili LLM): [docs/SETUP.md](docs/SETUP.md).

<p align="center">
  <img src="screenshots/Screenshot_2026-11-26_20-43-21.png" alt="Feed eventi in tempo reale della tab Attività con dettaglio JSON di un evento llm_call_end" width="800">
</p>
<p align="center"><em>Feed eventi / attività in tempo reale</em></p>

## Documentazione

| File | Contenuto |
|---|---|
| [docs/SETUP.md](docs/SETUP.md) | Requisiti, avvio, configurazione, autenticazione |
| [docs/TUI.md](docs/TUI.md) | Layout, sezioni, comandi slash |
| [docs/WORKFLOW.md](docs/WORKFLOW.md) | Fase 1/Fase 2, hunt, capability graph, chain/batch |
| [docs/EVIDENCE_AND_REPORTING.md](docs/EVIDENCE_AND_REPORTING.md) | Evidence bundle, report, libreria tecniche, coverage |
| [docs/PIPELINES_AND_MCP.md](docs/PIPELINES_AND_MCP.md) | Pipeline YAML, strumenti MCP, catalogo |
| [docs/SCANNING_AND_OPS.md](docs/SCANNING_AND_OPS.md) | Scansioni manuali, coda operazioni, scope, identità |
| [docs/CAPTURE_AND_ANALYSIS.md](docs/CAPTURE_AND_ANALYSIS.md) | Fast capture, analisi massiva, eventi, health/LLM |
| [docs/API_REFERENCE.md](docs/API_REFERENCE.md) | API HTTP, storage, modello dati, binari esterni |
| [docs/TUTORIAL.md](docs/TUTORIAL.md) | Tutorial e troubleshooting |
| [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) | Modello di sicurezza |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Sviluppo, test, limitazioni, roadmap |
| [docs/PIPELINES.md](docs/PIPELINES.md) | Sintassi pipeline (dettaglio) |
| [docs/MCP.md](docs/MCP.md) | MCP (dettaglio) |
| [docs/PARITY.md](docs/PARITY.md) | Matrice di parità TUI |

## Struttura del repository

```
Hackfred/
├── backend/                 # servizio FastAPI (Python)
│   └── app/
│       ├── main.py          # app, endpoint, lifespan
│       ├── config.py        # impostazioni da .env
│       ├── llm_client.py    # client OpenAI-compatible, profili
│       ├── hunt_agent.py    # loop di hunt
│       ├── chain_*           # engine chain/batch
│       ├── pipeline*.py     # engine pipeline
│       ├── mcp_loader.py    # caricamento MCP
│       ├── tools/            # strumenti nativi
│       └── techniques.yaml  # libreria tecniche
├── tui/                     # TUI Bun/React
├── mcp/                     # moduli MCP (Python/JSON)
├── pipelines/               # pipeline YAML di esempio
├── docs/                    # documentazione
├── .env.example             # riferimento configurazione
└── README.md
```

## Licenza e contributi

Contributi e segnalazioni bug tramite issue/PR. Usare solo su sistemi autorizzati.
