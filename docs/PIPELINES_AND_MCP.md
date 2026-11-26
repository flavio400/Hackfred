# Pipeline e strumenti MCP

> Pipeline YAML, strumenti MCP e catalogo strumenti.

Il dettaglio completo vive già in due file dedicati:

- [docs/PIPELINES.md](PIPELINES.md) — sintassi delle pipeline, step, template, loop, subpipeline, scope enforcement.
- [docs/MCP.md](MCP.md) — caricamento MCP, sicurezza, scope enforcement sui tool MCP, catalogo strumenti.

## Riepilogo

- Le **pipeline** sono sequenze dichiarative di step (tool, script, agent, condizioni, loop, asserzioni, trasformazioni, notifiche, sotto-pipeline) create dall'operatore o via TUI. Ogni step può essere approvato singolarmente quando `requires_approval: true`.
- I **tool MCP** vivono in `/mcp` (Python o JSON config per server MCP standard) e sono caricati all'avvio (`mcp/default.py`). Sono esposti all'agente come tool OpenAI normali, integrati in `registry.openai_tool_schemas()` e `dispatch_tool_call()`.
- **Scope enforcement**: ogni tool gated resta dentro i domini/IP della tab Scope; tool MCP senza parametri di rete (utility pure) sono ammessi.
- **Gating**: tool MCP con categoria `recon`/`offensive` passano per la coda `Operation` (approvazione utente).

Il catalogo completo dei ~38 strumenti dichiarati MCP e dei ~20 strumenti nativi è in [docs/MCP.md](MCP.md).