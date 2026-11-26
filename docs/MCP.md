# MCP (Model Context Protocol) in Hackfred

Da questa fase Hackfred **non ha più tool integrati** per la ricognizione: tutti i
tool che chiamano binari esterni (subfinder, nmap, nuclei, …) vivono in file
nella cartella `/mcp` (Python o JSON config per server MCP standard), caricati
come MCP. In `registry.py` restano solo le funzioni **native** di Hackfred
(analisi file/dump/JS, sitemap, capability nodes, finding, meta-tool
`propose_*`, `send_crafted_request`, `diff_requests`,
`test_access_control_*`, `run_browser_interaction`).

## Cartella `/mcp`

- Percorso default: `<repo>/mcp/` (configurabile via env `MCP_DIR`).
- Contiene file `*.py` (MCP Python) **oppure** `*.json` (config di un server MCP
  standard, caricato via client JSON-RPC integrato). Hackfred è compatibile con
  la maggior parte degli MCP standard (stdio, streamable HTTP, SSE).
- Il file di default è `mcp/default.py`, che espone tutti i tool di ricognizione
  ex-`recon.py` come MCP Python (inclusi dnsx, massdns, puredns, dnsrecon,
  asnmap, uncover, gowitness, testssl, wafw00f, arjun, subjs, linkfinder,
  github-subdomains, cloud_enum, favUp, subjack e graphw00f).

## File di configurazione JSON (server MCP standard)

Per usare un MCP trovato online (es. CyberStrikeAI, GitHub, filesystem), crea un
file `.json` in `/mcp/`:

```json
{
  "name": "cyberstrike",
  "transport": "stdio",
  "command": "npx",
  "args": ["-y", "@cyberstrike/mcp-server"],
  "env": { "API_KEY": "..." }
}
```

Trasporti supportati:
- `stdio` (default se presente `command`): avvia il processo e parla JSON-RPC su stdin/stdout.
- `http` / `streamable-http`: POST JSON-RPC all'`url`.
- `sse`: transport SSE legacy (GET /sse + POST).

Esempio HTTP:
```json
{
  "name": "cyberstrike",
  "transport": "http",
  "url": "http://localhost:3000/mcp"
}
```

Al caricamento (`/set-mcp-<file>.json` o autoload), Hackfred fa l'handshake
`initialize`, scopre i tool via `tools/list` e li registra. Le chiamate tool
passano per `tools/call`. Nessun codice Python da scrivere.

## Schema di un file MCP (Python)

```python
# mcp/mio_server.py
name = "mio_server"
description = "I miei tool"
version = 1

TOOLS = [
    {
        "name": "run_nmap",
        "description": "Port scan con nmap.",
        "category": "recon",
        "handler": {"type": "binary", "binary": "nmap",
                    "args": ["-Pn", "-sV", "{target}"], "timeout": 300},
        "input_schema": {
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
        },
    },
    {
        "name": "run_custom",
        "description": "Tool custom Python.",
        "category": "recon",
        "handler": {"type": "python", "module": "mcp.mio_server",
                    "function": "run_custom"},
        "input_schema": {"type": "object", "properties": {}},
    },
]

def run_custom(**kwargs):
    ...
```

Il modulo può esporre `name`, `description`, `version` e `TOOLS` (lista) oppure
una funzione `get_tools()`. Il loader esegue il modulo e legge `TOOLS`.

### Handler `python`
Chiama `modulo.funzione(**args)`. Usato dal default per preservare tutte le
funzionalità (identity injection, UA, output file).

### Handler `binary`
Esegue un binario direttamente, senza passare per Python. I placeholder
`{param}` vengono sostituiti con i valori passati dal modello (liste → stringa
separata da virgola). Argomenti vuoti vengono scartati. Opzioni aggiuntive:
`timeout`, `output_files`, `header_flag`, `inject_user_agent`,
`inject_identity_cookie`.

## Comandi

| Comando | Descrizione |
|---|---|
| `/mcp` | Lista i file in `/mcp` e mostra il server attivo. |
| `/set-mcp-<file>` | Carica un MCP (es. `/set-mcp-default.py`). |

## API REST

| Metodo | Path | Descrizione |
|---|---|---|
| `GET` | `/mcp` | `{files: [...], current: {name, path, tools}}`. |
| `POST` | `/mcp/set` body `{"filename": "..."}` | Carica un MCP. |

## Sicurezza

- **Scope enforcement**: per i tool MCP viene estratto un host dagli argomenti
  (chiavi `target`, `url`, `domain`, `targets`, `host`, `name`, `domains`,
  `input_target`, `query`, `keyword`, `ip`). I campi `list_file`,
  `keyword_file` e `query_file` vengono letti come liste di target (uno per
  riga) per verificare anche gli host non passati direttamente. Se il tool
  dichiara un campo target esplicito (`target`, `url`, `domain`, `targets`,
  `host`, `domains`, `input_target`, `list_file`, `name`) ma non risolve alcun
  host, il tool è bloccato (`blocked_out_of_scope`). Campi come `query` e
  `keyword`, che possono essere ricerche OSINT non riconducibili a un host,
  restano utilizzabili; se contengono un host vengono comunque verificati
  contro lo scope. Tool MCP senza parametri di rete (utility pure) sono
  ammessi.
- **Gating**: i tool MCP con categoria `recon`/`offensive` passano per la coda
  `Operation` (approvazione utente), come i tool nativi.
- **Sandbox**: un server MCP è un processo/binario lanciato dall'operatore.
  È responsabilità dell'operatore fidarsi del file. Opzionalmente eseguire in
  container (roadmap).
- **Limiti**: `hunt_tool_result_max_chars` applicato ai risultati MCP; timeout
  per chiamata (`timeout` nell'handler binary, default 300s).

## Creazione di un MCP custom

**Python (tool custom):**
1. Crea un file `mcp/mio_server.py` con `name`, `description`, `TOOLS` (vedi schema sopra).
2. Usa `/set-mcp-mio_server.py` (o `POST /mcp/set {"filename":"mio_server.py"}`).
3. I tool appaiono nello schema dell'agente al turno successivo.

**JSON (server MCP standard, es. CyberStrikeAI):**
1. Crea un file `mcp/mio_server.json` con `name`, `transport`, `command`/`args` (stdio) o `url` (http/sse) (vedi sezione "File di configurazione JSON").
2. Usa `/set-mcp-mio_server.json`.
3. Hackfred fa handshake e scopre i tool automaticamente. Nessun codice da scrivere.

## Note

- `autoload_default()` al lifespan carica `default.py` (o il primo `.py`
  disponibile) se presente.
- I tool MCP vengono fusi in `openai_tool_schemas()` e in `dispatch_tool_call()`
  tramite `_get_spec()` e `mcp_openai_schemas()`.
- `run_browser_interaction` resta nativo (usa Playwright in-process). I tool
  MCP non possono (ancora) gestire sessioni browser persistenti.
- Per convertire `default.py` da handler `python` a `binary`, basta riscrivere
  gli handler nel modulo Python: l'infrastruttura è già pronta. La conversione
  completa è un lavoro di migrazione incrementale (roadmap).
PYEOF
echo written