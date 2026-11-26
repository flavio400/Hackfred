# Modifiche da fare a registry.py

Tre modifiche puntuali, nessuna riscrittura del file intero.

## 1. Ricategorizza i tool "analysis" esistenti

Oggi `parse_uploaded_file`, `get_request_detail`, `add_finding`,
`list_uploaded_files`, `list_findings`, `get_sitemap` sono TUTTI
`category="analysis"`. Con lo split, vanno divisi in due gruppi:

- **Restano `category="analysis"`** (visibili SOLO al sub-agente di
  analisi, mai all'orchestratore): `parse_uploaded_file`,
  `get_request_detail`, `add_finding`. Sono quelli che possono restituire
  (o operare su) il contenuto grezzo/voluminoso del dump.

- **Diventano `category="light"`** (sempre visibili all'orchestratore,
  perché leggeri e senza contenuto grezzo di dump): `list_uploaded_files`,
  `list_findings`, `get_sitemap`.

Nel file, cerca le righe `category="analysis",` associate a questi tre
ToolSpec e cambiale in `category="light",`. Sono 3 delle 6 righe che hai
già visto con `category="analysis"` (righe 95, 126, 146, 159, 194, 207 nel
tuo file attuale — identifica quali corrispondono a quali tool guardando il
campo `name=` subito sopra/sotto in ciascun ToolSpec).

## 2. Aggiungi il nuovo tool "meta": analyze_http_dump

In cima al file, dentro la sezione delle implementazioni (vicino alle altre
`def _tool_...`), aggiungi:

```python
def _tool_analyze_http_dump(instruction: str) -> dict:
    """Delega l'analisi statica di un dump HTTP al sub-agente specializzato
    (modello dedicato, contesto isolato). `instruction` è il testo in
    linguaggio naturale che spiega cosa analizzare (es. "analizza l'ultimo
    file caricato", "analizza file_id=file_abc123 cercando SSRF")."""
    from ..analysis_agent import run_analysis_subagent

    return run_analysis_subagent(instruction)
```

Poi, nella lista `TOOLS: list[ToolSpec] = [...]`, aggiungi un nuovo
ToolSpec (va bene in qualunque punto della lista, es. subito prima della
chiusura `]`):

```python
    ToolSpec(
        name="analyze_http_dump",
        category="meta",
        fn=_tool_analyze_http_dump,
        schema={
            "type": "function",
            "function": {
                "name": "analyze_http_dump",
                "description": (
                    "Delega l'analisi statica approfondita di un dump di richieste HTTP "
                    "(Burp XML/JSON/raw) già caricato a un sub-agente specializzato, che "
                    "farà parsing, ispezione delle singole richieste e registrazione dei "
                    "finding, ritornando una sintesi testuale dei vettori individuati. "
                    "Usa questo tool invece di provare a leggere il dump da solo: non hai "
                    "accesso diretto al contenuto grezzo del file."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "instruction": {
                            "type": "string",
                            "description": (
                                "Istruzione in linguaggio naturale su cosa analizzare, es. "
                                "'analizza l'ultimo file caricato' o 'analizza "
                                "file_id=file_abc123 cercando vettori SSRF/IDOR'."
                            ),
                        },
                    },
                    "required": ["instruction"],
                },
            },
        },
    ),
```

## 3. Nessuna modifica a `openai_tool_schemas` / `TOOLS_BY_NAME`

Restano identiche: filtrano già per categoria passata in `categories`, e
"meta"/"light" sono trattate come categorie qualunque, esattamente come
"analysis"/"recon"/"offensive" oggi. `settings.gated_categories` resta
`("recon", "offensive")`, quindi "meta" e "light" restano ungated
(eseguite subito) esattamente come "analysis" lo è oggi — authorization.py
non va toccato.

## Perché questa suddivisione e non un'altra

- L'orchestratore (modello piccolo, Q4, tool-calling) non vede mai
  `parse_uploaded_file`/`get_request_detail`: non può quindi mai ricevere
  nel suo contesto il JSON voluminoso di un dump, che è esattamente la
  causa del degrado di accuratezza con quantizzazione aggressiva su
  contesti lunghi.
- `list_uploaded_files`/`list_findings`/`get_sitemap` restano
  all'orchestratore perché sono economici (liste di metadati, non contenuto
  di dump) e gli servono per capire "cosa c'è disponibile" prima di
  delegare con `analyze_http_dump` — altrimenti dovrebbe delegare anche solo
  per sapere quali file esistono, sprecando un'invocazione del modello più
  pesante per nulla.
