# Pipeline in Hackfred

Le pipeline sono il meccanismo di **personalizzazione** dell'agente: sequenze
dichiarative di step (tool, script, agent, condizioni, loop, asserzioni,
trasformazioni, notifiche, sotto-pipeline) che l'operatore crea a mano o via TUI.
Vivono come file YAML in `/pipelines` e sono versionabili con git.

> **Modello di fiducia.** Le pipeline sono scritte dall'operatore, non dal
> modello. Gli step `tool` eseguono inline, senza la coda delle Operation e
> senza i gate del loop LLM, ma **restano soggetti allo scope enforcement**.
> `script` e `http` possono eseguire comandi/URL arbitrari: non caricare
> pipeline non fidate.

## Trigger

| Trigger | Quando gira |
|---|---|
| `hunt_start` | Bootstrap automatico all'inizio di ogni hunt, prima del loop LLM. |
| `on_demand` | Solo su richiesta esplicita (`POST /pipelines/run` o tab TUI). |
| `manual` | Mai automatica: l'operatore la lancia a mano. |

Una pipeline associata a una hunt con `/set-pipeline <nome> <hunt_id>` è un
**override esplicito**: al bootstrap gira solo quella, indipendentemente dal
trigger. Senza associazione girano tutte le pipeline `hunt_start`.

## Schema completo

```yaml
name: "recon-bootstrap"              # obbligatorio, univoco
description: "Ricognizione iniziale standard"
version: 1
trigger: hunt_start                  # hunt_start | on_demand | manual
tags: [recon, web]
variables:                           # variabili di pipeline
  rate_limit: 5
  wordlist: "/usr/share/wordlists/dirb/common.txt"
on_error: stop                       # stop | continue
timeout_seconds: 3600
steps:
  - id: subdomains
    type: tool
    tool_name: run_subdomain_enum
    args: { domain: "{target_host}" }
    gate: auto                         # auto | approval | dry_run
    on_failure: continue               # stop | continue | retry | skip
    retries: 1
    retry_delay_seconds: 2
    timeout_seconds: 300
    rate_limit_seconds: 0
    extract:                           # estrazione output → variabili
      hosts: "output.subdomains"
    cond:                              # condizioni di esecuzione
      when: "{step:subdomains.output.count} > 0"
      skip_if: "{var:dry}"
      depends_on: []
```

Gli `id` degli step devono essere univoci e rispettare
`[A-Za-z_][A-Za-z0-9_-]*`. I `depends_on` devono riferirsi a id esistenti e non
possono formare cicli. Il nome della pipeline è univoco tra tutti i file.

## Tipi di step

| `type` | Campi chiave | Descrizione |
|---|---|---|
| `tool` | `tool_name`, `args` | Chiama un tool registrato (built-in o MCP) inline. |
| `script` | `script`/`command`, `script_args`, `working_dir` | Esegue un comando/script (no shell). |
| `agent` | `prompt`, `agent_role` | Step LLM con un client per ruolo (`hunt`, `analysis`, `tools`, `payload`, `curation`, `verdict`, …). |
| `condition` | `if`, `then`, `else` | Branching. |
| `loop` | `over`, `as`, `steps`, `max_iterations`, `collect`, `collect_value`, `break_if` | Iterazione su lista o mappa. |
| `parallel` | `parallel` | Esegue i rami davvero in parallelo, con contesti isolati. |
| `subpipeline` | `pipeline_name`, `target` | Invoca un'altra pipeline (profondità massima configurabile). `target` è opzionale: se assente eredita il target della pipeline chiamante. |
| `assert` | `condition`, `message` | Valida una condizione; fallisce se falsa. |
| `notify` | `message` | Emette una notifica. |
| `transform` | `set_var`, `value` | Imposta una variabile. |
| `wait` | `seconds` | Pausa. |
| `http` | `http_method`, `http_url`, `http_headers`, `http_body` | Richiesta HTTP diretta; status ≥ 400 = errore. |
| `approval` | — | Gate di approvazione esplicito. |

### Loop

```yaml
- id: scan_hosts
  type: loop
  over: "{var:hosts}"          # lista, oppure mappa → item = {key, value}
  as: host
  max_iterations: 50
  collect: alive               # variabile che riceve la lista dei risultati
  collect_value: "{step:probe.output.status_code}"
  break_if: "{loop.index} >= 10"
  steps:
    - id: probe
      type: tool
      tool_name: run_httpx_probe
      args: { targets: ["{loop.item}"] }
```

`{loop.item}`, `{loop.item.campo}`, `{loop.index}`, `{loop.list}`,
`{loop.key}` e `{loop.value}` sono disponibili dentro il loop.

### Subpipeline con target per iterazione

Di default una `subpipeline` eredita il target della pipeline chiamante. Per
richiamare una pipeline di recon su **ogni host scoperto** dentro un loop, passa
un target esplicito (template) allo step:

```yaml
- id: per_host
  type: loop
  over: "{var:hosts}"
  as: host
  steps:
    - id: recon_host
      type: subpipeline
      pipeline_name: "web-recon-bootstrap"
      target: "{loop.item}"      # es. https://app.example.com
```

Il target risolto viene usato anche per `{target}` / `{target_host}` dentro la
sotto-pipeline e per il suo scope enforcement. Se l'espressione esplicita
risolve a una stringa vuota lo step fallisce con un errore chiaro, invece di
eseguire silenziosamente sul target del padre.

### Parallel

I rami hanno contesti separati (variabili/output/stati isolati) e condividono
solo l'evento di cancellazione. Al termine gli output e gli stati vengono
riconciliati nell'ordine di dichiarazione; il primo errore viene propagato
secondo `on_failure`.

```yaml
- id: recon
  type: parallel
  parallel:
    - id: dns
      type: tool
      tool_name: run_dig
      args: { name: "{target_host}" }
    - id: http
      type: tool
      tool_name: run_httpx_probe
      args: { targets: ["{target}"] }
```

## Templating

Placeholder risolti a runtime:

- `{target}` / `{target_host}` / `{target_url}` — target della hunt.
- `{var:<nome>}` e `{var:<nome>.<campo>}` — variabile di pipeline (path puntato).
- `{env:<NOME>}` — variabile d'ambiente.
- `{step:<id>.output.<campo>}` — output di uno step precedente (path puntato).
- `{step:<id>.status}` — stato dello step.
- `{loop.item}`, `{loop.item.<campo>}`, `{loop.index}`, `{loop.list}`,
  `{loop.key}`, `{loop.value}` — dentro un `loop`.
- `{run_id}`, `{pipeline}`, `{hunt_id}`, `{dry_run}`.
- Placeholder annidati: `{step:{var:step_id}.output.campo}`.

Un placeholder singolo preserva il tipo (una lista resta lista); più placeholder
in una stringa producono interpolazione testuale. Le parentesi letterali si
scrivono `{{` e `}}`.

## Condizioni (`cond`, `if`, `condition`, `break_if`)

Le condizioni sono valutate da un tokenizer/parser sicuro, **senza `eval`**.
Supportano:

- Confronti: `==`, `!=`, `>`, `<`, `>=`, `<=` (numeri o stringhe).
- Testo: `contains`, `in`, `not in`, `startswith`, `endswith`.
- Logici: `and`, `or`, `not`, con parentesi.
- Letterali: stringhe quotate, numeri, `true`/`false`, `null`, liste `[a, b]`.
- Truthiness: `false`, `0`, stringa vuota, lista/mappa vuota e variabili
  mancanti sono false.

Esempi:
```yaml
cond:
  when: "{step:httpx.output.alive_count} > 0"
  skip_if: "{var:skip_dirsearch} == true"
```

## Gestione errori

Tutti i tipi di step usano lo stesso contratto di errore, quindi
`on_failure`/`retries` funzionano allo stesso modo:

- `on_failure` per step: `stop` (default), `continue`, `retry` (con `retries` e
  `retry_delay_seconds`), `skip`.
- `on_error` a livello pipeline: `stop` (default) o `continue`.
- `timeout_seconds` per step e per pipeline intera. Lo step `approval` non è
  limitato dal timeout dello step: usa `PIPELINE_APPROVAL_TIMEOUT_SECONDS`.
- Lo stato finale della run è `error` se almeno uno step è in errore, anche con
  `on_error: continue`; `cancelled` se interrotta.

## Gate e approvazioni

- `auto`: esegue senza intervento.
- `approval`: richiede approvazione operatore (evento `pipeline_approval_required`).
- `dry_run`: simula senza eseguire. Con `dry_run: true` l'intera pipeline viene
  pianificata ricorsivamente (anche rami `condition`, `loop`, `parallel` e
  sotto-pipeline), senza effetti collaterali.

Le approvazioni sono esposte da `GET /pipeline-approvals` e si risolvono con
`POST /pipeline-approvals/{run_id}/{step_id}/approve` o `.../deny`.

## API REST

| Metodo | Path | Descrizione |
|---|---|---|
| `GET` | `/pipelines` | Lista pipeline (`.yaml` e `.yml`). |
| `GET` | `/pipelines/{name}` | Dettaglio (YAML parseato). |
| `GET` | `/pipelines/{name}/raw` | Testo YAML originale. |
| `POST` | `/pipelines` body `{yaml_text}` | Salva/aggiorna (scrittura atomica, nome univoco). |
| `DELETE` | `/pipelines/{name}` | Elimina. |
| `POST` | `/pipelines/run` body `{name, target?, hunt_id?, dry_run?, wait?}` | Avvia la run e restituisce subito `run_id`; con `wait: true` attende. |
| `GET` | `/pipeline-runs?limit=50` | Run recenti (anche dopo un riavvio). |
| `GET` | `/pipeline-runs/{run_id}` | Dettaglio run. |
| `POST` | `/pipeline-runs/{run_id}/cancel` | Annulla una run attiva. |
| `GET` | `/pipeline-approvals` | Approvazioni in attesa. |
| `POST` | `/pipeline-approvals/{run_id}/{step_id}/approve` | Approva. |
| `POST` | `/pipeline-approvals/{run_id}/{step_id}/deny` | Nega. |

Il numero di pipeline concorrenti è limitato da `PIPELINES_MAX_CONCURRENT`
(default 2); oltre il limite l'API risponde `429`. Le run sono persistite nel
KV store (`pipeline_run.<id>` + indice `pipeline_runs_index`).

## TUI

Tab "Pipeline": lista, editor YAML, target, pannello run/approvazioni.

- `Tab` cicla lista → editor → target.
- `Invio` esegue (in background), `d` dry-run.
- `Ctrl+S` salva, `Ctrl+N` nuova pipeline, `x` elimina.
- `r` aggiorna, `c` annulla la run attiva.
- `a` approva e `N` nega la prima approvazione in attesa.
- Le scorciatoie a tasto singolo funzionano solo con la lista a fuoco, per non
  interferire con la digitazione nel target o nell'editor.

## Creazione manuale

Basta creare un file `.yaml`/`.yml` in `/pipelines`. Viene rilevato al prossimo
`GET /pipelines` o al refresh della tab. Lo schema è validato da Pydantic
all'apertura; errori segnalati nella lista.

## Integrazione con le hunt

Una pipeline con `trigger: hunt_start` viene eseguita come **bootstrap
deterministico** all'inizio della hunt: gli step girano prima del loop LLM e il
digest completo dei risultati (stati, output, errori) viene iniettato nella
cronologia della hunt. Gli step `approval` mettono in pausa la pipeline in attesa
dell'operatore.

## Sicurezza

- Script: eseguiti con `subprocess` (no shell), timeout, output troncato.
  Sandbox consigliata (roadmap).
- Templating: resolver con whitelist di chiavi; nessun `eval` arbitrario.
- Tool: eseguiti inline ma con scope enforcement attivo.
- `http`/`script`: privilegiati per scelta esplicita (pipeline = operatore).
- `dry_run` per testare senza effetti.

## Esempi

Vedi `/pipelines/*.yaml`. Esempio minimo:

```yaml
name: "hello-pipeline"
description: "Pipeline di esempio"
trigger: on_demand
steps:
  - id: notify_start
    type: notify
    message: "Inizio su {target_host}"
  - id: wait
    type: wait
    seconds: 1
  - id: done
    type: notify
    message: "Fine"
```
