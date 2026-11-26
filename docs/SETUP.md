# Setup, requisiti, avvio e autenticazione

> Setup, requisiti, avvio e autenticazione

## 5. Requisiti

- **Python** 3.11+ (testato su 3.14)
- **Bun** per la TUI
- **SQLite** (incluso in Python)
- Un provider LLM OpenAI-compatible: Ollama, llama.cpp o OpenAI
- Binari esterni opzionali: `nmap`, `nuclei`, `sqlmap`, `katana`, `dirsearch`,
  `subfinder`, `httpx`, `gobuster`, `ffuf`, … (vedi §31)

---

## 6. Avvio rapido

```bash
# 1. Clona e installa il backend
git clone <repo> Hackfred
cd Hackfred
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 2. Configura
cp .env.example .env
# modifica .env: LLM_PROVIDER, LLM_BASE_URL, LLM_API_KEY, modelli

# 3. Avvia il provider LLM (esempio Ollama)
ollama serve
ollama pull gpt-oss:20b-16k

# 4. Avvia il backend
cd backend && uvicorn app.main:app --host 127.0.0.1 --port 8000

# 5. Avvia la TUI
cd ../tui && bun install && bun run dev
```

Per usare **llama.cpp** con un modello locale (es. Inkling-2-Mini):

```bash
~/.llama-app/llama serve \
  -hf unsloth/Inkling-2-Mini-GGUF:UD-Q3_K_XL \
  --device none -c 32768 \
  --alias inkling-2-mini --port 9931 --host 127.0.0.1
```

e in `.env`:

```env
LLM_PROVIDER=llama
LLM_BASE_URL=http://127.0.0.1:9931/v1
LLM_API_KEY=sk-no-key
LLM_TOOLS_MODEL=inkling-2-mini
HUNT_MODEL=inkling-2-mini
CURATION_MODEL=inkling-2-mini
FAST_CAPTURE_MODEL=inkling-2-mini
```

Se un modello non è disponibile sul provider selezionato, il backend non si avvia
e stampa l'elenco dei modelli mancanti.


---

---

## 7. Riferimento configurazione

Tutte le impostazioni sono lette dall'ambiente **all'avvio del processo** (tramite
`os.getenv` a livello di classe in `backend/app/config.py`). Il backend carica
anche automaticamente il `.env` alla radice del repository tramite
`python-dotenv`; le variabili già esportate nella shell hanno la precedenza sul
file.

Un riferimento completo di ogni variabile è fornito come `.env.example` alla
radice del repository (224 variabili, raggruppate per prefisso, con default
integrati). Copialo in `.env` e adatta i valori. La TUI mantiene un file
proprio, più piccolo, in `tui/.env`.

### 7.1 Core

| Variabile | Predefinito | Significato |
|---|---|---|
| `HACKFRED_PASSWORD` | `hackfred` | Password di login. **Cambiala.** |
| `AUTH_TOKEN_TTL_SECONDS` | `43200` (12 h) | Durata del bearer token. |
| `BACKEND_HOST` | `0.0.0.0` | Indirizzo di bind. Usa `127.0.0.1` per solo locale. |
| `BACKEND_PORT` | `8089` | Porta HTTP del backend. |
| `CHAT_TURN_TIMEOUT_SECONDS` | `90` | Timeout risposta turno chat; il turno continua in background. |
| `UPLOAD_DIR` | `backend/app/storage/uploads` | File caricati. |
| `DB_PATH` | `backend/app/storage/assistant.db` | Database SQLite. |
| `EVENT_LOG_PATH` | `backend/app/storage/event_log.jsonl` | Log eventi append-only. |
| `HEALTH_CHECK_TIMEOUT_SECONDS` | `3.0` | Timeout probe LLM per `/health`. |

### 7.2 Profili LLM

Hackfred usa più profili così analisi, ragionamento hunt e giudizi economici
possono puntare a modelli/finestre di contesto diversi.

| Variabile | Predefinito | Significato |
|---|---|---|
| `LLM_BASE_URL` | `http://localhost:11434/v1` | Base URL OpenAI-compatible. |
| `LLM_API_KEY` | `ciao` | API key (Ollama la ignora). |
| `LLM_PROVIDER` | `ollama` | Provider attivo: `ollama`, `llama` (alias `llamacpp`/`llama.cpp`), `openai`, `auto`. Controlla il formato dei parametri di generazione. |
| `LLM_TEMPERATURE` | `0.2` | Temperatura default globale. |
| `LLM_MODEL` | — | Modello di fallback per profili senza modello esplicito. |
| `LLM_TOOLS_MODEL` | `gpt-oss:20b-16k` | Chat tool-calling/operatore. |
| `LLM_ANALYSIS_MODEL` | `gpt-oss:20b-16k` | Analisi dump/operazioni. |
| `LLM_JS_ANALYSIS_MODEL` | `gpt-oss:20b-16k` | Analisi JavaScript. |
| `HUNT_MODEL` | `gpt-oss:20b-32k` | Loop di hunt (sovrascrivibile da env). |
| `LLM_OPS_ANALYSIS_MODEL` | `gpt-oss:20b-16k` | Analisi risultati operazioni. |
| `LLM_PAYLOAD_MODEL` | `gpt-oss:20b-16k` | Istanziazione payload. |
| `CURATION_MODEL` | `gpt-oss:20b-16k` | Curation (sovrascrivibile da env). |
| `FAST_CAPTURE_MODEL` | `gpt-oss:20b-16k` | Fast capture (sovrascrivibile da env). |
| `LLM_VERDICT_MODEL` | `gpt-oss:20b-16k` | Verdetto chain/hop. |
| `LLM_MICRO_JUDGE_MODEL` | `qwen2.5:1.5b` | Ensemble micro-judge economico. |
| `*_NUM_CTX` | per profilo | Finestra di contesto per profilo. |
| `*_REQUEST_TIMEOUT_SECONDS` | per profilo | Timeout richiesta per profilo. |

Knob anti-loop del reasoning: `LLM_REASONING_MAX_CHARS`,
`LLM_REASONING_LOOP_MAX_RETRIES`, `LLM_GENERATION_RESERVE_TOKENS`,
`LLM_CONTEXT_CHARS_PER_TOKEN`, `LLM_CONTEXT_SLIDING_WINDOW_K`.

Modello di escalation opzionale: `ESCALATION_ENABLED`, `ESCALATION_MODEL`,
`ESCALATION_BASE_URL`, `ESCALATION_API_KEY`, `ESCALATION_TIMEOUT_SECONDS`,
`ESCALATION_NUM_CTX`, `ESCALATION_NUM_PREDICT`, `ESCALATION_TEMPERATURE`.

### 7.3 Loop di hunt

| Variabile | Predefinito | Significato |
|---|---|---|
| `MAX_CONCURRENT_HUNTS` | `3` | Hunt concorrenti. |
| `MAX_CONCURRENT_HUNT_LLM_TURNS` | `1` | Chiamate LLM hunt concorrenti. |
| `HUNT_MAX_ITERATIONS_PER_SEGMENT` | `40` | Iterazioni prima di un boundary di checkpoint. |
| `HUNT_CHECKPOINT_EVERY_ITERATIONS` | `10` | Frequenza checkpoint. |
| `HUNT_CHECKPOINT_TOKEN_THRESHOLD` | `10000` | Trigger checkpoint basato su token. |
| `HUNT_BATCH_MAX_TARGETS` | `8` | Max candidati in un test batch proposto. |
| `HUNT_PENDING_ANALYSIS_BATCH_SIZE` | `3` | Dimensione batch analisi pendenti. |
| `HUNT_TOOL_RESULT_MAX_CHARS` | `10000` | Troncamento output tool nel contesto hunt. |
| `HUNT_SOFT_COMPRESS_RATIO` | `0.65` | Soglia soft-compressione contesto. |
| `HUNT_PRIORITY_REMINDER_EVERY_ITERATIONS` | `3` | Cadenza reminder priorità. |

### 7.4 Strumenti e sandbox

| Variabile | Predefinito | Significato |
|---|---|---|
| `TOOL_TIMEOUT_SECONDS` | `2000` | Timeout per scansioni manuali e chiamate tool generiche. |
| `TOOL_BACKED_HOP_TIMEOUT_SECONDS` | `600` | Timeout hop di chain basato su tool. |
| `SQLMAP_TIMEOUT_SECONDS` | `900` | Timeout hop `sqlmap`. |
| `NUCLEI_TIMEOUT_SECONDS` | `300` | Timeout hop `nuclei`. |
| `TOOL_SANDBOX_MEMORY_MAX` | `2G` | Cap memoria per sandbox `systemd-run`. |
| `TOOL_BACKED_HOP_KILL_POLL_SECONDS` | `2.0` | Intervallo polling kill. |
| `SQLMAP_MAX_RISK` | `1` | Cap hard su `--risk`. |
| `SQLMAP_MAX_LEVEL` | `3` | Cap hard su `--level`. |
| `SQLMAP_MAX_THREADS` | `3` | Cap hard su thread. |
| `NUCLEI_MAX_RATE_LIMIT` | `20` | Cap hard rate limit nuclei. |
| `NUCLEI_MAX_CONCURRENCY` | `5` | Cap hard concorrenza nuclei. |
| `TOOL_RESULT_MAX_CHARS` | `40000` | Max risultato tool memorizzato/passato all'analisi. |
| `RATE_LIMIT_MAX_CALLS` | `3` | Rate limit per strumenti costosi. |
| `RATE_LIMIT_WINDOW_SECONDS` | `120` | Finestra rate-limit. |

### 7.5 Sicurezza e scope

| Variabile | Predefinito | Significato |
|---|---|---|
| `SCOPE_ENFORCEMENT_ENABLED` | `1` | `0` per disabilitare (solo debug). |
| `IDENTITY_INJECTION_ENABLED` | `1` | Inietta cookie/header identità note. |
| `OOB_CALLBACK_DOMAIN` | vuoto | Dominio callback out-of-band. |
| `OOB_CALLBACK_SCHEME` | `http` | Scheme callback. |
| `OOB_CALLBACK_HEALTH_PATH` | `/__hackfred_oob_health__` | Path health callback. |
| `OOB_CALLBACK_TOKEN_SECRET` | vuoto | Segreto firma token callback. |
| `OOB_CALLBACK_POLL_INTERVAL_SECONDS` | `2.0` | Intervallo polling callback. |
| `OOB_CALLBACK_DEFAULT_WAIT_SECONDS` | `30.0` | Attesa OOB default. |

### 7.6 Directory e integrazioni

| Variabile | Predefinito | Significato |
|---|---|---|
| `MCP_DIR` | `<repo>/mcp` | Cartella server MCP. |
| `PIPELINES_DIR` | `<repo>/pipelines` | Cartella pipeline YAML. |
| `SECLISTS_DIR` | `~/SecLists` | Root SecLists (usato da alias wordlist). |
| `DIRSEARCH_DEFAULT_WORDLIST` | `/usr/share/wordlists/dirsearch/db/dicc.txt` | Override wordlist default dirsearch. |
| `NUCLEI_TEMPLATES_DIR` | auto-detect | Root template nuclei. |
| `BROWSER_TOOL_SCREENSHOT_DIR` | subdir storage | Screenshot browser. |
| `BROWSER_TOOL_ACTION_TIMEOUT_SECONDS` | `10.0` | Timeout per azione. |
| `BROWSER_TOOL_MAX_ACTIONS` | `25` | Max azioni browser per chiamata. |
| `BROWSER_TOOL_SCREENSHOT_INTERVAL_SECONDS` | `5.0` | Intervallo screenshot. |

**Importante:** il default di `SECLISTS_DIR` è un path hard-coded della macchina
dell'autore. Sulla tua macchina esportalo esplicitamente:

```bash
export SECLISTS_DIR="$HOME/SecLists"
```

### 7.7 Fast capture e analisi massiva

| Variabile | Predefinito | Significato |
|---|---|---|
| `FAST_CAPTURE_DIR` | `backend/app/storage/fast_capture` | Directory catture osservata. |
| `FAST_CAPTURE_POLL_INTERVAL_SECONDS` | `5.0` | Intervallo polling directory. |
| `FAST_CAPTURE_QUIET_SECONDS` | `2.0` | Attesa file stabile. |
| `FAST_CAPTURE_MAX_FILE_BYTES` | `2000000` | Dimensione max file cattura. |
| `FAST_CAPTURE_OPERATOR_HOME` | vuoto | Home operatore per path catture. |
| `FAST_CAPTURE_ANALYSIS_MAX_ITERATIONS` | `4` | Iterazioni agente analisi. |
| `FAST_CAPTURE_ANALYSIS_MAX_CHARS` | `20000` | Max caratteri analizzati. |
| `FAST_CAPTURE_MAX_RETRIES` | `5` | Retry analisi. |
| `FAST_CAPTURE_AGENT_POLL_INTERVAL_SECONDS` | `5.0` | Intervallo polling agente. |
| `OPS_ANALYSIS_BATCH_SIZE` | `4` | Risultati operazioni per batch analisi. |

### 7.8 Funzionalità opzionali (default off)

Switch conservativi; lasciali off a meno che tu non capisca le conseguenze:

| Variabile | Predefinito | Funzionalità |
|---|---|---|
| `TRIAGE_RECON_ENABLED` | `0` | Pass triage recon su segnali dump. |
| `DUMP_SIGNALS_ENABLED` | `0` | Estrazione deterministica segnali dump. |
| `PROBES_ENABLED` | `0` | Engine probe attivi. |
| `DETERMINISTIC_PROPOSALS_ENABLED` | `0` | Proposte chain deterministiche. |
| `PROPOSAL_REVIEW_ENABLED` | `0` | Review LLM delle proposte deterministiche. |
| `SINTESI_CHECKPOINT_ENABLED` | `0` | Checkpoint sintetizzati. |
| `TECHNIQUE_LIBRARY_STRICT` | `0` | Fallisce all'avvio su errori tecniche. |
| `TECHNIQUE_AUTO_QUARANTINE_ENABLED` | `1` | Auto-quarantena tecniche fallite. |

---

## 8. Autenticazione

Una password e bearer token in memoria.

### Login

```bash
curl -s -X POST http://127.0.0.1:8089/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"password":"hackfred"}'
# {"token":"...","expires_at":1700000000.0}
```

### Uso del token

Header:

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8089/health
```

oppure query string (necessaria per `/docs`, download e WebSocket):

```bash
curl "http://127.0.0.1:8089/health?token=$TOKEN"
```

WebSocket:

```
ws://127.0.0.1:8089/ws?token=$TOKEN
```

### Regole

- Solo `POST /auth/login` e CORS `OPTIONS` sono esenti.
- Tutto il resto, inclusi `/docs`, `/openapi.json` e download file, richiede un
  token valido.
- I token sono solo in memoria: riavviare il backend li invalida tutti.
- Documentazione FastAPI: `http://127.0.0.1:8089/docs?token=$TOKEN`.

### Auto-login TUI

Imposta `PENTEST_PASSWORD` in `tui/.env` per saltare la schermata di login. La
TUI rinnova anche il token automaticamente su `401`.

```dotenv
PENTEST_BACKEND_URL=http://127.0.0.1:8089
PENTEST_PASSWORD=choose-a-strong-password
```

---

