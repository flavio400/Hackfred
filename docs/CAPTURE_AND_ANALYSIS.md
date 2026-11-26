# Fast capture, analisi massiva, eventi/websocket, health e profili LLM

> Fast capture, analisi massiva, eventi/websocket, health e profili LLM

## 25. Fast capture

Osserva una directory di traffico HTTP catturato, lo ingerisce ed esegue un
agente di analisi in background. Configurabile via `FAST_CAPTURE_*`.

---

## 26. Analisi massiva

Analizza ricorsivamente una directory di dump con pausa/ripresa/stop. Utile per
grandi quantità di dump HTTP/JS.

---

## 27. Eventi e WebSocket

- Log eventi JSONL append-only (`EVENT_LOG_PATH`).
- Feed REST eventi.
- Broadcast live via WebSocket (`/ws?token=...`).

Tipi di evento: `llm_call_start/end`, `hunt_*`, `chain_*`, `tool_*`, ecc.


---

## 28. Health e profili LLM

`GET /health` restituisce lo stato dei profili LLM: per ogni profilo modello,
base URL, raggiungibilità. Se un modello non è disponibile sul provider
configurato, il profilo risulta `reachable: false`.

All'avvio, Hackfred valida che il provider sia raggiungibile e che tutti i
modelli dei profili siano presenti; in caso contrario il backend non si avvia.

Profili: `tools`, `analysis`, `js_analysis`, `ops_analysis`, `hunt`, `payload`,
`curation`, `fast_capture`, `verdict`, `micro_judge` (+ `escalation` se abilitata).

---

