# Tutorial e troubleshooting

> Tutorial e troubleshooting

## 32. Tutorial

Vedi la directory `docs/` e gli esempi in `pipelines/` e `backend/app/techniques.yaml`.

---

## 33. Troubleshooting

| Problema | Causa probabile | Soluzione |
|---|---|---|
| TUI `● offline` | mismatch porta backend | imposta `PENTEST_BACKEND_URL=http://127.0.0.1:8089` o `BACKEND_PORT=8000` |
| `model not found` all'avvio | modello non presente sul provider | allinea `LLM_*_MODEL` / `HUNT_MODEL` / ecc. al provider |
| Provider irraggiungibile | URL/porta errati | verifica `LLM_BASE_URL` e che il server sia avviato |
| Avvio fallito (provider) | `LLM_PROVIDER` invalido o modello mancante | controlla `.env` |
| Scope blocca tutto | scope troppo restrittivo | rivedi scope in TUI/API |
| Chain senza finding | nessun evidence bundle confermato | raccogli evidenze prima di riportare |


---

