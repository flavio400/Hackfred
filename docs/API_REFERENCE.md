# Riferimento API HTTP, storage, modello dati e binari esterni

> Riferimento API HTTP, storage, modello dati e binari esterni

## 29. Riferimento API HTTP

Tutti gli endpoint (eccetto `/auth/login` e CORS `OPTIONS`) richiedono token.

Esempi:

```bash
# health
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8089/health

# lista hunt
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8089/hunts

# avvio hunt
curl -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  http://127.0.0.1:8089/hunts -d '{"target":"https://example.com"}'
```

Documentazione interattiva: `http://127.0.0.1:8089/docs?token=$TOKEN`.

---

## 30. Storage e modello dati

- **SQLite** (`DB_PATH`): stato applicativo, hunt, chain, operazioni, identità.
- **JSONL** (`EVENT_LOG_PATH`): log eventi append-only.
- **File**: upload, evidence bundle, screenshot, report.

Tutto è locale; nessuna telemetria esce dalla macchina salvo configurazione
esplicita.

---

## 31. Binari esterni

Lista (non esaustiva) dei binari usati:

`nmap`, `dig`, `nc`, `subfinder`, `httpx`, `naabu`, `katana`, `nuclei`,
`dirsearch`, `sqlmap`, `trufflehog`, `gobuster`, `ffuf`, `feroxbuster`, ….

Installazione:

```bash
./install-binaries.sh --with-seclists
```

Su macOS alcuni binari vanno installati via Homebrew. Su Windows usare WSL2.

---

