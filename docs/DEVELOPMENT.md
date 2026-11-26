# Sviluppo, test, limitazioni note e roadmap

> Sviluppo, test, limitazioni note e roadmap

## 35. Sviluppo e test

```bash
cd backend
.venv/bin/python -m pytest app/tests -q
```

- `.venv` (backend) e `.venv2` (root) sono indipendenti.
- Installa `requirements.txt` nell'interprete usato.
- `TECHNIQUE_LIBRARY_STRICT=1` per fallire su errori di tecniche in CI.

---

## 36. Limitazioni note e roadmap

- Nessun frontend web: solo TUI.
- Modelli fissi `HUNT_MODEL`/`CURATION_MODEL`/`FAST_CAPTURE_MODEL` sovrascrivibili
  via env ma con default storici.
- `SECLISTS_DIR` default hard-coded al path dell'autore.
- Contesto `num_ctx` allineato manualmente tra config e server LLM.

---

*Hackfred — operator-driven pentest assistant. Authorized testing only.*
