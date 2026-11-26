# Modello di sicurezza

> Modello di sicurezza

## 34. Modello di sicurezza

- **Solo test autorizzati.** Hackfred lancia strumenti reali; l'operatore è
  responsabile.
- **Scope come guardrail**, non come sistema di permessi.
- **Approvazione esplicita** per azioni attive (operazioni, chain, test batch).
- **Sandbox** per `sqlmap`/`nuclei` via `systemd-run` (Linux).
- **Hard cap** su parametri pericolosi di sqlmap/nuclei.
- **Nessuna telemetria** in uscita salvo configurazione.
- **Token in memoria**: riavvio invalida tutto.

---

