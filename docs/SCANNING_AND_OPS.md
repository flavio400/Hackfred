# Scansioni manuali, coda operazioni, scope e identità

> Scansioni manuali, coda operazioni, scope e identità

## 21. Scansioni manuali

Esecuzione diretta di binari di ricognizione/offensivi con UI a form, polling
live e cancellazione. Nessun LLM e nessuna coda di approvazione. Utile per
ricognizione rapida fuori dal loop di hunt.

---

## 22. Coda operazioni

Le operazioni attive (tool call, hop di chain) passano per una coda di
approvazione. L'operatore approva/nega; il kill-switch globale (`Ctrl+K`)
ferma chain e batch in corso.

---

## 23. Scope

Enforcement di dominio/sottodominio/CIDR su ogni strumento di rete. Configurabile
via TUI o API. `SCOPE_ENFORCEMENT_ENABLED=0` disabilita (solo debug).

---

## 24. Identità e cookie di sessione

- Identità nominate con header/cookie.
- Cookie di sessione globale.
- Toggle di iniezione per hunt.
- `IDENTITY_INJECTION_ENABLED=1` (default) abilita l'iniezione.

---

