# Evidence bundle, report, libreria tecniche e coverage

> Evidence bundle, report, libreria tecniche e coverage

## 15. Evidence bundle e report

- Un finding viene emesso **solo** per una chain `CONFIRMED` con un evidence
  bundle valido.
- **Regola letterale: nessuna evidenza → nessun finding.**
- Report in JSON + Markdown, debrief per hunt.
- Export evidence bundle come ZIP.

---

## 16. Libreria tecniche e draft

- Libreria YAML di tecniche, con statistiche per tecnica.
- Report di caricamento, override del path, reload.
- **Draft**: propose/accept/reject di nuove tecniche.
- **Auto-quarantena** delle tecniche che falliscono ripetutamente.
- `TECHNIQUE_LIBRARY_STRICT=1` fa fallire l'avvio su errori di caricamento.

---

## 17. Coverage e digest

- Proposte di coverage e stato coverage.
- Health e diversity scoring delle tecniche.
- Digest runs periodici (job schedulato).

---

