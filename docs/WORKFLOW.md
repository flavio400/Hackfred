# Workflow Fase 1/Fase 2, hunt, capability graph, chain e batch

> Workflow Fase 1/Fase 2, hunt, capability graph, chain e batch

## 11. Workflow: Fase 1 e Fase 2

**Fase 1 — Raccolta (passiva).** L'operatore carica dump, bundle JS, output di
scan. Hackfred estrae endpoint, parametri, tecnologie, segreti e crea nodi nel
grafo delle capability. Nessuna azione attiva viene eseguita.

**Fase 2 — Esecuzione (attiva).** L'hunt propone chain e test batch; l'operatore
approva/nega. I tool attivi girano solo dopo approvazione e/o secondo lo scope.

Il passaggio da Fase 1 a Fase 2 è esplicito e richiede approvazione
dell'operatore.

---

## 12. Hunt

Una hunt è un loop LLM che parte da un URL, un file o tutti i dati raccolti. Ad
ogni iterazione l'LLM propone la prossima azione; il livello deterministico la
valida, la sottopone a scope e (se attiva) la mette in coda di approvazione.

- **Checkpoint** ogni N iterazioni o soglia token.
- **Pausa/ripresa/stop** in qualsiasi momento.
- **Pipeline `hunt_start`** possono avviare hunt automatiche al bootstrap.
- **Telemetria** per hunt: chiamate LLM, token, tempi.

---

## 13. Grafo delle capability e sitemap

Il grafo delle capability modella cosa si sa fare su un target: nodi (endpoint,
parametri, tecnologie) e archi (relazioni). La sitemap elenca host ed endpoint
scoperti con filtri.

- Nodi creati automaticamente durante l'analisi.
- Usati dall'hunt per decidere le prossime azioni.
- Visualizzabili nella TUI (sezione Capability).

---

## 14. Chain, batch ed esecuzione Fase 2

- **Chain proposte**: sequenze multi-hop di exploit con punteggio.
- **Budget per chain**: limite di token/costi per chain.
- **Approva/nega/ferma** singola chain o intero batch.
- **Replay log**: ogni esecuzione è registrata e riproducibile.
- **Sessioni browser e screenshot** per chain che richiedono interazione web.
- **Evidence bundle**: raccolta content-addressed (hash) degli artefatti.

---

