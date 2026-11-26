"""
PATCH a store.py (v. prompt 20) per il nuovo prompt: "coda di esecuzione"
delle Chain approvate, da cui il gruppo D (replay_harness/orchestratore di
Fase 2) pesca per processarle una alla volta.

Non è un file a sé stante da importare: è la lista dei blocchi da
incollare dentro la classe Store esistente (store.py), nei punti indicati.
Tenuto separato da chain_approval.py perché la coda è STATO dello store
(deve sopravvivere a un riavvio, stesso principio di tutto il resto di
questo Store), mentre chain_approval.py è logica applicativa che usa
questo stato - stessa separazione già vista fra planner.py (logica) e i
metodi CRUD "chains"/"capability graph" di store.py (stato).

=== 1. import ===
Nessun nuovo import di modello richiesto: la coda è una semplice
list[str] di Chain.id, non una nuova entità Pydantic.

=== 2. __init__: nuovo campo, PERSISTITO ===
Da aggiungere accanto a self.chains (stesso blocco "chains (catene
multi-hop persistite...)"):

    # Coda FIFO di Chain.id APPROVATE in attesa di essere consumate
    # dall'harness di esecuzione (replay_harness.execute_chain, gruppo D).
    # Contiene SOLO id, mai oggetti Chain embeddati: la Chain resta
    # l'unica fonte di verità (self.chains), la coda è solo l'ORDINE in
    # cui vanno processate - stesso principio di HuntRun.pending_operation_ids
    # (lista di id, non di entità). PERSISTITA (vedi persist()/_load()):
    # un riavvio del backend a metà coda non deve far perdere le Chain già
    # approvate e in attesa di esecuzione, stesso principio di persistenza
    # totale già applicato al resto dello store.
    self.chain_execution_queue: list[str] = []

=== 3. _load(): ricaricare la coda ===
Da aggiungere nel blocco try, accanto a self.scope_targets/self.chains:

    self.chain_execution_queue = list(data.get("chain_execution_queue", []))

=== 4. persist(): scrivere la coda ===
Da aggiungere nel dict passato a json.dump, accanto a "chains":

    "chain_execution_queue": list(self.chain_execution_queue),

=== 5. nuovi metodi, da aggiungere subito dopo upsert_chain_from_candidate
    (fine della sezione "chains") ===

    def enqueue_chain_for_execution(self, chain_id: str) -> None:
        \"\"\"Accoda chain_id in fondo alla coda di esecuzione (FIFO - il
        gruppo D la consuma in ordine di approvazione, non per score: lo
        score ha già deciso l'ordine di REVISIONE in list_chains, non
        l'ordine di ESECUZIONE, che è una decisione separata
        dell'operatore via l'ordine in cui approva). Idempotente: se
        chain_id è già in coda non viene duplicato, un doppio click su
        "approva" o un retry della richiesta HTTP non deve far eseguire
        la stessa Chain due volte in fila.

        Non valida che chain_id esista o sia nello status giusto: quella
        è responsabilità del chiamante (chain_approval.approve_chain),
        questo metodo è solo accodamento onesto, stesso principio di
        add_chain/add_capability_node."""
        with self._lock:
            if chain_id not in self.chain_execution_queue:
                self.chain_execution_queue.append(chain_id)
                self.persist()

    def dequeue_next_chain_for_execution(self) -> Optional[str]:
        \"\"\"Estrae (rimuove e ritorna) il PRIMO chain_id della coda, o
        None se vuota. Pensata per il loop del gruppo D: un worker chiama
        questo, risolve l'id con get_chain(), ed esegue
        replay_harness.execute_chain(chain) - se due worker chiamassero
        questo metodo concorrentemente (non il caso d'uso atteso,
        mono-operatore/mono-worker come il resto dello store, ma il lock
        lo rende comunque sicuro), ciascuno riceverebbe un id DIVERSO o
        None, mai lo stesso id due volte."""
        with self._lock:
            if not self.chain_execution_queue:
                return None
            chain_id = self.chain_execution_queue.pop(0)
            self.persist()
            return chain_id

    def list_chain_execution_queue(self) -> list[str]:
        \"\"\"Copia dell'ordine corrente della coda (per la UI: mostrare
        all'operatore cosa è in attesa e in che ordine verrà eseguito).
        Una copia, non la lista interna: il chiamante non deve poterla
        mutare bypassando enqueue/dequeue."""
        return list(self.chain_execution_queue)

    def remove_from_chain_execution_queue(self, chain_id: str) -> bool:
        \"\"\"Rimuove chain_id dalla coda se presente, SENZA eseguirlo:
        per il caso in cui l'operatore approvi per errore o voglia
        ritirare una Chain già in coda prima che l'harness la consumi
        (es. azione 'ritira dalla coda' in UI, fuori scope qui ma questo
        è il punto di gancio). Non tocca chain.status: quella è una
        decisione separata del chiamante (tipicamente, se si ritira
        un'approvazione, il chiamante vorrà anche riportare lo status a
        PROPOSED o a un altro stato esplicito - questo metodo fa solo la
        parte di coda)."""
        with self._lock:
            try:
                self.chain_execution_queue.remove(chain_id)
            except ValueError:
                return False
            self.persist()
            return True
