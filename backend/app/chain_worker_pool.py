from __future__ import annotations

import asyncio
import logging
from typing import Optional

from .config import settings
from .models import ChainStatus
from .replay_harness import ChainEventCallback, execute_chain
from .store import store

logger = logging.getLogger(__name__)


class ChainWorkerPool:
    def __init__(self) -> None:
        self._stop_event = asyncio.Event()
        self._poll_task: Optional[asyncio.Task] = None

    def start(self, on_event: Optional[ChainEventCallback] = None) -> None:
        if self._poll_task is not None and not self._poll_task.done():
            logger.warning(
                "chain_worker_pool.start() chiamato con un poller già attivo: ignorato"
            )
            return
        self._stop_event = asyncio.Event()
        self._poll_task = asyncio.create_task(self._run_forever(on_event))

    def stop(self) -> None:
        self._stop_event.set()

    async def _run_forever(self, on_event: Optional[ChainEventCallback]) -> None:
        logger.info(
            "chain_worker_pool: avviato (max_concurrent_chain_executions=%d, "
            "poll_interval=%.1fs)",
            settings.max_concurrent_chain_executions,
            settings.chain_worker_poll_interval_seconds,
        )
        while not self._stop_event.is_set():
            claimed_any = False
            # applicato internamente dal metodo stesso) invece di
            while True:
                claimed = store.claim_next_chain_for_execution()
                if claimed is None:
                    break
                claimed_any = True
                chain_id, _host = claimed
                asyncio.create_task(self._run_claimed_chain(chain_id, on_event))

            if self._stop_event.is_set():
                break
            if not claimed_any:
                try:
                    await asyncio.wait_for(
                        self._stop_event.wait(),
                        timeout=settings.chain_worker_poll_interval_seconds,
                    )
                except asyncio.TimeoutError:
                    pass
        logger.info("chain_worker_pool: loop di polling terminato")

    async def _run_claimed_chain(
        self, chain_id: str, on_event: Optional[ChainEventCallback]
    ) -> None:
        
        try:
            chain = store.get_chain(chain_id)
            if chain is None:
                logger.error(
                    "chain_worker_pool: chain_id=%s claimata dalla coda ma non più "
                    "presente nello store - nessuna esecuzione, slot rilasciato",
                    chain_id,
                )
                return

            if chain.status != ChainStatus.APPROVED:
                logger.error(
                    "chain_worker_pool: chain_id=%s claimata dalla coda con "
                    "status=%r (atteso 'approved') - esecuzione RIFIUTATA, "
                    "nessuna chiamata a execute_chain. Non dovrebbe mai accadere "
                    "(l'unico ingresso in coda è chain_approval.approve_chain): "
                    "indica un bug nel percorso di accodamento, da investigare.",
                    chain_id,
                    chain.status.value,
                )
                return

            logger.info("chain_worker_pool: avvio esecuzione chain_id=%s", chain_id)
            try:
                await asyncio.to_thread(execute_chain, chain, on_event)
            except Exception:  # noqa: BLE001
                # ChainStatus.FAILED con failure_reason, mai un'eccezione
                # a questo livello è quindi SEMPRE inattesa (bug, errore di
                logger.exception(
                    "chain_worker_pool: eccezione non gestita eseguendo chain_id=%s",
                    chain_id,
                )
        finally:
            store.release_chain_execution(chain_id)


pool = ChainWorkerPool()
