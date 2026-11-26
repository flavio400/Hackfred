from __future__ import annotations

import logging
from typing import Callable, Optional

from .chain_approval import approve_chain, deny_chain
from .models import Chain, ChainBatch, ChainBatchStatus, ChainBudget, ChainStatus, new_id

logger = logging.getLogger("hackfred.batch_approval")

SplitStrategy = Callable[[ChainBudget, int], "list[ChainBudget]"]


class BatchApprovalError(ValueError):
    pass


def _validate_chain_ids_shape(chain_ids: list[str]) -> None:
    if not chain_ids:
        raise BatchApprovalError(
            "batch_approval: chain_ids è vuota - un batch deve contenere "
            "almeno una Chain"
        )

    if len(set(chain_ids)) != len(chain_ids):
        duplicates = sorted({c for c in chain_ids if chain_ids.count(c) > 1})
        raise BatchApprovalError(
            f"batch_approval: chain_ids contiene id duplicati: "
            f"{duplicates!r} - ogni Chain del batch va elencata una sola "
            f"volta"
        )


def _validate_all_proposed(chain_ids: list[str], store) -> list[Chain]:
    chains: list[Chain] = []
    problems: list[str] = []

    for chain_id in chain_ids:
        chain = store.get_chain(chain_id)
        if chain is None:
            problems.append(f"{chain_id!r}: Chain non trovata")
            continue
        if chain.status != ChainStatus.PROPOSED:
            problems.append(
                f"{chain_id!r}: status attuale {chain.status.value!r}, "
                f"non 'proposed'"
            )
            continue
        chains.append(chain)

    if problems:
        raise BatchApprovalError(
            "approve_batch: batch rifiutato per intero (nessuna approvazione "
            "parziale) - " + "; ".join(problems)
        )

    return chains


def _split_budget_evenly(aggregate_budget: ChainBudget, n: int) -> list[ChainBudget]:
    per_chain_max_requests: Optional[int] = None
    if aggregate_budget.max_requests is not None:
        per_chain_max_requests = aggregate_budget.max_requests // n
        if per_chain_max_requests <= 0:
            raise BatchApprovalError(
                f"approve_batch: aggregate_budget.max_requests="
                f"{aggregate_budget.max_requests!r} suddiviso equamente fra "
                f"{n} chain produce una quota <= 0 per ciascuna - alza "
                f"aggregate_budget o riduci il numero di chain_ids nel batch"
            )

    per_chain_max_duration: Optional[float] = None
    if aggregate_budget.max_duration_seconds is not None:
        per_chain_max_duration = aggregate_budget.max_duration_seconds / n
        if per_chain_max_duration <= 0:
            raise BatchApprovalError(
                f"approve_batch: aggregate_budget.max_duration_seconds="
                f"{aggregate_budget.max_duration_seconds!r} suddiviso "
                f"equamente fra {n} chain produce una quota <= 0 per "
                f"ciascuna - alza aggregate_budget o riduci il numero di "
                f"chain_ids nel batch"
            )

    return [
        ChainBudget(
            max_requests=per_chain_max_requests,
            max_duration_seconds=per_chain_max_duration,
        )
        for _ in range(n)
    ]


def _rollback_approved(approved_chain_ids: list[str], store) -> None:
    for chain_id in approved_chain_ids:
        store.remove_from_chain_execution_queue(chain_id)
        reverted = store.update_chain_status(chain_id, ChainStatus.PROPOSED)
        if reverted is None:
            logger.warning(
                "approve_batch: rollback di %s non riuscito (Chain non più "
                "presente nello store) - proseguo col rollback delle altre "
                "Chain già approvate in questo batch",
                chain_id,
            )


def _validate_split_and_approve_all(
    chain_ids: list[str],
    aggregate_budget: ChainBudget,
    store,
    split_strategy: SplitStrategy,
) -> None:
    
    _validate_chain_ids_shape(chain_ids)

    _validate_all_proposed(chain_ids, store)

    per_chain_budgets = split_strategy(aggregate_budget, len(chain_ids))
    if len(per_chain_budgets) != len(chain_ids):
        raise BatchApprovalError(
            f"batch_approval: split_strategy ha prodotto "
            f"{len(per_chain_budgets)} quote per {len(chain_ids)} "
            f"chain_ids - contratto violato, nessuna Chain approvata"
        )

    approved_so_far: list[str] = []
    for chain_id, per_chain_budget in zip(chain_ids, per_chain_budgets):
        try:
            approve_chain(chain_id, budget=per_chain_budget, store=store)
        except Exception as exc:
            _rollback_approved(approved_so_far, store)
            raise BatchApprovalError(
                f"batch_approval: approvazione fallita su {chain_id!r} "
                f"({exc}) - rollback eseguito su {approved_so_far!r}, "
                f"nessuna Chain di questo batch resta APPROVED"
            ) from exc
        approved_so_far.append(chain_id)


def approve_batch(
    chain_ids: list[str],
    aggregate_budget: ChainBudget,
    store=None,
    split_strategy: SplitStrategy = _split_budget_evenly,
) -> ChainBatch:
    
    if store is None:
        from .store import store as _default_store

        store = _default_store

    _validate_split_and_approve_all(chain_ids, aggregate_budget, store, split_strategy)

    batch = ChainBatch(
        id=new_id("chain_batch"),
        chain_ids=list(chain_ids),
        status=ChainBatchStatus.APPROVED,
        aggregate_budget=aggregate_budget,
    )
    store.add_chain_batch(batch)
    return batch


def propose_batch(
    chain_ids: list[str],
    aggregate_budget: ChainBudget,
    store=None,
) -> ChainBatch:
    
    if store is None:
        from .store import store as _default_store

        store = _default_store

    _validate_chain_ids_shape(chain_ids)
    _validate_all_proposed(chain_ids, store)

    batch = ChainBatch(
        id=new_id("chain_batch"),
        chain_ids=list(chain_ids),
        status=ChainBatchStatus.PROPOSED,
        aggregate_budget=aggregate_budget,
    )
    store.add_chain_batch(batch)
    return batch


def approve_proposed_batch(batch_id: str, store=None) -> ChainBatch:
    if store is None:
        from .store import store as _default_store

        store = _default_store

    batch = store.get_chain_batch(batch_id)
    if batch is None:
        raise BatchApprovalError(
            f"approve_proposed_batch: ChainBatch {batch_id!r} non trovato"
        )
    if batch.status != ChainBatchStatus.PROPOSED:
        raise BatchApprovalError(
            f"approve_proposed_batch: ChainBatch {batch_id!r} ha status "
            f"{batch.status.value!r}, non 'proposed' - un batch già "
            f"risolto non si ri-approva"
        )

    _validate_split_and_approve_all(
        batch.chain_ids, batch.aggregate_budget, store, _split_budget_evenly
    )

    updated = store.update_chain_batch_status(batch_id, ChainBatchStatus.APPROVED)
    if updated is None:
        logger.warning(
            "approve_proposed_batch: update_chain_batch_status su %s non "
            "riuscito (ChainBatch non più presente nello store) dopo che "
            "le sue Chain membro erano già state approvate con successo",
            batch_id,
        )
        raise BatchApprovalError(
            f"approve_proposed_batch: ChainBatch {batch_id!r} non più "
            f"presente nello store al momento di scriverne l'esito - le "
            f"sue Chain membro sono comunque APPROVED"
        )
    return updated


def _rollback_denied(denied_chain_ids: list[str], store) -> None:
    for chain_id in denied_chain_ids:
        reverted = store.update_chain_status(
            chain_id, ChainStatus.PROPOSED, failure_reason=""
        )
        if reverted is None:
            logger.warning(
                "deny_proposed_batch: rollback di %s non riuscito (Chain non "
                "più presente nello store) - proseguo col rollback delle "
                "altre Chain già rifiutate in questo batch",
                chain_id,
            )


def deny_proposed_batch(batch_id: str, reason: str = "", store=None) -> ChainBatch:
    if store is None:
        from .store import store as _default_store

        store = _default_store

    batch = store.get_chain_batch(batch_id)
    if batch is None:
        raise BatchApprovalError(
            f"deny_proposed_batch: ChainBatch {batch_id!r} non trovato"
        )
    if batch.status != ChainBatchStatus.PROPOSED:
        raise BatchApprovalError(
            f"deny_proposed_batch: ChainBatch {batch_id!r} ha status "
            f"{batch.status.value!r}, non 'proposed' - un batch già "
            f"risolto non si rifiuta"
        )

    _validate_chain_ids_shape(batch.chain_ids)
    _validate_all_proposed(batch.chain_ids, store)

    denied_so_far: list[str] = []
    for chain_id in batch.chain_ids:
        try:
            deny_chain(chain_id, reason=reason, store=store)
        except Exception as exc:
            _rollback_denied(denied_so_far, store)
            raise BatchApprovalError(
                f"batch_approval: rifiuto fallito su {chain_id!r} ({exc}) - "
                f"rollback eseguito su {denied_so_far!r}, nessuna Chain di "
                f"questo batch resta FAILED"
            ) from exc
        denied_so_far.append(chain_id)

    updated = store.update_chain_batch_status(batch_id, ChainBatchStatus.FAILED)
    if updated is None:
        logger.warning(
            "deny_proposed_batch: update_chain_batch_status su %s non "
            "riuscito (ChainBatch non più presente nello store) dopo che le "
            "sue Chain membro erano già state rifiutate con successo",
            batch_id,
        )
        raise BatchApprovalError(
            f"deny_proposed_batch: ChainBatch {batch_id!r} non più presente "
            f"nello store al momento di scriverne l'esito - le sue Chain "
            f"membro sono comunque FAILED"
        )
    return updated
