from __future__ import annotations

from typing import Optional

from .models import Chain, ChainBudget, ChainStatus

try:
    from .chain_review import suggest_chain_budget as _suggest_chain_budget
except Exception:
    _suggest_chain_budget = None


class ChainApprovalError(ValueError):
    pass


def _resolve_budget(chain: Chain, operator_budget: Optional[ChainBudget]) -> ChainBudget:
    if operator_budget is not None:
        return operator_budget

    if _suggest_chain_budget is None:
        raise ChainApprovalError(
            "nessun budget fornito e chain_review.suggest_chain_budget non "
            "disponibile in questo deployment: passa un budget esplicito "
            "per approvare questa Chain"
        )
    return _suggest_chain_budget(chain)


def approve_chain(
    chain_id: str,
    budget: Optional[ChainBudget] = None,
    store=None,
) -> Chain:
    
    if store is None:
        from .store import store as _default_store

        store = _default_store

    chain = store.get_chain(chain_id)
    if chain is None:
        raise ChainApprovalError(f"Chain non trovata: {chain_id!r}")

    if chain.status != ChainStatus.PROPOSED:
        raise ChainApprovalError(
            f"Chain {chain_id!r} non è in stato 'proposed' (stato attuale: "
            f"{chain.status.value!r}) - solo una Chain proposed può essere "
            f"approvata da questa azione"
        )

    resolved_budget = _resolve_budget(chain, budget)

    updated = store.update_chain_status(
        chain_id, ChainStatus.APPROVED, budget=resolved_budget
    )
    if updated is None:
        raise ChainApprovalError(f"Chain non trovata: {chain_id!r}")

    store.enqueue_chain_for_execution(chain_id)

    try:
        store.record_operator_feedback(
            hunt_id=chain.hunt_id,
            kind="chain",
            ref_id=chain_id,
            decision="approved",
            target=getattr(chain.root_node, "target", "") if chain.nodes else "",
            subject_node_id=chain.nodes[0].id if chain.nodes else "",
            payload={
                "technique_ids": list(chain.technique_ids),
                "score": chain.score,
                "budget": resolved_budget.model_dump(),
            },
        )
    except Exception:  # noqa: BLE001 - segnale opzionale
        pass

    return updated


def deny_chain(
    chain_id: str,
    reason: str = "",
    store=None,
) -> Chain:
    
    if store is None:
        from .store import store as _default_store

        store = _default_store

    chain = store.get_chain(chain_id)
    if chain is None:
        raise ChainApprovalError(f"Chain non trovata: {chain_id!r}")

    if chain.status != ChainStatus.PROPOSED:
        raise ChainApprovalError(
            f"Chain {chain_id!r} non è in stato 'proposed' (stato attuale: "
            f"{chain.status.value!r}) - solo una Chain proposed può essere "
            f"rifiutata da questa azione"
        )

    failure_reason = "operator_denied" + (f": {reason}" if reason else "")

    updated = store.update_chain_status(
        chain_id, ChainStatus.FAILED, failure_reason=failure_reason
    )
    if updated is None:
        raise ChainApprovalError(f"Chain non trovata: {chain_id!r}")

    try:
        store.record_operator_feedback(
            hunt_id=chain.hunt_id,
            kind="chain",
            ref_id=chain_id,
            decision="denied",
            reason=reason,
            target=getattr(chain.root_node, "target", "") if chain.nodes else "",
            subject_node_id=chain.nodes[0].id if chain.nodes else "",
            payload={"technique_ids": list(chain.technique_ids), "score": chain.score},
        )
    except Exception:  # noqa: BLE001 - segnale opzionale
        pass

    return updated


def list_execution_queue(store=None) -> list[Chain]:
    if store is None:
        from .store import store as _default_store

        store = _default_store

    chains = []
    for chain_id in store.list_chain_execution_queue():
        chain = store.get_chain(chain_id)
        if chain is not None:
            chains.append(chain)
    return chains
