from __future__ import annotations

from typing import Optional

from .models import TechniqueDraft, TechniqueDraftStatus


class TechniqueDraftReviewError(ValueError):
    pass


def _require_proposed(draft: TechniqueDraft) -> None:
    if draft.status != TechniqueDraftStatus.PROPOSED:
        raise TechniqueDraftReviewError(
            f"TechniqueDraft {draft.id!r} non è in stato 'proposed' (stato "
            f"attuale: {draft.status.value!r}) - solo un draft proposed può "
            f"essere accettato o rifiutato da questa azione"
        )


def accept_technique_draft(draft_id: str, store=None) -> TechniqueDraft:
    if store is None:
        from .store import store as _default_store

        store = _default_store

    draft = store.get_technique_draft(draft_id)
    if draft is None:
        raise TechniqueDraftReviewError(f"TechniqueDraft non trovato: {draft_id!r}")

    _require_proposed(draft)

    updated = store.set_technique_draft_review(draft_id, TechniqueDraftStatus.ACCEPTED)
    if updated is None:
        raise TechniqueDraftReviewError(f"TechniqueDraft non trovato: {draft_id!r}")
    return updated


def reject_technique_draft(
    draft_id: str, reason: str = "", store=None
) -> TechniqueDraft:
    
    if store is None:
        from .store import store as _default_store

        store = _default_store

    draft = store.get_technique_draft(draft_id)
    if draft is None:
        raise TechniqueDraftReviewError(f"TechniqueDraft non trovato: {draft_id!r}")

    _require_proposed(draft)

    updated = store.set_technique_draft_review(
        draft_id, TechniqueDraftStatus.REJECTED, reject_reason=reason
    )
    if updated is None:
        raise TechniqueDraftReviewError(f"TechniqueDraft non trovato: {draft_id!r}")
    return updated


def list_proposed_drafts(store=None) -> list[TechniqueDraft]:
    if store is None:
        from .store import store as _default_store

        store = _default_store

    return store.list_technique_drafts(status=TechniqueDraftStatus.PROPOSED)
