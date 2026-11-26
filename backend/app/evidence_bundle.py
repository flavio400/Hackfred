from __future__ import annotations

import hashlib
import json
import os
import shutil
import zipfile
from pathlib import Path
from typing import Any, Optional

from . import technique_library
from .config import settings
from .models import (
    Chain,
    ChainStatus,
    EvidenceBundle,
    EvidenceHopRecord,
    EvidenceRerouteRecord,
    HopVerificationOutcome,
    ReplayLogEntry,
    Technique,
)
from .store import store as _default_store

_EXPORTS_DIR = os.path.join(os.path.dirname(settings.db_path), "evidence_exports")


class EvidenceBundleError(Exception):
    pass


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _sha256_of(obj: Any) -> str:
    return hashlib.sha256(_canonical_json(obj).encode("utf-8")).hexdigest()


def _latest_success_entry(
    entries: list[ReplayLogEntry], hop_index: int
) -> Optional[ReplayLogEntry]:
    
    candidates = [
        e for e in entries
        if e.hop_index == hop_index and e.verification_outcome == HopVerificationOutcome.SUCCESS
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda e: e.timestamp)


def _hop_content_sha256(
    technique_id: str,
    execution_kind: str,
    verification_type: str,
    entry: ReplayLogEntry,
) -> str:
    
    return _sha256_of(
        {
            "technique_id": technique_id,
            "execution_kind": execution_kind,
            "verification_type": verification_type,
            "verification_outcome": entry.verification_outcome.value,
            "request": entry.request,
            "response": entry.response,
            "timestamp": entry.timestamp,
        }
    )


def _oob_callback_from_entry(entry: ReplayLogEntry) -> Optional[dict]:
    oob_wait = entry.response.get("oob_wait")
    if not isinstance(oob_wait, dict):
        return None
    callback = oob_wait.get("callback")
    return callback if isinstance(callback, dict) else None


def build_evidence_bundle(chain_id: str, store: Any = None) -> EvidenceBundle:
    if store is None:
        store = _default_store

    chain: Optional[Chain] = store.get_chain(chain_id)
    if chain is None:
        raise EvidenceBundleError(f"Chain {chain_id!r} non trovata")

    if chain.status != ChainStatus.CONFIRMED:
        raise EvidenceBundleError(
            f"Chain {chain_id!r} non è CONFIRMED (status attuale: "
            f"{chain.status.value!r}) - un evidence bundle richiede una "
            "catena interamente confermata, mai una proposta/eseguita "
            "parzialmente/fallita"
        )

    if not chain.edges:
        raise EvidenceBundleError(
            f"Chain {chain_id!r} non ha hop (edges vuoti): nulla da "
            "congelare come evidenza"
        )

    all_entries = store.list_replay_log_for_chain(chain_id)

    hops: list[EvidenceHopRecord] = []
    techniques_by_id: dict[str, Technique] = {}
    techniques_order: list[str] = []

    for hop_index, edge in enumerate(chain.edges):
        technique = technique_library.get_technique(edge.technique_id)
        if technique is None:
            raise EvidenceBundleError(
                f"Chain {chain_id!r}, hop {hop_index}: la Technique "
                f"{edge.technique_id!r} non è più risolvibile nella "
                "libreria corrente - impossibile congelarne la "
                "definizione nel bundle"
            )

        entry = _latest_success_entry(all_entries, hop_index)
        if entry is None:
            raise EvidenceBundleError(
                f"Chain {chain_id!r}, hop {hop_index}: nessuna "
                "ReplayLogEntry con verification_outcome SUCCESS trovata "
                "nel replay log - una Chain CONFIRMED non dovrebbe mai "
                "presentare questo caso, bundle rifiutato"
            )

        execution_kind = technique.execution_kind
        verification_type = technique.verification.type.value

        screenshot_dir: Optional[str] = None
        if execution_kind == "browser":
            screenshot_dir = entry.response.get("screenshot_dir")
            if not screenshot_dir:
                raise EvidenceBundleError(
                    f"Chain {chain_id!r}, hop {hop_index}: hop "
                    "browser-backed senza screenshot_dir nella entry "
                    "SUCCESS - evidenza incompleta, bundle rifiutato"
                )

        oob_callback: Optional[dict] = None
        if verification_type == "out_of_band_callback":
            oob_callback = _oob_callback_from_entry(entry)
            if oob_callback is None:
                raise EvidenceBundleError(
                    f"Chain {chain_id!r}, hop {hop_index}: hop "
                    "out_of_band_callback con esito SUCCESS ma nessuna "
                    "callback registrata in response['oob_wait']"
                    "['callback'] - evidenza incompleta, bundle rifiutato"
                )

        superseded = sorted(
            e.id
            for e in all_entries
            if e.hop_index == hop_index and e.id != entry.id
        )

        content_sha256 = _hop_content_sha256(
            technique_id=technique.id,
            execution_kind=execution_kind,
            verification_type=verification_type,
            entry=entry,
        )

        hops.append(
            EvidenceHopRecord(
                hop_index=hop_index,
                technique_id=technique.id,
                technique_name=technique.name,
                execution_kind=execution_kind,
                verification_type=verification_type,
                verification_expected=technique.verification.expected,
                verification_outcome=entry.verification_outcome,
                request=entry.request,
                response=entry.response,
                timestamp=entry.timestamp,
                screenshot_dir=screenshot_dir,
                oob_callback=oob_callback,
                superseded_attempt_entry_ids=superseded,
                content_sha256=content_sha256,
            )
        )

        if technique.id not in techniques_by_id:
            techniques_by_id[technique.id] = technique
            techniques_order.append(technique.id)

    reroutes = [
        EvidenceRerouteRecord(
            entry_id=e.id,
            hop_index=e.hop_index,
            reason=str(e.response.get("reason", "")),
            new_technique_ids=list(e.response.get("new_technique_ids") or []),
            timestamp=e.timestamp,
        )
        for e in all_entries
        if e.verification_outcome == HopVerificationOutcome.REROUTED
    ]
    reroutes.sort(key=lambda r: (r.hop_index, r.timestamp))

    techniques = [techniques_by_id[tid] for tid in techniques_order]

    bundle_content = {
        "chain_id": chain.id,
        "hunt_id": chain.hunt_id,
        "chain_status": chain.status.value,
        "nodes": [n.model_dump() for n in chain.nodes],
        "edges": [e.model_dump() for e in chain.edges],
        "technique_ids": list(chain.technique_ids),
        "techniques": [t.model_dump() for t in techniques],
        "hop_content_sha256": [h.content_sha256 for h in hops],
        "reroutes": [r.model_dump() for r in reroutes],
    }
    bundle_sha256 = _sha256_of(bundle_content)

    return EvidenceBundle(
        chain_id=chain.id,
        hunt_id=chain.hunt_id,
        chain_status=chain.status,
        chain_score=chain.score,
        chain_score_detail=dict(chain.score_detail),
        nodes=list(chain.nodes),
        edges=list(chain.edges),
        technique_ids=list(chain.technique_ids),
        techniques=techniques,
        hops=hops,
        reroutes=reroutes,
        bundle_sha256=bundle_sha256,
    )


def export_bundle(bundle: EvidenceBundle, force: bool = False) -> Path:
    os.makedirs(_EXPORTS_DIR, exist_ok=True)
    zip_path = Path(_EXPORTS_DIR) / f"{bundle.id}.zip"
    if zip_path.exists() and not force:
        return zip_path

    tmp_path = zip_path.with_suffix(".zip.tmp")
    with zipfile.ZipFile(tmp_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "bundle.json",
            json.dumps(bundle.model_dump(mode="json"), indent=2, sort_keys=True),
        )
        for hop in bundle.hops:
            if not hop.screenshot_dir:
                continue
            src_dir = Path(hop.screenshot_dir)
            if not src_dir.is_dir():
                continue
            for path in sorted(src_dir.iterdir()):
                if path.is_file():
                    zf.write(path, f"attachments/hop_{hop.hop_index}/{path.name}")
    tmp_path.replace(zip_path)
    return zip_path
