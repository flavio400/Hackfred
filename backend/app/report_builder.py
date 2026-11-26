
from __future__ import annotations

import json
import logging
import time
from typing import Any, Optional

from . import evidence_bundle as _evidence_bundle
from .models import Chain, ChainStatus, EvidenceBundle
from .store import store as _default_store

logger = logging.getLogger("hackfred.report_builder")

_MAX_BODY_CHARS = 1200
_MAX_HEADERS = 25
_SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "api-key",
}
_REDACTED = "***REDACTED***"


def _redact_headers(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for index, (name, value) in enumerate(raw.items()):
        if index >= _MAX_HEADERS:
            out["..."] = f"(altri {len(raw) - _MAX_HEADERS} header omessi)"
            break
        key = str(name)
        if key.strip().lower() in _SENSITIVE_HEADERS:
            out[key] = _REDACTED
        else:
            out[key] = str(value)[:300]
    return out


def _excerpt(value: Any, cap: int = _MAX_BODY_CHARS) -> tuple[str, bool]:
    if value is None:
        return "", False
    if not isinstance(value, str):
        try:
            value = json.dumps(value, ensure_ascii=False, default=str)
        except Exception:  # noqa: BLE001 - vista, mai fatale
            value = str(value)
    if len(value) <= cap:
        return value, False
    return value[:cap], True


def _fmt_ts(value: Any) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(float(value)))
    except (TypeError, ValueError, OSError):
        return "n/d"


def _request_block(request: dict) -> list[str]:
    method = str(request.get("method") or "")
    url = str(request.get("url") or "")
    lines: list[str] = []
    if method or url:
        lines.append(f"- Richiesta: `{method} {url}`".rstrip())
    headers = _redact_headers(request.get("headers"))
    if headers:
        lines.append("- Header richiesta:")
        lines.append("  ```")
        for name, value in headers.items():
            lines.append(f"  {name}: {value}")
        lines.append("  ```")
    body, truncated = _excerpt(request.get("body"))
    if body:
        lines.append("- Body richiesta:")
        lines.append("  ```")
        lines.extend(f"  {line}" for line in body.splitlines())
        lines.append("  ```")
        if truncated:
            lines.append("  _(estratto: body completo nel bundle esportato)_")
    return lines


def _response_block(response: dict) -> list[str]:
    lines: list[str] = []
    status = response.get("status_code")
    if status is not None:
        lines.append(f"- Risposta: HTTP `{status}`")
    headers = _redact_headers(response.get("headers"))
    if headers:
        lines.append("- Header risposta:")
        lines.append("  ```")
        for name, value in headers.items():
            lines.append(f"  {name}: {value}")
        lines.append("  ```")
    body_value = response.get("body")
    if body_value is None:
        body_value = response.get("text")
    body, truncated = _excerpt(body_value)
    if body:
        lines.append("- Estratto risposta:")
        lines.append("  ```")
        lines.extend(f"  {line}" for line in body.splitlines())
        lines.append("  ```")
        if truncated:
            lines.append("  _(estratto: risposta completa nel bundle esportato)_")
    return lines


def _chain_title(chain: Chain) -> str:
    if not chain.technique_ids:
        return f"Catena {chain.id}"
    return " -> ".join(chain.technique_ids)


def _bundle_for_chain(
    chain: Chain, store: Any, *, persist: bool
) -> tuple[Optional[EvidenceBundle], str]:
    bundle = store.get_evidence_bundle_for_chain(chain.id)
    if bundle is not None:
        return bundle, ""
    try:
        bundle = _evidence_bundle.build_evidence_bundle(chain.id, store=store)
    except _evidence_bundle.EvidenceBundleError as exc:
        return None, str(exc)
    except Exception as exc:  # noqa: BLE001 - una chain rotta non deve
        logger.exception("report_builder: bundle della chain %s non costruibile", chain.id)
        return None, f"errore nella costruzione del bundle: {type(exc).__name__}"
    if persist:
        try:
            bundle = store.add_evidence_bundle(bundle)
        except Exception:  # noqa: BLE001 - la vista resta valida anche se
            logger.exception("report_builder: persistenza del bundle %s fallita", bundle.id)
    return bundle, ""


def _render_finding(bundle: EvidenceBundle, chain: Chain, index: int) -> list[str]:
    lines: list[str] = []
    lines.append(f"## {index}. {_chain_title(chain)}")
    lines.append("")
    lines.append(f"- **Chain**: `{chain.id}`")
    lines.append(f"- **Score**: {chain.score:.4f}")
    lines.append(f"- **Bundle**: `{bundle.id}` (sha256 `{bundle.bundle_sha256}`)")
    lines.append(f"- **Generato**: {_fmt_ts(bundle.generated_at)}")
    if bundle.reroutes:
        lines.append(f"- **Reroute registrati**: {len(bundle.reroutes)}")
    lines.append("")
    lines.append("### Percorso")
    lines.append("")
    for node in bundle.nodes:
        capability = getattr(node.capability_type, "value", node.capability_type)
        lines.append(
            f"- `{capability}` su `{node.target}` "
            f"(confidenza {node.confidence}/5, stato {getattr(node.status, 'value', node.status)})"
        )
        if node.evidence:
            lines.append(f"  - evidenza dichiarata: {node.evidence}")
    lines.append("")
    lines.append("### Hop eseguiti")
    lines.append("")
    for hop in bundle.hops:
        lines.append(
            f"#### Hop {hop.hop_index}: {hop.technique_name} "
            f"(`{hop.technique_id}`)"
        )
        lines.append("")
        lines.append(f"- Tipo: `{hop.execution_kind}`")
        lines.append(f"- Verifica: `{hop.verification_type}` - atteso: {hop.verification_expected}")
        lines.append(
            f"- Esito: **{hop.verification_outcome.value}** "
            f"({_fmt_ts(hop.timestamp)})"
        )
        lines.append(f"- Hash del contenuto: `{hop.content_sha256}`")
        if hop.screenshot_dir:
            lines.append(f"- Screenshot: `{hop.screenshot_dir}`")
        if hop.oob_callback:
            lines.append(
                "- Callback out-of-band ricevuta: "
                f"`{json.dumps(hop.oob_callback, ensure_ascii=False, default=str)[:400]}`"
            )
        lines.extend(_request_block(hop.request))
        lines.extend(_response_block(hop.response))
        lines.append("")
    if bundle.reroutes:
        lines.append("### Reroute")
        lines.append("")
        for reroute in bundle.reroutes:
            lines.append(
                f"- Hop {reroute.hop_index}: {reroute.reason} "
                f"(nuove tecniche: {', '.join(reroute.new_technique_ids) or 'nessuna'})"
            )
        lines.append("")
    return lines


def build_hunt_report(
    hunt_id: str,
    *,
    store: Any = None,
    persist_bundles: bool = True,
) -> dict:
    resolved_store = store or _default_store
    hunt = resolved_store.get_hunt(hunt_id)
    if hunt is None:
        return {"error": f"hunt {hunt_id!r} non trovata"}

    generated_at = time.time()
    confirmed = resolved_store.list_chains(
        hunt_id=hunt_id, status=ChainStatus.CONFIRMED
    )

    findings: list[dict] = []
    excluded: list[dict] = []
    markdown: list[str] = []
    markdown.append(f"# Report hunt `{hunt.id}`")
    markdown.append("")
    markdown.append(f"- **Target**: `{hunt.target}`")
    markdown.append(f"- **Origine**: `{hunt.origin}` (`{hunt.origin_ref}`)")
    markdown.append(f"- **Stato hunt**: `{getattr(hunt.status, 'value', hunt.status)}`")
    markdown.append(f"- **Generato**: {_fmt_ts(generated_at)}")
    markdown.append("- **Regola**: nessuna evidenza -> nessun finding")
    markdown.append("")

    if not confirmed:
        markdown.append(
            "## Nessun finding confermato\n\n"
            "Nessuna catena e' in stato CONFIRMED: per la regola "
            "\"nessuna evidenza -> nessun finding\", questo report non "
            "contiene risultati. Le proposte e le esecuzioni non confermate "
            "restano visibili nella hunt, ma non sono finding."
        )
    else:
        markdown.append(
            f"## Sintesi\n\n{len(confirmed)} catena/e CONFIRMED con evidenza "
            "verificata. Ogni sezione sotto e' derivata da un evidence "
            "bundle: nessun fatto e' aggiunto dal report."
        )
        markdown.append("")
        markdown.append("| # | Catena | Score | Hop | Bundle |")
        markdown.append("|---|--------|-------|-----|--------|")
        for index, chain in enumerate(confirmed, start=1):
            bundle, reason = _bundle_for_chain(
                chain, resolved_store, persist=persist_bundles
            )
            if bundle is None:
                excluded.append({"chain_id": chain.id, "reason": reason})
                markdown.append(
                    f"| {index} | `{chain.id}` | {chain.score:.4f} | - | "
                    f"ESCLUSA: {reason} |"
                )
                continue
            findings.append(
                {
                    "chain_id": chain.id,
                    "bundle_id": bundle.id,
                    "bundle_sha256": bundle.bundle_sha256,
                    "score": chain.score,
                    "hop_count": len(bundle.hops),
                    "technique_ids": list(bundle.technique_ids),
                    "export_url": f"/evidence-bundles/{bundle.id}/export",
                    "markdown": "\n".join(
                        _render_finding(bundle, chain, index)
                    ),
                }
            )
            markdown.append(
                f"| {index} | `{chain.id}` | {chain.score:.4f} | "
                f"{len(bundle.hops)} | `{bundle.id}` |"
            )
        markdown.append("")
        for finding in findings:
            markdown.append(finding["markdown"])
            markdown.append("")
        if excluded:
            markdown.append("## Catene escluse")
            markdown.append("")
            markdown.append(
                "Catene CONFIRMED senza un evidence bundle valido: la prova "
                "non e' ricostruibile, quindi NON sono riportate come finding."
            )
            markdown.append("")
            for item in excluded:
                markdown.append(f"- `{item['chain_id']}`: {item['reason']}")
            markdown.append("")

    return {
        "hunt_id": hunt.id,
        "target": hunt.target,
        "status": getattr(hunt.status, "value", hunt.status),
        "generated_at": generated_at,
        "finding_count": len(findings),
        "excluded_count": len(excluded),
        "findings": findings,
        "excluded": excluded,
        "rule": "nessuna evidenza -> nessun finding",
        "markdown": "\n".join(markdown).rstrip() + "\n",
    }
