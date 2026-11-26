from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field

from .models import CapabilityType

logger = logging.getLogger(__name__)


_FALLBACK_SIGNAL_MAP: dict[str, str] = {
    "open_redirect": "open_redirect",
    "reflected_param": "xss_reflected",
    "cors_misconfiguration": "cors_misconfig",
    "cors_reflects_origin": "cors_misconfig",
    "graphql_endpoint": "graphql_abuse",
    "graphql_introspection_enabled": "graphql_abuse",
    "idor_path_segment": "idor",
    "sqli_candidate": "sqli_error",
    "ssrf_candidate": "ssrf",
    "file_upload_endpoint": "file_write",
    "mass_assignment_candidate": "mass_assignment",
    "jwt_alg_none": "jwt_forge",
    "jwt_weak_alg": "jwt_forge",
    "jwt_token_in_cookie_no_httponly": "jwt_forge",
    "host_header_reflection": "host_header_injection",
    "cache_key_candidate": "cache_poisoning",
    "path_traversal_candidate": "path_traversal",
    "template_injection_candidate": "ssti",
    "command_injection_candidate": "command_injection",
    "directory_listing": "info_disclosure",
    "sensitive_path_exposure": "info_disclosure",
    "phpinfo_exposure": "info_disclosure",
    "csrf_candidate": "info_disclosure",
    "xml_endpoint_observed": "info_disclosure",
    "serialized_cookie_observed": "credential_leak",
    "encrypted_blob_param": "credential_leak",
}

_FALLBACK_PREFIX_MAP: tuple[tuple[str, str], ...] = (
    ("sensitive_data:", "credential_leak"),
    ("error_disclosure:", "info_disclosure"),
)


def _load_seedable_maps() -> tuple[dict[str, str], tuple[tuple[str, str], ...], list[str]]:

    warnings: list[str] = []
    try:
        from .signal_registry import (
            SIGNAL_TYPE_PREFIX_TO_CAPABILITY,
            SIGNAL_TYPE_TO_CAPABILITY,
        )

        return (
            dict(SIGNAL_TYPE_TO_CAPABILITY),
            tuple((p, c) for p, c in SIGNAL_TYPE_PREFIX_TO_CAPABILITY),
            warnings,
        )
    except Exception as exc:  # noqa: BLE001 - standalone senza backend completo
        warnings.append(
            "import di signal_registry non riuscito "
            f"({type(exc).__name__}: {exc}): usata la copia fallback della mappa "
            "segnale->tipo (verifica manuale di divergenza consigliata)"
        )
        return dict(_FALLBACK_SIGNAL_MAP), _FALLBACK_PREFIX_MAP, warnings


@dataclass
class CoverageAuditReport:

    seedable_types: list[str] = field(default_factory=list)
    reachable_types: list[str] = field(default_factory=list)
    orphan_techniques_by_type: dict[str, list[str]] = field(default_factory=dict)
    seedable_types_without_inbound_techniques: list[str] = field(default_factory=list)
    total_techniques: int = 0
    reachable_techniques: int = 0
    orphan_technique_count: int = 0
    warnings: list[str] = field(default_factory=list)
    signals_by_capability_type: dict[str, list[str]] = field(default_factory=dict)
    capability_types_without_techniques: list[str] = field(default_factory=list)
    technique_status_counts: dict[str, int] = field(default_factory=dict)
    technique_source_counts: dict[str, int] = field(default_factory=dict)
    duplicate_signature_groups: list[list[str]] = field(default_factory=list)
    library_load_issues: int = 0

    def to_json_dict(self) -> dict:
        return {
            "total_techniques": self.total_techniques,
            "reachable_techniques": self.reachable_techniques,
            "orphan_technique_count": self.orphan_technique_count,
            "seedable_types": sorted(self.seedable_types),
            "reachable_types": sorted(self.reachable_types),
            "orphan_techniques_by_type": {
                k: sorted(v) for k, v in sorted(self.orphan_techniques_by_type.items())
            },
            "seedable_types_without_inbound_techniques": sorted(
                self.seedable_types_without_inbound_techniques
            ),
            "signals_by_capability_type": {
                k: sorted(v)
                for k, v in sorted(self.signals_by_capability_type.items())
            },
            "capability_types_without_techniques": sorted(
                self.capability_types_without_techniques
            ),
            "technique_status_counts": dict(sorted(self.technique_status_counts.items())),
            "technique_source_counts": dict(sorted(self.technique_source_counts.items())),
            "duplicate_signature_groups": [
                sorted(g) for g in self.duplicate_signature_groups
            ],
            "library_load_issues": self.library_load_issues,
            "warnings": list(self.warnings),
        }

    def to_text(self) -> str:
        lines: list[str] = []
        lines.append("=== AUDIT COPERTURA LIBRERIA TECNICHE (PROMPT SB, sola lettura) ===")
        lines.append(f"Tecniche caricate: {self.total_techniques}")
        lines.append(
            f"Tipi SEMINABILI dal seed deterministico ({len(self.seedable_types)}): "
            + ", ".join(sorted(self.seedable_types))
        )
        lines.append(
            f"Tipi RAGGIUNGIBILI (chiusura transitiva, {len(self.reachable_types)}): "
            + ", ".join(sorted(self.reachable_types))
        )
        lines.append(
            f"Tecniche raggiungibili: {self.reachable_techniques}/{self.total_techniques} "
            f"- ORFANE: {self.orphan_technique_count}"
        )
        lines.append("Tecniche ORFANE (precondition non raggiungibile), per tipo:")
        if not self.orphan_techniques_by_type:
            lines.append("  (nessuna: ogni tipo attivo è raggiungibile)")
        for cap_type in sorted(self.orphan_techniques_by_type):
            ids = sorted(self.orphan_techniques_by_type[cap_type])
            lines.append(f"  - {cap_type} ({len(ids)}):")
            for tid in ids:
                lines.append(f"      {tid}")
        lines.append(
            "Tipi SEMINABILI senza NESSUNA tecnica con precondition su di loro:"
        )
        if not self.seedable_types_without_inbound_techniques:
            lines.append("  (nessuno)")
        for cap_type in sorted(self.seedable_types_without_inbound_techniques):
            lines.append(f"  - {cap_type}")
        lines.append(
            "Tipi dell'enum SENZA alcuna tecnica (backlog di curatela):"
        )
        if not self.capability_types_without_techniques:
            lines.append("  (nessuno)")
        for cap_type in sorted(self.capability_types_without_techniques):
            lines.append(f"  - {cap_type}")
        lines.append(
            "Stato tecnica: "
            + ", ".join(f"{k}={v}" for k, v in sorted(self.technique_status_counts.items()))
            + " | Sorgente: "
            + ", ".join(f"{k}={v}" for k, v in sorted(self.technique_source_counts.items()))
            + f" | Voci scartate al caricamento: {self.library_load_issues}"
        )
        if self.duplicate_signature_groups:
            lines.append(
                f"Gruppi di duplicati FUNZIONALI ({len(self.duplicate_signature_groups)}):"
            )
            for group in self.duplicate_signature_groups:
                lines.append("  - " + ", ".join(sorted(group)))
        for w in self.warnings:
            lines.append(f"WARNING: {w}")
        return "\n".join(lines)


def _seedable_types_from_maps(
    signal_map: dict[str, str], prefix_map: tuple[tuple[str, str], ...]
) -> set[str]:
    
    valid = {t.value for t in CapabilityType}
    out: set[str] = set()
    for cap in list(signal_map.values()) + [c for _, c in prefix_map]:
        if cap in valid:
            out.add(cap)
        else:
            logger.warning(
                "technique_coverage_audit: la mappa segnale->tipo referenzia '%s' "
                "che non è un CapabilityType valido - ignorato",
                cap,
            )
    return out


def build_coverage_audit_report() -> CoverageAuditReport:
    from .technique_library import last_load_report, list_techniques

    signal_map, prefix_map, warnings = _load_seedable_maps()
    seedable = _seedable_types_from_maps(signal_map, prefix_map)

    techniques = list_techniques(include_inactive=True)
    all_types = {t.value for t in CapabilityType}
    pre_types = {t.precondition.capability_type.value for t in techniques}
    status_counts: dict[str, int] = {}
    source_counts: dict[str, int] = {}
    for t in techniques:
        status_counts[t.status.value] = status_counts.get(t.status.value, 0) + 1
        source_counts[t.source] = source_counts.get(t.source, 0) + 1
    signals_by_type: dict[str, list[str]] = {}
    for signal_name, cap in signal_map.items():
        signals_by_type.setdefault(cap, []).append(signal_name)
    for prefix, cap in prefix_map:
        signals_by_type.setdefault(cap, []).append(prefix + "*")
    load_report = last_load_report()
    reachable: set[str] = set(seedable)
    changed = True
    while changed:
        changed = False
        for t in techniques:
            pre = t.precondition.capability_type.value
            post = t.postcondition.capability_type.value
            if pre in reachable and post not in reachable:
                reachable.add(post)
                changed = True

    orphans: dict[str, list[str]] = {}
    reachable_count = 0
    inbound_pre_types: set[str] = set()
    for t in techniques:
        pre = t.precondition.capability_type.value
        inbound_pre_types.add(pre)
        if pre in reachable:
            reachable_count += 1
        else:
            orphans.setdefault(pre, []).append(t.id)

    no_inbound = sorted(seedable - inbound_pre_types)

    return CoverageAuditReport(
        seedable_types=sorted(seedable),
        reachable_types=sorted(reachable),
        orphan_techniques_by_type=orphans,
        seedable_types_without_inbound_techniques=no_inbound,
        total_techniques=len(techniques),
        reachable_techniques=reachable_count,
        orphan_technique_count=sum(len(v) for v in orphans.values()),
        warnings=warnings,
        signals_by_capability_type=signals_by_type,
        capability_types_without_techniques=sorted(all_types - pre_types),
        technique_status_counts=status_counts,
        technique_source_counts=source_counts,
        duplicate_signature_groups=[
            list(ids) for ids in load_report.duplicate_signatures.values()
        ],
        library_load_issues=load_report.discarded_count,
    )


def run_audit_as_json() -> str:
    return json.dumps(build_coverage_audit_report().to_json_dict(), indent=2, ensure_ascii=False)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    print(build_coverage_audit_report().to_text())
