from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .models import CapabilityType




@dataclass(frozen=True)
class SignalSpec:
    name: str
    capability_type: CapabilityType
    confidence: int = 3
    operator_only: bool = False
    note: str = ""
    default_detail: Optional[str] = None
    default_source: str = "passive"
    default_params: dict[str, str] = field(default_factory=dict)


def _spec(
    name: str,
    cap: CapabilityType,
    confidence: int = 3,
    operator_only: bool = False,
    note: str = "",
    default_detail: Optional[str] = None,
    default_source: str = "passive",
    default_params: Optional[dict[str, str]] = None,
) -> SignalSpec:
    return SignalSpec(
        name=name,
        capability_type=cap,
        confidence=max(1, min(5, confidence)),
        operator_only=operator_only,
        note=note,
        default_detail=default_detail,
        default_source=default_source or "passive",
        default_params=dict(default_params or {}),
    )


SIGNAL_SPECS: dict[str, SignalSpec] = {
    "open_redirect": _spec("open_redirect", CapabilityType.OPEN_REDIRECT, 4),
    "reflected_param": _spec("reflected_param", CapabilityType.XSS_REFLECTED, 3,
        default_detail="reflected_marker_confirmed", default_source="passive"),
    "cors_misconfiguration": _spec(
        "cors_misconfiguration", CapabilityType.CORS_MISCONFIG, 4
    ),
    "cors_reflects_origin": _spec(
        "cors_reflects_origin", CapabilityType.CORS_MISCONFIG, 4
    ),
    "graphql_endpoint": _spec("graphql_endpoint", CapabilityType.GRAPHQL_ABUSE, 3),
    "graphql_introspection_enabled": _spec(
        "graphql_introspection_enabled", CapabilityType.GRAPHQL_ABUSE, 4
    ),
    "idor_path_segment": _spec("idor_path_segment", CapabilityType.IDOR, 3),
    "sqli_candidate": _spec("sqli_candidate", CapabilityType.SQLI_ERROR, 3,
        default_detail="db_error_triggered", default_source="passive"),
    "ssrf_candidate": _spec("ssrf_candidate", CapabilityType.SSRF, 3,
        default_detail="internal_service_mesh_admin_api_reachable", default_source="passive"),
    "file_upload_endpoint": _spec(
        "file_upload_endpoint", CapabilityType.FILE_WRITE, 3
    ),
    "mass_assignment_candidate": _spec(
        "mass_assignment_candidate", CapabilityType.MASS_ASSIGNMENT, 3
    ),
    "jwt_alg_none": _spec("jwt_alg_none", CapabilityType.JWT_FORGE, 5),
    "jwt_weak_alg": _spec("jwt_weak_alg", CapabilityType.JWT_FORGE, 4),
    "jwt_token_in_cookie_no_httponly": _spec(
        "jwt_token_in_cookie_no_httponly", CapabilityType.JWT_FORGE, 3
    ),
    "host_header_reflection": _spec(
        "host_header_reflection", CapabilityType.HOST_HEADER_INJECTION, 4
    ),
    "cache_key_candidate": _spec(
        "cache_key_candidate", CapabilityType.CACHE_POISONING, 3
    ),
    "path_traversal_candidate": _spec(
        "path_traversal_candidate", CapabilityType.PATH_TRAVERSAL, 3
    ),
    "template_injection_candidate": _spec(
        "template_injection_candidate", CapabilityType.SSTI, 3
    ),
    "command_injection_candidate": _spec(
        "command_injection_candidate", CapabilityType.COMMAND_INJECTION, 3
    ),
    "directory_listing": _spec(
        "directory_listing", CapabilityType.INFO_DISCLOSURE, 3
    ),
    "sensitive_path_exposure": _spec(
        "sensitive_path_exposure", CapabilityType.INFO_DISCLOSURE, 4
    ),
    "phpinfo_exposure": _spec(
        "phpinfo_exposure", CapabilityType.INFO_DISCLOSURE, 5
    ),
    # sotto ha un tipo che descrive davvero la superficie osservata. I
    "csrf_candidate": _spec(
        "csrf_candidate",
        CapabilityType.CSRF,
        2,
        note="protezione CSRF assente su verbo stateful: il tipo dedicato "
        "permette tecniche di conferma (token assente/presente) senza "
        "spacciarlo per info_disclosure",
    ),
    "xml_endpoint_observed": _spec(
        "xml_endpoint_observed",
        CapabilityType.XXE,
        2,
        note="endpoint che accetta XML: sorgente diretta per XXE, non "
        "information disclosure",
    ),
    "serialized_cookie_observed": _spec(
        "serialized_cookie_observed",
        CapabilityType.DESERIALIZE_UNTRUSTED,
        3,
        note="cookie serializzato: precondizione reale per deserializzazione",
    ),
    "encrypted_blob_param": _spec(
        "encrypted_blob_param",
        CapabilityType.PADDING_ORACLE,
        2,
        note="blob cifrato in un parametro: candidato padding oracle",
    ),
    "websocket_endpoint": _spec(
        "websocket_endpoint", CapabilityType.WEBSOCKET_ABUSE, 2
    ),
    "dom_clobbering": _spec("dom_clobbering", CapabilityType.DOM_CLOBBERING, 2),
    "postmessage_no_origin_check": _spec(
        "postmessage_no_origin_check", CapabilityType.POSTMESSAGE_MISCONFIG, 3
    ),
    "service_worker": _spec(
        "service_worker", CapabilityType.SERVICE_WORKER_ABUSE, 2
    ),
    "document_domain": _spec("document_domain", CapabilityType.DOM_XSS, 2),
    "window_open": _spec("window_open", CapabilityType.DOM_XSS, 2),
    "iframe_no_sandbox": _spec("iframe_no_sandbox", CapabilityType.DOM_XSS, 2),
    "takeover_candidate": _spec(
        "takeover_candidate", CapabilityType.SUBDOMAIN_TAKEOVER, 3,
        default_detail="subdomain_takeover_confirmed", default_source="passive",
    ),
    "cloud_key": _spec("cloud_key", CapabilityType.CLOUD_KEY_EXPOSURE, 4,
        default_detail="cloud_key_exposure_confirmed", default_source="passive"),
    "library_version": _spec(
        "library_version", CapabilityType.VULNERABLE_DEPENDENCY, 2
    ),
    "graphql_client": _spec("graphql_client", CapabilityType.GRAPHQL_ABUSE, 2),
    "credentials_in_url": _spec(
        "credentials_in_url", CapabilityType.CREDENTIAL_LEAK, 4
    ),
    "jwt_in_storage": _spec("jwt_in_storage", CapabilityType.CREDENTIAL_LEAK, 3),
    "numeric_param_candidate": _spec(
        "numeric_param_candidate",
        CapabilityType.IDOR,
        2,
        note="parametro numerico: lead IDOR, non prova",
    ),
    "http_parameter_pollution": _spec(
        "http_parameter_pollution", CapabilityType.PARAMETER_POLLUTION, 2
    ),
    "missing_header:": _spec(
        "missing_header:", CapabilityType.INFO_DISCLOSURE, 1, operator_only=True
    ),
    "cookie_missing_flags": _spec(
        "cookie_missing_flags", CapabilityType.INFO_DISCLOSURE, 1, operator_only=True
    ),
    "version_disclosure": _spec(
        "version_disclosure", CapabilityType.INFO_DISCLOSURE, 1, operator_only=True
    ),
    "auth_flow_endpoint": _spec(
        "auth_flow_endpoint", CapabilityType.INFO_DISCLOSURE, 1, operator_only=True
    ),
    "server_error_5xx": _spec(
        "server_error_5xx", CapabilityType.INFO_DISCLOSURE, 1, operator_only=True
    ),
    "internal_endpoint": _spec(
        "internal_endpoint", CapabilityType.INFO_DISCLOSURE, 1, operator_only=True
    ),
}

PREFIX_SIGNAL_SPECS: tuple[tuple[str, SignalSpec], ...] = (
    (
        "sensitive_data:",
        _spec("sensitive_data:", CapabilityType.CREDENTIAL_LEAK, 4),
    ),
    (
        "error_disclosure:",
        _spec("error_disclosure:", CapabilityType.INFO_DISCLOSURE, 3),
    ),
    ("cloud_key:", _spec("cloud_key:", CapabilityType.CLOUD_KEY_EXPOSURE, 4)),
)

SIGNAL_TYPE_TO_CAPABILITY: dict[str, str] = {
    name: spec.capability_type.value
    for name, spec in SIGNAL_SPECS.items()
    if not spec.operator_only
}
SIGNAL_TYPE_PREFIX_TO_CAPABILITY: tuple[tuple[str, str], ...] = tuple(
    (prefix, spec.capability_type.value) for prefix, spec in PREFIX_SIGNAL_SPECS
)
OPERATOR_ONLY_UNMAPPED_SIGNALS: frozenset[str] = frozenset(
    name for name, spec in SIGNAL_SPECS.items() if spec.operator_only
)


def _lookup_prefix(vector_type: str) -> Optional[SignalSpec]:
    for prefix, spec in PREFIX_SIGNAL_SPECS:
        if vector_type.startswith(prefix):
            return spec
    return None


def signal_spec(vector_type: str) -> Optional[SignalSpec]:
    spec = SIGNAL_SPECS.get(vector_type)
    if spec is not None:
        return spec
    return _lookup_prefix(vector_type)


def map_signal_type_to_capability(vector_type: str) -> str:

    spec = signal_spec(vector_type)
    if spec is None or spec.operator_only:
        return vector_type
    return spec.capability_type.value


def confidence_for_signal(vector_type: str, default: int = 3) -> int:
    spec = signal_spec(vector_type)
    return spec.confidence if spec is not None else default


def is_operator_only(vector_type: str) -> bool:
    spec = signal_spec(vector_type)
    if spec is not None:
        return spec.operator_only
    return vector_type in OPERATOR_ONLY_UNMAPPED_SIGNALS or any(
        vector_type.startswith(p)
        for p in OPERATOR_ONLY_UNMAPPED_SIGNALS
        if p.endswith(":")
    )


def seedable_capability_types() -> set[str]:
    valid = {t.value for t in CapabilityType}
    return {
        spec.capability_type.value
        for spec in SIGNAL_SPECS.values()
        if not spec.operator_only and spec.capability_type.value in valid
    } | {
        spec.capability_type.value
        for _p, spec in PREFIX_SIGNAL_SPECS
        if spec.capability_type.value in valid
    }


def audit_report() -> dict:

    by_type: dict[str, list[str]] = {}
    operator_only: list[str] = []
    for name, spec in SIGNAL_SPECS.items():
        if spec.operator_only:
            operator_only.append(name)
        else:
            by_type.setdefault(spec.capability_type.value, []).append(name)
    return {
        "total_signals": len(SIGNAL_SPECS),
        "operator_only": sorted(operator_only),
        "seedable_by_capability_type": {
            cap: sorted(names) for cap, names in sorted(by_type.items())
        },
        "seedable_capability_types": sorted(seedable_capability_types()),
        "prefix_signals": [
            {"prefix": p, "capability_type": s.capability_type.value}
            for p, s in PREFIX_SIGNAL_SPECS
        ],
    }
