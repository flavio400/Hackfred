from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import urlparse

from .authorization import extract_bare_host, host_matches_pattern, is_host_in_scope
from .models import CapabilityNode
from .technique_library import PayloadConstraints, Technique, pattern_matches

logger = logging.getLogger("hackfred.payload_validation")

VALID_HTTP_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)
# Alias storico: alcuni chiamanti importano il nome privato.
_VALID_HTTP_METHODS = VALID_HTTP_METHODS


@dataclass
class ValidationResult:
    ok: bool
    level: str = ""
    reason: str = ""




def validate_level1_syntax_scope(payload: dict[str, Any]) -> ValidationResult:
    method = (payload.get("method") or "").upper()
    if method not in _VALID_HTTP_METHODS:
        return ValidationResult(
            ok=False,
            level="level1_syntax_scope",
            reason=f"metodo HTTP assente o non valido: {payload.get('method')!r}",
        )

    url = (payload.get("url") or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ValidationResult(
            ok=False,
            level="level1_syntax_scope",
            reason=f"url non sintatticamente valido (schema/host mancante): {url!r}",
        )

    host = extract_bare_host(url)
    if host is None:
        return ValidationResult(
            ok=False,
            level="level1_syntax_scope",
            reason=f"impossibile estrarre un host dall'url: {url!r}",
        )

    if not is_host_in_scope(host):
        return ValidationResult(
            ok=False,
            level="level1_syntax_scope",
            reason=f"host '{host}' fuori dallo scope configurato (tab Scope)",
        )

    return ValidationResult(ok=True)



_URL_SCHEME_RE = re.compile(r"https?://", re.IGNORECASE)
_URL_BODY_CHARS_RE = re.compile(r"[^\s\"'<>\\]*")


def _find_all_urls(text: str) -> list[str]:
    urls: list[str] = []
    for scheme_match in _URL_SCHEME_RE.finditer(text or ""):
        start = scheme_match.start()
        body_match = _URL_BODY_CHARS_RE.match(text, pos=start)
        end = body_match.end() if body_match else start
        urls.append(text[start:end])
    return urls


def _candidate_urls(payload: dict[str, Any]) -> list[str]:
    texts: list[str] = [payload.get("url") or ""]
    body = payload.get("body")
    if body:
        texts.append(body)
    texts.extend(str(v) for v in (payload.get("headers") or {}).values())

    found: list[str] = []
    for text in texts:
        found.extend(_find_all_urls(text))

    seen: set[str] = set()
    deduped: list[str] = []
    for u in found:
        if u not in seen:
            seen.add(u)
            deduped.append(u)
    return deduped


def _host_patterns_satisfied(host_patterns: list[str], payload: dict[str, Any]) -> bool:
    hosts = [h for h in (extract_bare_host(u) for u in _candidate_urls(payload)) if h]
    if not hosts:
        return False
    return any(host_matches_pattern(h, pattern) for h in hosts for pattern in host_patterns)


def _has_any_constraint(constraints: PayloadConstraints) -> bool:
    return bool(
        constraints.host_patterns
        or constraints.url_pattern
        or constraints.method_pattern
        or constraints.body_pattern
    )


def validate_level2_technique_consistency(
    payload: dict[str, Any], technique: Technique
) -> ValidationResult:
    
    constraints = technique.payload_constraints
    if not _has_any_constraint(constraints):
        return ValidationResult(ok=True)

    if constraints.host_patterns and not _host_patterns_satisfied(
        constraints.host_patterns, payload
    ):
        return ValidationResult(
            ok=False,
            level="level2_technique_consistency",
            reason=(
                f"nessun URL nel payload (url/query string/body/header) punta a uno "
                f"dei pattern host dichiarati dalla tecnica '{technique.id}': "
                f"{constraints.host_patterns}"
            ),
        )

    if constraints.url_pattern and not pattern_matches(
        constraints.url_pattern, payload.get("url")
    ):
        return ValidationResult(
            ok=False,
            level="level2_technique_consistency",
            reason=(
                f"url non rispetta url_pattern della tecnica '{technique.id}': "
                f"{constraints.url_pattern!r}"
            ),
        )

    if constraints.method_pattern and not pattern_matches(
        constraints.method_pattern, (payload.get("method") or "").upper()
    ):
        return ValidationResult(
            ok=False,
            level="level2_technique_consistency",
            reason=(
                f"method non rispetta method_pattern della tecnica '{technique.id}': "
                f"{constraints.method_pattern!r}"
            ),
        )

    if constraints.body_pattern and not pattern_matches(
        constraints.body_pattern, payload.get("body")
    ):
        return ValidationResult(
            ok=False,
            level="level2_technique_consistency",
            reason=(
                f"body non rispetta body_pattern della tecnica '{technique.id}': "
                f"{constraints.body_pattern!r}"
            ),
        )

    return ValidationResult(ok=True)




def validate_payload(
    payload: dict[str, Any],
    technique: Technique,
    source_node: Optional[CapabilityNode] = None,
) -> ValidationResult:
    
    level1 = validate_level1_syntax_scope(payload)
    if not level1.ok:
        return level1
    return validate_level2_technique_consistency(payload, technique)
