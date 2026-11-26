
from __future__ import annotations

import re
from typing import Any, Optional
from urllib.parse import urlsplit

_TECH_SPLIT_RE = re.compile(r"[\s/;,\(\)]+")
_VERSION_RE = re.compile(r"^v?\d+(?:\.\d+)*$")
_MAX_TOKENS = 12


def normalize_technology(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    if not text:
        return ""
    for token in _TECH_SPLIT_RE.split(text):
        token = token.strip().strip(":-")
        if not token or _VERSION_RE.match(token):
            continue
        return token
    return ""


def stack_signature(technologies: Any) -> str:
    if not technologies:
        return ""
    tokens: list[str] = []
    seen: set[str] = set()
    for raw in technologies:
        token = normalize_technology(raw)
        if token and token not in seen:
            seen.add(token)
            tokens.append(token)
    tokens.sort()
    return "|".join(tokens[:_MAX_TOKENS])


def _host_of(target: str) -> str:
    raw = (target or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
        if parts.hostname:
            return parts.hostname.strip().lower().rstrip(".")
    except Exception:  # noqa: BLE001 - target non-URL: si prova come host nudo
        pass
    host = raw.split("/")[0].split(":")[0]
    return host.strip().lower().rstrip(".")


def signature_for_target(target: str, store: Any = None) -> str:
    host = _host_of(target)
    if not host:
        return ""
    if store is None:
        from .store import store as _default_store

        store = _default_store
    iter_assets = getattr(store, "iter_sitemap_assets", None)
    if not callable(iter_assets):
        return ""
    best_len = -1
    best_tech: list[str] = []
    try:
        assets = iter_assets()
    except Exception:  # noqa: BLE001 - prior opzionale, mai fatale
        return ""
    for asset in assets:
        asset_host = (getattr(asset, "host", "") or "").strip().lower().rstrip(".")
        if not asset_host:
            continue
        if host == asset_host or host.endswith("." + asset_host):
            if len(asset_host) > best_len:
                best_len = len(asset_host)
                best_tech = list(getattr(asset, "technologies", []) or [])
    return stack_signature(best_tech)


def signature_for_hosts(hosts: Any, store: Any = None) -> str:
    techs: list[str] = []
    for host in hosts or []:
        sig = signature_for_target(str(host), store)
        if sig:
            techs.extend(sig.split("|"))
    return stack_signature(techs)


def signature_for_hunt(hunt_id: str, store: Any = None) -> str:
    if store is None:
        from .store import store as _default_store

        store = _default_store
    try:
        nodes = store.list_capability_nodes(hunt_id=hunt_id)
    except Exception:  # noqa: BLE001 - prior opzionale
        return ""
    return signature_for_hosts([n.target for n in nodes], store)


def describe_signature(signature: str) -> str:
    if not signature:
        return "stack sconosciuto"
    return " + ".join(part for part in signature.split("|") if part)
