
from __future__ import annotations

import json
from typing import Any, Optional
from urllib.parse import urlparse


def extract_host_from_target(target: str) -> Optional[str]:
    try:
        parsed = urlparse(target)
    except ValueError:
        return None
    return parsed.hostname or None


def canonical_target(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    if "://" in s:
        parsed = urlparse(s)
    else:
        parsed = urlparse("//" + s)
    host = (parsed.hostname or "").lower()
    if not host:
        s = s.rstrip("/")
        return s.lower()
    if host.startswith("www."):
        host = host[4:]
    port = parsed.port
    default_port = port is not None and (
        (parsed.scheme.lower() == "https" and port == 443)
        or (parsed.scheme.lower() == "http" and port == 80)
        or ("://" not in raw and port in (80, 443))
    )
    canon = host if (port is None or default_port) else f"{host}:{port}"
    path = parsed.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return canon + path


def capability_state_key(
    capability_type: Any, target: str, params: Optional[dict] = None
) -> str:
    ct = getattr(capability_type, "value", capability_type)
    params_json = json.dumps(
        {str(k): str(v) for k, v in (params or {}).items()},
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return f"{ct}|{canonical_target(target)}|{params_json}"
