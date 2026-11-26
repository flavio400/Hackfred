from __future__ import annotations

import re
from typing import Any, Optional
from urllib.parse import urlsplit

from .store import store

_URL_RE = re.compile(r"https?://[^\s\"'<>\)\]]+", re.IGNORECASE)

_HOST_KEYS = {"host", "domain", "subdomain", "hostname", "fqdn"}
_IP_KEYS = {"ip", "address", "ip_address"}
_PORT_KEYS = {"port"}
_SERVICE_KEYS = {"service", "service_name", "protocol"}
_STATUS_KEYS = {"status_code", "status", "status-code", "statuscode"}
_TITLE_KEYS = {"title", "page_title"}
_TECH_KEYS = {"tech", "technologies", "webserver", "cms", "plugin", "plugins"}
_METHOD_KEYS = {"method", "http_method"}
_PARAM_KEYS = {"params", "parameters", "query_params"}


def _in_scope(host: Optional[str], cache: dict) -> bool:
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return False
    if host in cache:
        return cache[host]
    try:
        from .authorization import is_host_in_scope
        result = is_host_in_scope(host)
    except Exception:
        result = False
    cache[host] = result
    return result


def _norm_list(v: Any) -> list[str]:
    if v is None:
        return []
    if isinstance(v, (list, tuple, set)):
        return [str(x) for x in v if x]
    if isinstance(v, (str, int)):
        return [str(v)]
    return []


def _upsert_from_url(url: str, source_tool: str, cache: dict) -> None:
    url = url.rstrip(".,);]'\"")
    try:
        parts = urlsplit(url)
    except Exception:
        return
    if not parts.hostname:
        return
    if not _in_scope(parts.hostname, cache):
        return
    scheme = parts.scheme or "http"
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    store.upsert_sitemap_asset(
        host=parts.hostname, scheme=scheme, port=port, path=path, url=url,
        source_tool=source_tool,
    )


def _walk(obj: Any, source_tool: str, ctx: Optional[dict] = None, cache: Optional[dict] = None) -> None:
    ctx = dict(ctx or {})
    if cache is None:
        cache = {}

    if isinstance(obj, str):
        for m in _URL_RE.findall(obj):
            _upsert_from_url(m, source_tool, cache)
        return

    if isinstance(obj, dict):
        local_host = None
        local_port = None
        for k, v in obj.items():
            lk = str(k).lower()
            if lk in _HOST_KEYS and isinstance(v, str) and v.strip():
                local_host = v.strip()
            elif lk in _IP_KEYS and isinstance(v, str) and v.strip() and local_host is None:
                local_host = v.strip()
            elif lk in _PORT_KEYS and str(v).isdigit():
                local_port = int(v)

        host = local_host or ctx.get("host")
        port = local_port if local_port is not None else ctx.get("port")

        if host:
            status = None
            title = None
            tech: list[str] = []
            service = None
            methods: list[str] = []
            params: list[str] = []
            path = None
            url = None
            for k, v in obj.items():
                lk = str(k).lower()
                if lk in _STATUS_KEYS:
                    try:
                        status = int(v)
                    except (TypeError, ValueError):
                        pass
                elif lk in _TITLE_KEYS and isinstance(v, str):
                    title = v
                elif lk in _TECH_KEYS:
                    tech.extend(_norm_list(v))
                elif lk in _SERVICE_KEYS and isinstance(v, str):
                    service = v
                elif lk in _METHOD_KEYS:
                    methods.extend(_norm_list(v))
                elif lk in _PARAM_KEYS:
                    params.extend(_norm_list(v))
                elif lk == "path" and isinstance(v, str):
                    path = v
                elif lk == "url" and isinstance(v, str):
                    url = v

            if url:
                _upsert_from_url(url, source_tool, cache)
            elif _in_scope(host, cache):
                if port or path or status or title or tech or service:
                    store.upsert_sitemap_asset(
                        host=host, port=port, path=path, status_code=status,
                        title=title, technologies=tech, service=service,
                        methods=methods, params=params, source_tool=source_tool,
                    )
                elif local_host:
                    store.upsert_sitemap_asset(host=host, source_tool=source_tool)

        new_ctx = {"host": host, "port": port}
        for v in obj.values():
            _walk(v, source_tool, new_ctx, cache)
        return

    if isinstance(obj, (list, tuple)):
        for item in obj:
            _walk(item, source_tool, ctx, cache)
        return


def ingest_tool_result(tool_name: str, result: Any) -> None:
    if not isinstance(result, (dict, list)):
        return
    if isinstance(result, dict) and result.get("error"):
        return
    try:
        _walk(result, tool_name, cache={})
    except Exception:
        pass


def _endpoint_url(asset) -> str:
    if asset.url:
        return asset.url
    scheme = asset.scheme or ("https" if asset.port == 443 else "http")
    port = asset.port
    default_port = 443 if scheme == "https" else 80
    netloc = asset.host if (port is None or port == default_port) else f"{asset.host}:{port}"
    path = asset.path or "/"
    return f"{scheme}://{netloc}{path}"


def list_known_endpoints(host_filter: Optional[str] = None) -> list[dict]:
    host_filter = (host_filter or "").strip().lower()
    out = []
    for asset in store.iter_sitemap_assets():
        if host_filter and host_filter not in asset.host:
            continue
        out.append({
            "url": _endpoint_url(asset),
            "host": asset.host,
            "port": asset.port,
            "path": asset.path or "/",
            "methods": list(asset.methods) if asset.methods else ["GET"],
            "status_code": asset.status_code,
            "title": asset.title,
        })
    out.sort(key=lambda e: (e["host"], e["port"] or 0, e["path"]))
    return out


def match_endpoint(url: str) -> Optional[dict]:
    try:
        parts = urlsplit(url)
    except Exception:
        return None
    if not parts.hostname:
        return None
    host = parts.hostname.strip().lower().rstrip(".")
    scheme = parts.scheme or "http"
    port = parts.port or (443 if scheme == "https" else 80)
    norm_path = (parts.path or "").rstrip("/") or ("/" if parts.path else "")
    key = f"{host}|{port}|{norm_path}"
    asset = store.get_sitemap_asset(key)
    if asset is None:
        return None
    return {
        "url": _endpoint_url(asset),
        "host": asset.host,
        "port": asset.port,
        "path": asset.path or "/",
        "methods": list(asset.methods) if asset.methods else [],
        "status_code": asset.status_code,
        "title": asset.title,
        "source_tools": list(asset.source_tools),
    }


def ingest_finding(target: str, title: str, vector_type: str, confidence: str) -> None:
    if not target:
        return
    host = target
    path = None
    scheme = None
    port = None
    if "://" in target:
        try:
            parts = urlsplit(target)
            if parts.hostname:
                host, path, scheme, port = parts.hostname, parts.path or None, parts.scheme, parts.port
        except Exception:
            pass
    if not _in_scope(host, {}):
        return
    try:
        store.upsert_sitemap_asset(
            host=host, scheme=scheme, port=port, path=path,
            note=f"Finding: {title} ({vector_type}, {confidence})",
            source_tool="finding",
        )
    except Exception:
        pass
