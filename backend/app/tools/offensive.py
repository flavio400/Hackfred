from __future__ import annotations

import difflib
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any

import requests
import requests.adapters

logger = logging.getLogger("offensive")

DEFAULT_MAX_BODY_CHARS = 20_000
DEFAULT_TIMEOUT = 15



_session = requests.Session()
_session.mount(
    "http://",
    requests.adapters.HTTPAdapter(pool_connections=10, pool_maxsize=10),
)
_session.mount(
    "https://",
    requests.adapters.HTTPAdapter(pool_connections=10, pool_maxsize=10),
)


DEFAULT_BROWSER_HEADERS: dict[str, str] = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,image/apng,*/*;q=0.8"
    ),
    "Accept-Language": "it-IT,it;q=0.9,en-US;q=0.8,en;q=0.7",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Sec-Ch-Ua": '"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"',
    "Sec-Ch-Ua-Mobile": "?0",
    "Sec-Ch-Ua-Platform": '"Windows"',
}


def _with_default_browser_headers(headers: dict | None) -> dict:
    headers = dict(headers or {})
    existing_lower = {k.lower() for k in headers}
    merged = dict(headers)
    for name, value in DEFAULT_BROWSER_HEADERS.items():
        if name.lower() not in existing_lower:
            merged[name] = value
    return merged


@dataclass
class RequestLog:
    method: str
    url: str
    headers: dict
    body: str | None
    proxy: str | None
    verify_tls: bool
    timestamp: float = field(default_factory=time.time)


def send_crafted_request(
    method: str,
    url: str,
    headers: dict | None = None,
    body: str | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    *,
    params: dict | None = None,
    allow_redirects: bool = False,
    verify_tls: bool = True,
    proxy: str | None = None,
    retries_on_transport_error: int = 0,
    retry_backoff_seconds: float = 1.0,
    max_body_chars: int = DEFAULT_MAX_BODY_CHARS,
    repeat: int = 1,
    repeat_delay_seconds: float = 0.0,
) -> dict:
    
    proxies = {"http": proxy, "https": proxy} if proxy else None

    def _do_once() -> dict:
        last_exc: Exception | None = None
        attempts = max(1, retries_on_transport_error + 1)
        for attempt in range(1, attempts + 1):
            try:
                t0 = time.monotonic()
                resp = _session.request(
                    method=method.upper(),
                    url=url,
                    headers=_with_default_browser_headers(headers),
                    params=params,
                    data=body,
                    timeout=timeout,
                    allow_redirects=allow_redirects,
                    verify=verify_tls,
                    proxies=proxies,
                )
                elapsed_ms = int((time.monotonic() - t0) * 1000)

                raw_body = resp.text
                truncated = len(raw_body) > max_body_chars
                result = {
                    "ok": True,
                    "status_code": resp.status_code,
                    "headers": dict(resp.headers),
                    "body": raw_body[:max_body_chars],
                    "body_truncated": truncated,
                    "body_full_length": len(raw_body),
                    "elapsed_ms": elapsed_ms,
                    "attempt": attempt,
                }
                if allow_redirects and resp.history:
                    result["redirect_chain"] = [
                        {"status_code": r.status_code, "url": r.url}
                        for r in resp.history
                    ] + [{"status_code": resp.status_code, "url": resp.url}]
                return result

            except requests.RequestException as e:
                last_exc = e
                logger.warning(
                    "offensive: tentativo %s/%s fallito per %s %s: %s",
                    attempt, attempts, method.upper(), url, e,
                )
                if attempt < attempts:
                    time.sleep(retry_backoff_seconds)
                continue

        return {"ok": False, "error": str(last_exc), "attempts": attempts}

    if repeat <= 1:
        return _do_once()

    runs = []
    for i in range(repeat):
        runs.append(_do_once())
        if repeat_delay_seconds and i < repeat - 1:
            time.sleep(repeat_delay_seconds)

    ok_runs = [r for r in runs if r.get("ok")]
    timings = [r["elapsed_ms"] for r in ok_runs]
    return {
        "ok": len(ok_runs) > 0,
        "runs": runs,
        "summary": {
            "count": len(runs),
            "ok_count": len(ok_runs),
            "min_ms": min(timings) if timings else None,
            "max_ms": max(timings) if timings else None,
            "avg_ms": (sum(timings) / len(timings)) if timings else None,
            "status_codes": [r.get("status_code") for r in runs],
        },
    }



_DENIED_STATUS_CODES = {401, 403, 404}
_AUTH_HEADER_NAMES = {
    "authorization", "cookie", "x-api-key", "x-auth-token", "x-access-token",
}


def _status_class(status_code: int | None) -> str:
    if status_code is None:
        return "unknown"
    if status_code in _DENIED_STATUS_CODES:
        return "denied"
    if 200 <= status_code < 300:
        return "allowed"
    if 300 <= status_code < 400:
        return "redirect"
    if 500 <= status_code < 600:
        return "server_error"
    return "other"


def _json_top_level_fields(body: str | None) -> set[str] | None:
    if not body:
        return None
    try:
        parsed = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return None
    if isinstance(parsed, dict):
        return set(parsed.keys())
    if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
        return set(parsed[0].keys())
    return set()


def _auth_header_snapshot(headers: dict | None) -> dict[str, str]:
    headers = headers or {}
    return {k.lower(): v for k, v in headers.items() if k.lower() in _AUTH_HEADER_NAMES}


def _compute_semantic_signals(
    baseline_req: dict, variant_req: dict, r1: dict, r2: dict,
) -> dict[str, Any]:
    status_class_baseline = _status_class(r1.get("status_code") if r1.get("ok") else None)
    status_class_variant = _status_class(r2.get("status_code") if r2.get("ok") else None)

    fields_baseline = _json_top_level_fields(r1.get("body")) if r1.get("ok") else None
    fields_variant = _json_top_level_fields(r2.get("body")) if r2.get("ok") else None
    json_field_diff = None
    if fields_baseline is not None or fields_variant is not None:
        fb, fv = fields_baseline or set(), fields_variant or set()
        json_field_diff = {
            "only_in_baseline": sorted(fb - fv),
            "only_in_variant": sorted(fv - fb),
        }

    auth_baseline = _auth_header_snapshot(baseline_req.get("headers"))
    auth_variant = _auth_header_snapshot(variant_req.get("headers"))
    auth_header_diff: dict[str, dict[str, bool]] = {}
    for name in sorted(set(auth_baseline) | set(auth_variant)):
        v1, v2 = auth_baseline.get(name), auth_variant.get(name)
        if v1 != v2:
            auth_header_diff[name] = {
                "present_in_baseline": v1 is not None,
                "present_in_variant": v2 is not None,
            }
    identity_changed = bool(auth_header_diff)

    access_states = {status_class_baseline, status_class_variant}
    suspected = identity_changed and access_states == {"denied", "allowed"}
    anomalia_sospetta = None
    if suspected:
        changed_headers = ", ".join(sorted(auth_header_diff))
        anomalia_sospetta = (
            "pattern tipico IDOR/broken access control: identità diversa tra "
            f"baseline e variant ({changed_headers}), stato di accesso passa da "
            f"'{status_class_baseline}' a '{status_class_variant}'"
        )

    return {
        "status_class": {"baseline": status_class_baseline, "variant": status_class_variant},
        "json_field_diff": json_field_diff,
        "auth_header_diff": auth_header_diff,
        "identity_changed": identity_changed,
        "anomalia_sospetta": anomalia_sospetta,
    }


def diff_requests(
    baseline: dict,
    variant: dict,
    *,
    compare_headers: bool = True,
    ignore_header_names: tuple[str, ...] = (
        "date", "x-request-id", "cf-ray", "etag", "set-cookie",
    ),
) -> dict:
    
    r1 = send_crafted_request(**baseline)
    r2 = send_crafted_request(**variant)

    diff_text = ""
    if r1.get("ok") and r2.get("ok"):
        diff_text = "\n".join(
            difflib.unified_diff(
                r1["body"].splitlines(),
                r2["body"].splitlines(),
                fromfile="baseline",
                tofile="variant",
                lineterm="",
            )
        )[:8000]

    header_diff: dict[str, Any] = {}
    status_changed = None
    if r1.get("ok") and r2.get("ok"):
        status_changed = r1["status_code"] != r2["status_code"]
        if compare_headers:
            h1 = {k.lower(): v for k, v in r1["headers"].items()}
            h2 = {k.lower(): v for k, v in r2["headers"].items()}
            ignored = {h.lower() for h in ignore_header_names}
            keys = (set(h1) | set(h2)) - ignored
            for k in sorted(keys):
                v1, v2 = h1.get(k), h2.get(k)
                if v1 != v2:
                    header_diff[k] = {"baseline": v1, "variant": v2}

    semantic_signals = _compute_semantic_signals(baseline, variant, r1, r2)

    return {
        "baseline": r1,
        "variant": r2,
        "status_code_changed": status_changed,
        "body_length_delta": (
            r1["body_full_length"] - r2["body_full_length"]
            if r1.get("ok") and r2.get("ok")
            else None
        ),
        "header_diff": header_diff,
        "diff": diff_text,
        "semantic_signals": semantic_signals,
        "anomalia_sospetta": semantic_signals["anomalia_sospetta"],
    }



def test_access_control_matrix(
    url_template: str,
    identities: list[dict],
    resources: list[dict],
    method: str = "GET",
    body_template: str | None = None,
    extra_headers: dict | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    verify_tls: bool = True,
    proxy: str | None = None,
    success_status_codes: list[int] | None = None,
    max_requests: int = 200,
) -> dict:
    
    proxies = {"http": proxy, "https": proxy} if proxy else None
    codes = tuple(success_status_codes) if success_status_codes else tuple(range(200, 300))

    total = len(identities) * len(resources)
    if total > max_requests:
        return {
            "error": (
                f"la matrice richiederebbe {total} richieste, oltre il limite "
                f"max_requests={max_requests}: riduci identities/resources o alza "
                "il limite esplicitamente."
            )
        }

    cells: list[dict] = []
    anomalies: list[dict] = []

    for identity in identities:
        headers = dict(extra_headers or {})
        headers.update(identity.get("headers") or {})
        cookies = identity.get("cookies") or {}
        if cookies:
            existing = headers.get("Cookie") or headers.get("cookie")
            cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
            headers["Cookie"] = "; ".join(p for p in [existing, cookie_str] if p)
        headers = _with_default_browser_headers(headers)

        for resource in resources:
            value = str(resource.get("value", ""))
            url = url_template.replace("{resource}", value)
            body = body_template.replace("{resource}", value) if body_template else None

            status_code = None
            body_len = None
            elapsed_ms = None
            error = None
            ok = True
            try:
                t0 = time.monotonic()
                resp = _session.request(
                    method=method.upper(),
                    url=url,
                    headers=headers,
                    data=body,
                    timeout=timeout,
                    allow_redirects=False,
                    verify=verify_tls,
                    proxies=proxies,
                )
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                status_code = resp.status_code
                body_len = len(resp.text)
            except requests.RequestException as e:
                ok = False
                error = str(e)

            is_owner = resource.get("owner") == identity.get("name")
            accessible = ok and status_code in codes
            anomaly = None
            if ok:
                if accessible and not is_owner:
                    anomaly = "IDOR_SOSPETTO: identità non proprietaria ha ottenuto accesso"
                elif not accessible and is_owner:
                    anomaly = "ACCESSO_NEGATO_AL_PROPRIETARIO: possibile falso positivo o permessi troppo stretti"

            cell = {
                "identity": identity.get("name"),
                "resource": resource.get("name"),
                "owner": resource.get("owner"),
                "is_owner": is_owner,
                "status_code": status_code,
                "body_length": body_len,
                "elapsed_ms": elapsed_ms,
                "accessible": accessible,
                "anomaly": anomaly,
                "error": error,
            }
            cells.append(cell)
            if anomaly:
                anomalies.append(cell)

    return {
        "ok": True,
        "matrix": cells,
        "anomalies": anomalies,
        "summary": {
            "total_requests": len(cells),
            "anomaly_count": len(anomalies),
            "identities": [i.get("name") for i in identities],
            "resources": [r.get("name") for r in resources],
        },
    }




def _run_one_cell(
    cell: dict,
    url_template: str | None,
    method_default: str,
    body_template: str | None,
    extra_headers: dict | None,
    timeout: int,
    verify_tls: bool,
    proxy_dict: dict | None,
    codes: tuple,
) -> dict:
    
    identity = cell.get("identity") or {}
    resource = cell.get("resource") or {}

    headers = dict(extra_headers or {})
    headers.update(identity.get("headers") or {})
    cookies = identity.get("cookies") or {}
    if cookies:
        existing = headers.get("Cookie") or headers.get("cookie")
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        headers["Cookie"] = "; ".join(p for p in [existing, cookie_str] if p)
    headers = _with_default_browser_headers(headers)

    method = (cell.get("method") or method_default or "GET").upper()

    url = cell.get("url")
    if not url:
        if not url_template:
            return {
                "identity": identity.get("name"),
                "resource": resource.get("name") or cell.get("endpoint_label"),
                "error": "cella senza 'url' esplicito e senza url_template fornito",
                "ok": False,
            }
        value = str(resource.get("value", ""))
        url = url_template.replace("{resource}", value)

    body = None
    if cell.get("body") is not None:
        body = cell["body"]
    elif body_template:
        value = str(resource.get("value", ""))
        body = body_template.replace("{resource}", value)

    status_code = None
    body_len = None
    elapsed_ms = None
    error = None
    ok = True
    try:
        t0 = time.monotonic()
        resp = _session.request(
            method=method,
            url=url,
            headers=headers,
            data=body,
            timeout=timeout,
            allow_redirects=False,
            verify=verify_tls,
            proxies=proxy_dict,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        status_code = resp.status_code
        body_len = len(resp.text)
    except requests.RequestException as e:
        ok = False
        error = str(e)

    accessible = ok and status_code in codes

    anomaly = None
    expected_access = cell.get("expected_access")
    if ok and expected_access is not None:
        if accessible and not expected_access:
            anomaly = "ACCESSO_INATTESO: identità ha ottenuto accesso nonostante expected_access=false"
        elif not accessible and expected_access:
            anomaly = "ACCESSO_NEGATO_INATTESO: identità attesa come autorizzata ma l'accesso è stato negato"
    elif ok and resource.get("owner"):
        is_owner = resource.get("owner") == identity.get("name")
        if accessible and not is_owner:
            anomaly = "IDOR_SOSPETTO: identità non proprietaria ha ottenuto accesso"
        elif not accessible and is_owner:
            anomaly = "ACCESSO_NEGATO_AL_PROPRIETARIO: possibile falso positivo o permessi troppo stretti"

    return {
        "cell_id": cell.get("id"),
        "identity": identity.get("name"),
        "resource": resource.get("name") or cell.get("endpoint_label"),
        "url": url,
        "method": method,
        "owner": resource.get("owner"),
        "expected_access": expected_access,
        "status_code": status_code,
        "body_length": body_len,
        "elapsed_ms": elapsed_ms,
        "accessible": accessible,
        "anomaly": anomaly,
        "error": error,
    }


def test_access_control_cells(
    cells: list[dict],
    url_template: str | None = None,
    method: str = "GET",
    body_template: str | None = None,
    extra_headers: dict | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    verify_tls: bool = True,
    proxy: str | None = None,
    success_status_codes: list[int] | None = None,
    max_requests: int = 500,
) -> dict:
    
    if not cells:
        return {"error": "nessuna cella da eseguire (lista 'cells' vuota)"}
    if len(cells) > max_requests:
        return {
            "error": (
                f"la richiesta coinvolge {len(cells)} celle, oltre il limite "
                f"max_requests={max_requests}: riduci le celle selezionate o alza "
                "il limite esplicitamente."
            )
        }

    proxies = {"http": proxy, "https": proxy} if proxy else None
    codes = tuple(success_status_codes) if success_status_codes else tuple(range(200, 300))

    results = [
        _run_one_cell(
            cell, url_template, method, body_template, extra_headers,
            timeout, verify_tls, proxies, codes,
        )
        for cell in cells
    ]
    anomalies = [r for r in results if r.get("anomaly")]

    return {
        "ok": True,
        "matrix": results,
        "anomalies": anomalies,
        "summary": {
            "total_requests": len(results),
            "anomaly_count": len(anomalies),
            "identities": sorted({r["identity"] for r in results if r.get("identity")}),
            "resources": sorted({r["resource"] for r in results if r.get("resource")}),
        },
    }
