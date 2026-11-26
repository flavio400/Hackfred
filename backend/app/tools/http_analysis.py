from __future__ import annotations

import base64
import json
import re
import xml.etree.ElementTree as ET
from urllib.parse import parse_qs, unquote, urlparse

INTERESTING_PARAM_HINTS = [
    r"id$", r"^id", r"file", r"path", r"url", r"redirect", r"next",
    r"token", r"key", r"cmd", r"exec", r"query", r"search", r"user",
    r"role", r"admin", r"debug", r"callback", r"template", r"lang",
    r"email", r"phone", r"otp", r"password", r"pwd", r"verify", r"confirm",
    r"account", r"order", r"invoice", r"amount", r"price", r"discount",
    r"coupon", r"promo", r"address", r"^ip$", r"host", r"proxy", r"fetch",
    r"target", r"dest", r"continue", r"return", r"^out$", r"view", r"load",
    r"include", r"page", r"document", r"download", r"upload", r"^type$",
    r"action", r"mode", r"sort", r"format", r"import", r"export", r"service",
    r"webhook", r"secret", r"signature", r"hash", r"session", r"^sid$", r"auth",
]
INTERESTING_HEADER_HINTS = [
    "authorization", "x-api-key", "cookie", "x-forwarded-for",
    "x-forwarded-host", "x-original-url", "x-rewrite-url",
    "x-auth-token", "x-access-token", "x-csrf-token", "x-xsrf-token",
    "proxy-authorization",
]

REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
REDIRECT_PARAM_NAME_RE = re.compile(r"url|redirect|next|return|continue|dest|target|\bout\b", re.I)

SECURITY_RESPONSE_HEADERS_HTML = [
    "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy",
]

SENSITIVE_DATA_PATTERNS = [
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----")),
    ("generic_secret_assignment", re.compile(
        r'(?i)"(?:api[_-]?key|secret|access[_-]?token|client[_-]?secret|private[_-]?key)"\s*:\s*"([^"]{8,})"'
    )),
    ("internal_ip", re.compile(
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
    )),
]

ERROR_SIGNATURES = [
    ("sql_error", re.compile(
        r"(?i)(SQL syntax.*MySQL|Warning: (?:mysql|pg)_|ORA-\d{5}|SQLSTATE\[|System\.Data\.SqlClient|PostgreSQL.*ERROR|SQLite3::|ODBC SQL)"
    )),
    ("stack_trace", re.compile(
        r"(?i)(Traceback \(most recent call last\)|at java\.|Exception in thread|System\.NullReferenceException|Unhandled exception)"
    )),
    ("framework_error_page", re.compile(
        r"(?i)(Whitelabel Error Page|Server Error in .* Application|Fatal error:|django\.core\.exceptions)"
    )),
    ("debug_info", re.compile(r"(?i)(DEBUG\s*=\s*True|X-Debug-Token|phpinfo\()")),
]

CSRF_TOKEN_NAME_RE = re.compile(r"(?i)csrf|xsrf|authenticity_token|_token\b")

ID_LIKE_PATH_SEGMENT_RE = re.compile(
    r"^(?:\d{2,}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-f]{16,40})$"
)

SENSITIVE_DATA_BODY_SCAN_LIMIT = 20000


ABSOLUTE_URL_VALUE_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://\S+$")

INTERNAL_HOST_RE = re.compile(
    r"(?i)^(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|"
    r"169\.254\.169\.254|"
    r"\[?::1\]?|"
    r"[a-z0-9][a-z0-9\-]*\.(?:internal|local))$"
)

SQLI_PROBE_RE = re.compile(r"['\"`]|\bOR\b\s+\d|1\s*=\s*1|--|#|\bSELECT\b", re.I)

TRAVERSAL_PROBE_RE = re.compile(
    r"(?:\.\.[/\\]|%2e%2e(?:%2f|%5c|/)|/etc/(?:passwd|shadow)|[cC]:\\\\|boot\.ini)",
    re.I,
)

TEMPLATE_CMD_PROBE_RE = re.compile(
    r"\{\{[^}]{1,80}\}\}|\$\{[^}]{1,80}\}|`[^`]{1,80}`"
    r"|;\s*(?:cat|id|whoami|ls|echo|uname)\b|\|\s*(?:cat|id|whoami|ls|echo|uname)\b",
    re.I,
)

ARITH_TEMPLATE_RE = re.compile(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}|\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}")

DIRECTORY_LISTING_RE = re.compile(
    r"(?i)(?:<title>\s*Index of\s*/|Directory listing for\s*/|\bParent Directory\b.*?<a\s+href)"
)

SENSITIVE_PATHS = (
    "/.env", "/.git", "/.svn", "/.DS_Store", "/backup", "/web.config",
    "/debug", "/actuator", "/swagger", "/swagger.json", "/api-docs",
    "/graphql", "/server-status", "/phpinfo",
)

AUTH_FLOW_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:login|signin|sign-in|register|signup|sign-up|"
    r"password[-_]?reset|forgot[-_]?password|reset[-_]?password)(?:/|$|\?)"
)

MASS_ASSIGNMENT_FIELD_RE = re.compile(
    r"(?i)^(?:role|roles|role_id|is_admin|admin|administrator|permissions?"
    r"|is_[a-z_]+|scope|group|groups|level|privilege|privileges|user_type)$"
)

VERSION_HEADER_RE = re.compile(r"(?i)(server|x-powered-by|x-aspnet-version|x-generator)")

JWT_SEGMENT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.?[A-Za-z0-9_.-]*$")


def _decode_jwt_alg(token: str) -> str | None:
    if not JWT_SEGMENT_RE.match(token or ""):
        return None
    try:
        seg = token.split(".", 1)[0]
        seg += "=" * (-len(seg) % 4)
        header = json.loads(base64.urlsafe_b64decode(seg).decode("utf-8", errors="replace"))
        alg = header.get("alg")
        return str(alg).lower() if alg else None
    except Exception:
        return None


def _extract_jwt_tokens(req_headers: dict, resp_headers: dict, all_param_items) -> list[str]:
    tokens: list[str] = []
    auth = req_headers.get("Authorization") or req_headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        candidate = auth[7:].strip()
        if JWT_SEGMENT_RE.match(candidate):
            tokens.append(candidate)
    for headers in (req_headers, resp_headers):
        for k, v in headers.items():
            if k.lower() != "cookie":
                continue
            for part in v.split(";"):
                val = part.split("=", 1)[1].strip() if "=" in part else ""
                if JWT_SEGMENT_RE.match(val):
                    tokens.append(val)
    for _, value in all_param_items:
        if JWT_SEGMENT_RE.match(value):
            tokens.append(value)
    seen: set[str] = set()
    out = []
    for t in tokens:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


def _param_is_interesting(name: str) -> bool:
    n = name.lower()
    return any(re.search(p, n) for p in INTERESTING_PARAM_HINTS)


def _parse_headers(lines: list[str]) -> tuple[dict[str, str], list[tuple[str, str]]]:
    headers: dict[str, str] = {}
    multi: list[tuple[str, str]] = []
    for line in lines:
        if not line.strip():
            break
        if ":" in line:
            k, v = line.split(":", 1)
            k, v = k.strip(), v.strip()
            headers[k] = v
            multi.append((k, v))
    return headers, multi


def _parse_raw_http(block: str) -> dict | None:
    block = block.strip("\r\n")
    if not block.strip():
        return None
    lines = block.splitlines()
    if not lines:
        return None
    request_line = lines[0].strip()
    m = re.match(r"(\w+)\s+(\S+)\s+HTTP/\d+(?:\.\d+)?", request_line)
    if not m:
        return None
    method, path = m.group(1), m.group(2)

    i = 1
    while i < len(lines) and lines[i].strip():
        i += 1
    headers, headers_multi = _parse_headers(lines[1:i])
    body = "\n".join(lines[i + 1:]).strip()

    host = headers.get("Host") or headers.get("host") or ""
    scheme = "https"
    full_url = f"{scheme}://{host}{path}" if host else path

    return {
        "method": method,
        "url": full_url,
        "headers": headers,
        "headers_multi": headers_multi,
        "body": body,
    }


def _parse_raw_response(block: str) -> dict | None:
    block = block.strip("\r\n")
    if not block.strip():
        return None
    lines = block.splitlines()
    if not lines:
        return None
    status_line = lines[0].strip()
    m = re.match(r"HTTP/\d+(?:\.\d+)?\s+(\d{3})\s*(.*)", status_line)
    if not m:
        return None
    status_code = int(m.group(1))
    reason = m.group(2).strip()

    i = 1
    while i < len(lines) and lines[i].strip():
        i += 1
    headers, headers_multi = _parse_headers(lines[1:i])
    body = "\n".join(lines[i + 1:]).strip()

    return {
        "status_code": status_code,
        "reason": reason,
        "headers": headers,
        "headers_multi": headers_multi,
        "body": body,
    }


def _parse_burp_xml(xml_text: str) -> list[dict]:
    root = ET.fromstring(xml_text)
    out = []
    for item in root.findall(".//item"):
        url_el = item.find("url")
        req_el = item.find("request")
        method_el = item.find("method")
        mimetype_el = item.find("mimetype")
        status_el = item.find("status")
        resp_el = item.find("response")
        if req_el is None:
            continue
        raw = req_el.text or ""
        if (req_el.get("base64") or "").lower() == "true":
            try:
                raw = base64.b64decode(raw).decode("utf-8", errors="replace")
            except Exception:
                pass
        parsed = _parse_raw_http(raw)
        if not parsed:
            continue
        if url_el is not None and url_el.text:
            parsed["url"] = url_el.text
        if method_el is not None and method_el.text:
            parsed["method"] = method_el.text
        if mimetype_el is not None and mimetype_el.text:
            parsed["mimetype"] = mimetype_el.text

        response_parsed = None
        if resp_el is not None and resp_el.text:
            resp_raw = resp_el.text
            if (resp_el.get("base64") or "").lower() == "true":
                try:
                    resp_raw = base64.b64decode(resp_raw).decode("utf-8", errors="replace")
                except Exception:
                    resp_raw = ""
            response_parsed = _parse_raw_response(resp_raw)
        if response_parsed is None and status_el is not None and status_el.text:
            try:
                response_parsed = {
                    "status_code": int(status_el.text),
                    "reason": "",
                    "headers": {},
                    "headers_multi": [],
                    "body": "",
                }
            except ValueError:
                response_parsed = None
        if response_parsed is not None:
            parsed["response"] = response_parsed

        out.append(parsed)
    return out


_RAW_REQUEST_LINE_RE = re.compile(
    r"^(?:[A-Z][A-Z0-9_-]{1,15})\s+\S+\s+HTTP/\d", re.MULTILINE
)


def decode_uploaded_text(data: bytes) -> str:
    if not data:
        return ""
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig", errors="replace")
    if b"\x00" in data[:400]:
        candidates = []
        for enc in ("utf-16-le", "utf-16-be"):
            try:
                text = data.decode(enc)
            except UnicodeDecodeError:
                continue
            score = sum(token in text for token in ("HTTP/", "<?xml", "<items", "GET ", "POST "))
            candidates.append((score, text))
        if candidates:
            candidates.sort(key=lambda c: c[0], reverse=True)
            return candidates[0][1]
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace")


def _normalize_dump_text(raw_text: str) -> str:
    if not raw_text:
        return ""
    text = raw_text.replace("\x00", "")
    return text.lstrip("\ufeff")


def _headers_from_any(raw_headers) -> tuple[dict, list]:
    headers: dict = {}
    multi: list = []
    items: list = []
    if isinstance(raw_headers, dict):
        items = list(raw_headers.items())
    elif isinstance(raw_headers, list):
        for h in raw_headers:
            if isinstance(h, dict) and "name" in h:
                items.append((str(h["name"]), str(h.get("value", ""))))
            elif isinstance(h, (list, tuple)) and len(h) == 2:
                items.append((str(h[0]), str(h[1])))
    for k, v in items:
        headers[str(k)] = str(v)
        multi.append((str(k), str(v)))
    return headers, multi


def _normalize_json_entry(d: dict) -> dict | None:
    if not isinstance(d, dict):
        return None
    req = d.get("request") if isinstance(d.get("request"), dict) else d
    url = req.get("url") or req.get("endpoint") or d.get("url") or ""
    method = req.get("method") or d.get("method") or "GET"
    headers, headers_multi = _headers_from_any(req.get("headers"))
    body = req.get("body")
    if body is None:
        post = req.get("postData")
        if isinstance(post, dict):
            body = post.get("text", "")
    if not url:
        return None
    entry = {
        "method": str(method).upper() if method else "GET",
        "url": str(url),
        "headers": headers,
        "headers_multi": headers_multi,
        "body": body or "",
    }
    resp = d.get("response") if isinstance(d.get("response"), dict) else None
    if resp:
        status = resp.get("status_code")
        if status is None:
            status = resp.get("status")
        if isinstance(status, str) and status.isdigit():
            status = int(status)
        rheaders, rmulti = _headers_from_any(resp.get("headers"))
        rbody = resp.get("body")
        if rbody is None:
            content = resp.get("content")
            if isinstance(content, dict):
                rbody = content.get("text", "")
        entry["response"] = {
            "status_code": status,
            "reason": resp.get("reason") or resp.get("statusText", "") or "",
            "headers": rheaders,
            "headers_multi": rmulti,
            "body": rbody or "",
        }
    return entry


def _parse_json_lines(text: str) -> list | None:
    rows: list = []
    for line in text.splitlines():
        line = line.strip().rstrip(",")
        if not line or line in ("[", "]", "{}"):
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            return None
    return rows or None


def _split_raw_blocks(text: str) -> list[str]:
    blocks = re.split(r"\n(?:=====+|-----+)\n", text)
    out: list[str] = []
    for block in blocks:
        starts = [m.start() for m in _RAW_REQUEST_LINE_RE.finditer(block)]
        if not starts:
            out.append(block)
            continue
        for i, start in enumerate(starts):
            end = starts[i + 1] if i + 1 < len(starts) else len(block)
            out.append(block[start:end])
    return out


def parse_http_dump(raw_text: str, fmt: str = "auto") -> list[dict]:
    text = _normalize_dump_text(raw_text).strip()
    auto_detected = fmt == "auto"
    if auto_detected:
        probe = text[:1000]
        if (
            probe.startswith("<?xml")
            or probe.startswith("<BurpExtender")
            or re.search(r"<items\b", probe) is not None
        ):
            fmt = "burp_xml"
        elif probe.startswith("[") or probe.startswith("{"):
            fmt = "json"
        else:
            fmt = "raw"

    if fmt == "burp_xml":
        try:
            return _parse_burp_xml(text)
        except ET.ParseError:
            if not auto_detected:
                raise
            recovered = [
                parsed
                for parsed in (_parse_raw_http(b) for b in _split_raw_blocks(text))
                if parsed
            ]
            if recovered:
                return recovered
            raise

    if fmt == "json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = _parse_json_lines(text)
            if data is None:
                raise

        if isinstance(data, dict):
            log = data.get("log")
            if isinstance(log, dict) and isinstance(log.get("entries"), list):
                data = log["entries"]
            else:
                data = [data]
        if not isinstance(data, list):
            data = [data]

        out = []
        for d in data:
            entry = _normalize_json_entry(d)
            if entry is not None:
                out.append(entry)
        return out

    out = []
    for block in _split_raw_blocks(text):
        parsed = _parse_raw_http(block)
        if parsed:
            out.append(parsed)
    return out


def _extract_signals(parsed: dict) -> list[dict]:
    signals: list[dict] = []

    url = parsed.get("url", "")
    parsed_url = urlparse(url)
    method = (parsed.get("method") or "GET").upper()
    req_headers = parsed.get("headers", {}) or {}
    req_headers_lower = {k.lower() for k in req_headers}

    resp = parsed.get("response") or {}
    status_code = resp.get("status_code")
    resp_headers = resp.get("headers", {}) or {}
    resp_headers_multi = resp.get("headers_multi", []) or []
    resp_headers_lower = {k.lower() for k in resp_headers}
    resp_body = resp.get("body", "") or ""
    content_type = (resp_headers.get("Content-Type") or resp_headers.get("content-type") or "").lower()
    is_html = "html" in content_type or (parsed.get("mimetype", "").upper() == "HTML")

    qs_params = parse_qs(parsed_url.query)
    body_params: dict[str, list[str]] = {}
    body = parsed.get("body", "") or ""
    ctype_req = (req_headers.get("Content-Type") or req_headers.get("content-type") or "").lower()
    body_json = None
    if "application/x-www-form-urlencoded" in ctype_req:
        body_params = parse_qs(body)
    elif "application/json" in ctype_req:
        try:
            body_json = json.loads(body)
            if isinstance(body_json, dict):
                body_params = {k: [v] if not isinstance(v, list) else [str(x) for x in v]
                                for k, v in body_json.items()}
        except Exception:
            pass

    all_param_items: list[tuple[str, str]] = []
    for name, values in qs_params.items():
        for v in values:
            all_param_items.append((name, v))
    for name, values in body_params.items():
        for v in values:
            all_param_items.append((name, str(v)))

    location = resp_headers.get("Location") or resp_headers.get("location")
    for name, value in all_param_items:
        if not REDIRECT_PARAM_NAME_RE.search(name):
            continue
        confirmed = False
        if status_code in REDIRECT_STATUS_CODES and location:
            decoded_val = unquote(value)
            if decoded_val and (decoded_val in location or location in decoded_val):
                signals.append({
                    "type": "open_redirect",
                    "confidence": "high",
                    "detail": f"param '{name}' corrisponde a Location della risposta ({status_code}): {location[:150]}",
                })
                confirmed = True
        if not confirmed:
            signals.append({
                "type": "open_redirect_candidate",
                "confidence": "medium",
                "detail": f"param '{name}'='{value[:80]}' controlla un redirect/URL, non confermato da una response 3xx nel dump",
            })

    if resp_body and is_html:
        seen_names = set()
        for name, value in all_param_items:
            v = value.strip()
            if len(v) >= 4 and v in resp_body and name not in seen_names:
                seen_names.add(name)
                signals.append({
                    "type": "reflected_param",
                    "confidence": "medium",
                    "detail": f"valore del parametro '{name}' riflesso verbatim nel body HTML della risposta",
                })

    if is_html and isinstance(status_code, int) and 200 <= status_code < 400:
        for h in SECURITY_RESPONSE_HEADERS_HTML:
            if h.lower() not in resp_headers_lower:
                signals.append({
                    "type": f"missing_header:{h}",
                    "confidence": "low",
                    "detail": f"header di sicurezza '{h}' assente nella risposta",
                })
        if parsed_url.scheme == "https" and "strict-transport-security" not in resp_headers_lower:
            signals.append({
                "type": "missing_header:Strict-Transport-Security",
                "confidence": "low",
                "detail": "HSTS assente su risposta servita via HTTPS",
            })

    for k, v in resp_headers_multi:
        if k.lower() != "set-cookie":
            continue
        v_lower = v.lower()
        missing = []
        if parsed_url.scheme == "https" and "secure" not in v_lower:
            missing.append("Secure")
        if "httponly" not in v_lower:
            missing.append("HttpOnly")
        if "samesite" not in v_lower:
            missing.append("SameSite")
        if missing:
            cookie_name = v.split("=", 1)[0].strip()
            signals.append({
                "type": "cookie_missing_flags",
                "confidence": "low",
                "detail": f"cookie '{cookie_name}' impostato senza: {', '.join(missing)}",
            })

    acao = resp_headers.get("Access-Control-Allow-Origin") or resp_headers.get("access-control-allow-origin")
    acac = (resp_headers.get("Access-Control-Allow-Credentials")
            or resp_headers.get("access-control-allow-credentials") or "").strip().lower()
    origin_req = req_headers.get("Origin") or req_headers.get("origin")
    if acao:
        if acao.strip() == "*" and acac == "true":
            signals.append({
                "type": "cors_misconfiguration",
                "confidence": "high",
                "detail": "Access-Control-Allow-Origin: * insieme ad Allow-Credentials: true",
            })
        elif origin_req and acao.strip() == origin_req.strip():
            signals.append({
                "type": "cors_reflects_origin",
                "confidence": "high" if acac == "true" else "medium",
                "detail": (
                    f"ACAO riflette l'header Origin della richiesta ({origin_req})"
                    + (" INSIEME ad Allow-Credentials: true" if acac == "true" else "")
                ),
            })

    haystack = resp_body[:SENSITIVE_DATA_BODY_SCAN_LIMIT]
    for label, pattern in SENSITIVE_DATA_PATTERNS:
        m = pattern.search(haystack)
        if m:
            signals.append({
                "type": f"sensitive_data:{label}",
                "confidence": "medium",
                "detail": m.group(0)[:60],
            })

    for label, pattern in ERROR_SIGNATURES:
        m = pattern.search(haystack)
        if m:
            signals.append({
                "type": f"error_disclosure:{label}",
                "confidence": "high",
                "detail": m.group(0)[:100],
            })
    if status_code == 500:
        signals.append({
            "type": "server_error_5xx",
            "confidence": "low",
            "detail": "risposta con status 500: possibile innesco di un errore lato server da indagare",
        })

    if method in {"POST", "PUT", "PATCH", "DELETE"}:
        has_token = (
            any(CSRF_TOKEN_NAME_RE.search(n) for n, _ in all_param_items)
            or any(CSRF_TOKEN_NAME_RE.search(h) for h in req_headers)
        )
        has_cookie_auth = "cookie" in req_headers_lower
        has_bearer = "authorization" in req_headers_lower
        if has_cookie_auth and not has_bearer and not has_token:
            signals.append({
                "type": "csrf_candidate",
                "confidence": "low",
                "detail": f"{method} stateful autenticato via cookie, nessun token CSRF evidente in body/header",
            })

    if "graphql" in parsed_url.path.lower():
        signals.append({
            "type": "graphql_endpoint",
            "confidence": "low",
            "detail": "endpoint GraphQL: valutare introspection, query depth, batching",
        })
        query_text = ""
        if isinstance(body_json, dict):
            query_text = str(body_json.get("query", ""))
        if "__schema" in query_text or "__type" in query_text:
            signals.append({
                "type": "graphql_introspection_enabled",
                "confidence": "high",
                "detail": "query di introspection (__schema/__type) presente nella richiesta",
            })

    # --- 10) ID-like nel PATH (superficie IDOR oltre ai soli query/body param) ---
    path_segments = [s for s in parsed_url.path.split("/") if s]
    for seg in path_segments:
        if ID_LIKE_PATH_SEGMENT_RE.match(seg):
            signals.append({
                "type": "idor_path_segment",
                "confidence": "low",
                "detail": f"segmento di path simile a un ID/risorsa: '{seg}'",
            })
            break

    # PROMPT SE - estensione della superficie di segnali (11-20).

    for name, value in all_param_items:
        if value.isdigit():
            # per test di injection, da sola è solo superficie.
            signals.append({
                "type": "numeric_param_candidate",
                "confidence": "low",
                "detail": f"parametro numerico '{name}'={value[:60]} in query/body: superficie da testare",
            })
        if SQLI_PROBE_RE.search(value):
            reflected = bool(resp_body) and value in resp_body
            error_hit = any(p.search(resp_body) for _, p in ERROR_SIGNATURES) if resp_body else False
            if reflected and error_hit:
                signals.append({
                    "type": "sqli_candidate",
                    "confidence": "high",
                    "detail": (
                        f"parametro '{name}' con probe SQL ('{value[:80]}') riflesso nella "
                        f"risposta INSIEME a una firma di errore: incrocio request+response"
                    ),
                })
            elif reflected:
                signals.append({
                    "type": "sqli_candidate",
                    "confidence": "medium",
                    "detail": f"parametro '{name}' con probe SQL ('{value[:80]}') riflesso nella risposta",
                })
            else:
                signals.append({
                    "type": "sqli_candidate",
                    "confidence": "low",
                    "detail": f"parametro '{name}' con probe SQL ('{value[:80]}'), riflessione non osservabile nel dump",
                })

    for name, value in all_param_items:
        if not ABSOLUTE_URL_VALUE_RE.match(value):
            continue
        host = urlparse(value).hostname or ""
        if not host:
            continue
        if host == "169.254.169.254" or host.lower() in {"localhost", "127.0.0.1", "::1"}:
            signals.append({
                "type": "ssrf_candidate",
                "confidence": "high",
                "detail": (
                    f"parametro '{name}' punta a '{host}' (metadata cloud/loopback) e vale "
                    "come URL assoluto lato server: target SSRF di primissimo ordine"
                ),
            })
        elif INTERNAL_HOST_RE.match(host):
            signals.append({
                "type": "ssrf_candidate",
                "confidence": "medium",
                "detail": f"parametro '{name}' punta a host interno '{host}' ({value[:100]})",
            })
        else:
            signals.append({
                "type": "ssrf_candidate",
                "confidence": "low",
                "detail": f"parametro '{name}' contiene un URL assoluto verso terzi ({value[:100]})",
            })

    if "multipart/form-data" in ctype_req:
        file_fields = re.findall(
            r"name=\"([^\"]+)\";\s*filename=\"([^\"]*)\"", body
        )
        if file_fields:
            fields = ", ".join(n for n, _ in file_fields)
            save_confirmed = bool(resp_body) and bool(
                re.search(r"(?i)(?:upload|salvato|saved|written)[^\n]{0,120}|[\w./\\-]+\.(?:php|jsp|asp|aspx|txt|png|jpg)\b", resp_body)
            )
            signals.append({
                "type": "file_upload_endpoint",
                "confidence": "high" if save_confirmed else "medium",
                "detail": (
                    f"multipart/form-data con campi file ({fields})"
                    + (
                        "; la risposta contiene un path/nome file che suggerisce il salvataggio"
                        if save_confirmed
                        else ""
                    )
                ),
            })

    if method in {"POST", "PUT", "PATCH"} and isinstance(body_json, dict):
        sensitive_fields = [k for k in body_json if MASS_ASSIGNMENT_FIELD_RE.match(str(k))]
        if sensitive_fields:
            signals.append({
                "type": "mass_assignment_candidate",
                "confidence": "medium",
                "detail": (
                    f"{method} con body JSON che include campi sensibili osservati: "
                    f"{', '.join(sensitive_fields[:10])}"
                ),
            })

    for token in _extract_jwt_tokens(req_headers, resp_headers, all_param_items):
        alg = _decode_jwt_alg(token)
        if alg == "none":
            signals.append({
                "type": "jwt_alg_none",
                "confidence": "high",
                "detail": "token JWT osservato con header decodificabile che dichiara alg=none",
            })
        elif alg in {"hs256", "hs384", "hs512"}:
            signals.append({
                "type": "jwt_weak_alg",
                "confidence": "medium",
                "detail": f"token JWT osservato con alg={alg} (HMAC segreto condiviso: chiave debole = forgery)",
            })
    for k, v in resp_headers_multi:
        if k.lower() == "set-cookie" and JWT_SEGMENT_RE.match(v.split("=", 1)[-1].split(";")[0].strip()):
            if "httponly" not in v.lower():
                signals.append({
                    "type": "jwt_token_in_cookie_no_httponly",
                    "confidence": "medium",
                    "detail": "cookie di risposta contiene un JWT senza flag HttpOnly (leggibile da JS)",
                })

    for hh in ("Host", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Original-URL", "X-Rewrite-URL"):
        hv = req_headers.get(hh) or req_headers.get(hh.lower())
        if not hv:
            continue
        if location and hv in location:
            signals.append({
                "type": "host_header_reflection",
                "confidence": "high",
                "detail": f"header '{hh}: {hv}' riflesso nella Location della risposta ({location[:150]})",
            })
        elif resp_body and hv in resp_body:
            signals.append({
                "type": "host_header_reflection",
                "confidence": "medium",
                "detail": f"header '{hh}: {hv}' riflesso nel body della risposta",
            })
    vary = resp_headers.get("Vary") or resp_headers.get("vary") or ""
    if vary and "host" in vary.lower():
        signals.append({
            "type": "cache_key_candidate",
            "confidence": "medium",
            "detail": f"risposta con Vary: {vary[:80]}: la chiave di cache dipende dall'header, da testare con header non chiave",
        })

    for name, values in parse_qs(parsed_url.query).items():
        if len(values) > 1:
            signals.append({
                "type": "http_parameter_pollution",
                "confidence": "low",
                "detail": f"parametro '{name}' ripetuto {len(values)} volte nella query ({values[:3]})",
            })

    for name, value in all_param_items:
        if TRAVERSAL_PROBE_RE.search(value):
            confirmed = bool(resp_body) and bool(
                re.search(r"(?i)root:.*?:0:0:|<title>\s*Index of\s*/", resp_body)
            )
            signals.append({
                "type": "path_traversal_candidate",
                "confidence": "high" if confirmed else "medium",
                "detail": (
                    f"parametro '{name}' con probe di traversal ('{value[:80]}')"
                    + ("; la risposta mostra contenuto di file/directory" if confirmed else "")
                ),
            })

    for name, value in all_param_items:
        if not TEMPLATE_CMD_PROBE_RE.search(value):
            continue
        reflected = bool(resp_body) and value in resp_body
        evaluated = False
        m = ARITH_TEMPLATE_RE.search(value)
        if m and resp_body:
            a, b = m.group(1) or m.group(3), m.group(2) or m.group(4)
            if str(int(a) * int(b)) in resp_body:
                evaluated = True
        if evaluated:
            signals.append({
                "type": "template_injection_candidate",
                "confidence": "high",
                "detail": (
                    f"parametro '{name}' con probe aritmetico '{value[:60]}': la risposta "
                    "contiene il risultato calcolato, non la sintassi grezza"
                ),
            })
        elif reflected:
            signals.append({
                "type": "template_injection_candidate",
                "confidence": "medium",
                "detail": f"parametro '{name}' con sintassi template/command ('{value[:80]}') riflesso nella risposta",
            })
        else:
            signals.append({
                "type": "template_injection_candidate",
                "confidence": "low",
                "detail": f"parametro '{name}' con sintassi template/command ('{value[:80]}'), esito non osservabile",
            })

    # --- 20) esposizioni dirette: listing, file sensibili, endpoint di debug ---
    if resp_body and DIRECTORY_LISTING_RE.search(resp_body):
        signals.append({
            "type": "directory_listing",
            "confidence": "high",
            "detail": "risposta con firma HTML di directory listing aperta",
        })
    if "phpinfo()" in resp_body or "phpinfo" in parsed_url.path.lower():
        signals.append({
            "type": "phpinfo_exposure",
            "confidence": "high",
            "detail": "phpinfo() osservato nella risposta o richiesto nel path",
        })
    path_lower = parsed_url.path.lower()
    for sp in SENSITIVE_PATHS:
        if path_lower.startswith(sp):
            reached = isinstance(status_code, int) and 200 <= status_code < 300
            signals.append({
                "type": "sensitive_path_exposure",
                "confidence": "high" if reached else "low",
                "detail": (
                    f"path sensibile '{sp}' richiesto"
                    + (f" e raggiungibile (status {status_code})" if reached else f", status {status_code}")
                ),
            })
            break
    for k, v in resp_headers.items():
        if VERSION_HEADER_RE.match(k) and v.strip():
            signals.append({
                "type": "version_disclosure",
                "confidence": "low",
                "detail": f"header '{k}: {v[:80]}' espone la versione server-side",
            })
            break

    if AUTH_FLOW_PATH_RE.search(parsed_url.path):
        signals.append({
            "type": "auth_flow_endpoint",
            "confidence": "low",
            "detail": f"endpoint di flusso auth osservato: {method} {parsed_url.path}",
        })

    if (req_headers.get("Upgrade") or req_headers.get("upgrade") or "").lower() == "websocket":
        confirmed = status_code == 101
        signals.append({
            "type": "websocket_endpoint",
            "confidence": "high" if confirmed else "medium",
            "detail": (
                "handshake WebSocket CONFERMATO dalla risposta 101"
                if confirmed
                else "richiesta di upgrade WebSocket osservata, handshake non confermato nel dump"
            ),
        })

    if re.search(r"(?i)(\.(xml|soap|svg|docx|xlsx)|soap|xmlrpc|sitemap|rss|atom)", parsed_url.path):
        signals.append({
            "type": "xml_endpoint_observed",
            "confidence": "medium",
            "detail": f"endpoint con path XML/SOAP osservato nel dump: {method} {parsed_url.path}",
        })

    _SERIALIZED_VALUE_RES = (
        re.compile(r"(?i)\ba:\d+:\{"),
        re.compile(r"\bac ed 00 05|\xAC\xED\x00\x05|rO0AB"),
        re.compile(r"(?i)/wEy|<ViewState|__VIEWSTATE"),
        re.compile(r"gASV[\w+/=]{8,}"),
    )
    _cookie_header = req_headers.get("Cookie") or req_headers.get("cookie") or ""
    _serialized_hit = next((True for rx in _SERIALIZED_VALUE_RES if rx.search(_cookie_header)), False)
    if not _serialized_hit and resp_body:
        _serialized_hit = next((True for rx in _SERIALIZED_VALUE_RES if rx.search(resp_body[:20000])), False)
    if _serialized_hit:
        signals.append({
            "type": "serialized_cookie_observed",
            "confidence": "medium",
            "detail": "valore con formato di oggetto serializzato (PHP/Java/ViewState/pickle) osservato in cookie o risposta",
        })

    _BLOB_RE = re.compile(r"(?i)^(?:[A-Za-z0-9+/]{24,}={0,2}|(?:[0-9a-fA-F]{2}){16,})$")
    for _pname, _pval in all_param_items:
        if _pval and _BLOB_RE.match(_pval.strip()):
            signals.append({
                "type": "encrypted_blob_param",
                "confidence": "low",
                "detail": f"parametro '{_pname}' con valore compatibile con blob cifrato (base64/esadecimale denso)",
            })
            break

    return signals


def _severity_score(entry: dict) -> int:
    weight = {"high": 3, "medium": 2, "low": 1}
    HYGIENE_PREFIXES = (
        "cookie_missing_flags", "missing_header:",
        "version_disclosure", "auth_flow_endpoint",
    )
    score = 0
    for s in entry.get("signals", []):
        if s.get("type", "").startswith(HYGIENE_PREFIXES):
            continue
        score += weight.get(s.get("confidence", "low"), 1)
    score += len(entry.get("interesting_params", [])) + len(entry.get("interesting_headers", []))
    return score



# di proposito: il JS applicativo è superficie primaria (endpoint, segreti,
STATIC_ASSET_EXT_RE = re.compile(
    r"(?i)\.(?:css|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|eot|otf|"
    r"map|mp4|webm|mp3|ogg|wav)$"
)

STATIC_CONTENT_TYPE_PREFIXES = (
    "image/", "font/", "audio/", "video/", "text/css", "application/font",
)

LOW_VALUE_REQ_HEADERS = frozenset({
    "accept-encoding", "accept-language", "sec-ch-ua", "sec-ch-ua-mobile",
    "sec-ch-ua-platform", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest",
    "sec-fetch-user", "upgrade-insecure-requests", "pragma", "connection",
    "dnt", "cache-control",
})
LOW_VALUE_RESP_HEADERS = frozenset({
    "cache-control", "pragma", "connection", "keep-alive", "date", "expires",
    "age", "accept-ranges", "etag", "last-modified",
})

_PROTECTED_HEADERS = frozenset(INTERESTING_HEADER_HINTS) | frozenset({
    "authorization", "cookie", "set-cookie", "proxy-authorization", "host",
    "origin", "location", "content-type", "content-length", "vary", "server",
    "x-powered-by", "x-aspnet-version", "x-generator",
    "content-security-policy", "x-frame-options", "x-content-type-options",
    "referrer-policy", "strict-transport-security",
    "access-control-allow-origin", "access-control-allow-credentials",
    "www-authenticate", "upgrade", "x-debug-token",
})

TRACKER_PARAM_RE = re.compile(
    r"(?i)^(?:utm_[a-z0-9_]+|gclid|fbclid|msclkid|yclid|twclid|ttclid|"
    r"_ga|_gid|_ga_[a-z0-9]+|_hsenc|_hsmi|mc_eid|ref_src|ref_url|igshid|"
    r"vero_id|s_kwcid|trk_contact|trk_msg|trk_module)$"
)


def _compact_headers(headers: dict, low_value: frozenset, counters: dict) -> dict:
    out = {}
    for k, v in headers.items():
        if k.lower() in low_value and k.lower() not in _PROTECTED_HEADERS:
            counters["headers_removed"] += 1
            continue
        out[k] = v
    return out


def _compact_headers_multi(multi: list, low_value: frozenset, counters: dict) -> list:
    out: list = []
    seen: set = set()
    for k, v in multi:
        if k.lower() in low_value and k.lower() not in _PROTECTED_HEADERS:
            counters["headers_removed"] += 1
            continue
        if (k, v) in seen:
            counters["headers_deduped"] += 1
            continue
        seen.add((k, v))
        out.append((k, v))
    return out


def _compact_body(body: str, allow_truncate: bool, counters: dict, limit: int) -> str:
    if body and len(body) > limit:
        if not allow_truncate:
            return body
        counters["bodies_truncated"] += 1
        return body[:limit] + f"\n[troncato, len {len(body)}]"
    return body


def compact_for_model(requests: list[dict], counters: dict | None = None) -> list[dict]:
    try:
        from ..config import settings
    except ImportError:  # noqa: BLE001 - layout app/http_analysis.py
        from .config import settings

    if counters is None:
        counters = {}
    counters.setdefault("input_requests", 0)
    for key in (
        "dropped_static_asset", "dropped_304", "kept_static_with_signals",
        "kept", "bodies_truncated", "headers_removed", "headers_deduped",
        "tracker_params_removed",
    ):
        counters.setdefault(key, 0)
    counters["input_requests"] = len(requests)
    limit = settings.compact_body_max_chars

    out: list[dict] = []
    for idx, r in enumerate(requests):
        signals = _extract_signals(r)
        parsed_url = urlparse(r.get("url", ""))
        resp = r.get("response") or {}
        status = resp.get("status_code")
        resp_ctype = (
            (resp.get("headers", {}) or {}).get("Content-Type")
            or (resp.get("headers", {}) or {}).get("content-type")
            or ""
        ).lower()
        is_static = (
            bool(STATIC_ASSET_EXT_RE.search(parsed_url.path))
            or any(resp_ctype.startswith(p) for p in STATIC_CONTENT_TYPE_PREFIXES)
        )
        is_304 = status == 304

        if (is_static or is_304) and not signals:
            counters["dropped_static_asset" if is_static else "dropped_304"] += 1
            continue
        if is_static or is_304:
            counters["kept_static_with_signals"] += 1

        counters["kept"] += 1
        has_actionable_signal = any(
            (signal.get("confidence") or "low") != "low" for signal in signals
        )
        allow_truncate = not has_actionable_signal and not (
            isinstance(status, int) and status >= 400
        )
        req_headers = _compact_headers(
            r.get("headers", {}) or {}, LOW_VALUE_REQ_HEADERS, counters
        )
        resp_headers = _compact_headers(
            resp.get("headers", {}) or {}, LOW_VALUE_RESP_HEADERS, counters
        )
        compacted = {
            "id": f"req_{idx:05d}",
            "_orig_index": idx,
            "method": r.get("method", "GET"),
            "url": r.get("url", ""),
            "headers": req_headers,
            "headers_multi": _compact_headers_multi(
                r.get("headers_multi", []) or [], LOW_VALUE_REQ_HEADERS, counters
            ),
            "body": _compact_body(r.get("body", "") or "", allow_truncate, counters, limit),
            "signals": signals,
        }
        if resp:
            compacted["response"] = {
                "status_code": status,
                "reason": resp.get("reason", ""),
                "headers": resp_headers,
                "headers_multi": _compact_headers_multi(
                    resp.get("headers_multi", []) or [],
                    LOW_VALUE_RESP_HEADERS,
                    counters,
                ),
                "body": _compact_body(resp.get("body", "") or "", allow_truncate, counters, limit),
            }
        out.append(compacted)
    return out


def summarize_requests(requests: list[dict]) -> dict:
    endpoints: dict[str, dict] = {}
    flagged: list[dict] = []
    signals_overview: dict[str, int] = {}

    compaction: dict = {}
    compacted = compact_for_model(requests, counters=compaction)

    for r in compacted:
        idx = r.get("_orig_index", 0)
        parsed_url = urlparse(r["url"])
        path = parsed_url.path or "/"
        key = f"{r['method']} {parsed_url.netloc}{path}"

        qs_params = list(parse_qs(parsed_url.query).keys())
        body_params: list[str] = []
        body = r.get("body", "") or ""
        ctype = (r.get("headers", {}).get("Content-Type", "") or "").lower()
        if "application/x-www-form-urlencoded" in ctype:
            body_params = list(parse_qs(body).keys())
        elif "application/json" in ctype:
            try:
                body_json = json.loads(body)
                if isinstance(body_json, dict):
                    body_params = list(body_json.keys())
            except Exception:
                pass

        # superficie d'attacco: esclusi dalle liste (l'URL resta verbatim).
        all_params = [
            p for p in qs_params + body_params if not TRACKER_PARAM_RE.match(p)
        ]
        compaction["tracker_params_removed"] = compaction.get("tracker_params_removed", 0) + (
            len(qs_params) + len(body_params) - len(all_params)
        )
        interesting = [p for p in all_params if _param_is_interesting(p)]
        interesting_headers = [
            h for h in r.get("headers", {}) if h.lower() in INTERESTING_HEADER_HINTS
        ]

        entry = endpoints.setdefault(
            key,
            {
                "method": r["method"],
                "host": parsed_url.netloc,
                "path": path,
                "sample_index": idx,
                "params_seen": set(),
                "count": 0,
                "statuses": [],
            },
        )
        entry["count"] += 1
        entry["params_seen"].update(all_params)
        status_code_seen = (r.get("response") or {}).get("status_code")
        if isinstance(status_code_seen, int):
            entry["statuses"].append(status_code_seen)

        signals = r.get("signals") or []
        for s in signals:
            signals_overview[s["type"]] = signals_overview.get(s["type"], 0) + 1

        if interesting or interesting_headers or signals:
            flagged.append(
                {
                    "index": idx,
                    "id": r.get("id", f"req_{idx:05d}"),
                    "method": r["method"],
                    "url": r["url"],
                    "status_code": (r.get("response") or {}).get("status_code"),
                    "interesting_params": interesting,
                    "interesting_headers": interesting_headers,
                    "signals": signals,
                }
            )

    flagged.sort(key=_severity_score, reverse=True)

    rate_limit_candidates = []
    for e in endpoints.values():
        if e["count"] >= 5 and not any(s == 429 for s in e["statuses"]):
            rate_limit_candidates.append(
                {"endpoint": f"{e['method']} {e['host']}{e['path']}", "repeated_requests": e["count"]}
            )
    rate_limit_candidates.sort(key=lambda x: -x["repeated_requests"])
    rate_limit_candidates = rate_limit_candidates[:50]

    endpoints_out = []
    for e in endpoints.values():
        e = dict(e)
        e["params_seen"] = sorted(e["params_seen"])
        e.pop("statuses", None)
        endpoints_out.append(e)

    endpoints_cap = 300
    endpoints_total = len(endpoints_out)
    flagged_total = len(flagged)
    flagged_page = flagged[:200]

    if flagged_total == 0:
        ground_truth_note = (
            f"ATTENZIONE: su {len(requests)} richieste analizzate, ZERO hanno segnali euristici "
            "o parametri/header interessanti (flagged_requests è vuoto). NON esistono vettori "
            "evidenti in questo dump secondo le euristiche disponibili. Non inventare esempi di "
            "SQLi/XSS/path traversal/altro: se non trovi riscontro, dillo esplicitamente "
            "all'utente ('nessun vettore rilevato automaticamente su questo dump, valutazione "
            "manuale consigliata') invece di fornire un esempio generico da manuale OWASP."
        )
    else:
        sample_urls = ", ".join(f"[{f['index']}] {f['method']} {f['url'][:100]}" for f in flagged_page[:5])
        ground_truth_note = (
            f"REGOLA VINCOLANTE: qui sotto ci sono {flagged_total} richieste realmente flaggate "
            f"da questo dump (indici reali, es: {sample_urls}). Ogni vettore che riporti all'utente "
            "DEVE citare l'index e l'url ESATTI presi da flagged_requests o da get_request_detail — "
            "copiati letteralmente, non parafrasati o inventati. È VIETATO presentare richieste, "
            "payload o risposte che non compaiono qui sotto o nell'output di get_request_detail "
            "(es. non scrivere mai \"GET /search?q=<script>alert(1)</script>\" o simili esempi da "
            "manuale se quell'esatta richiesta non è tra quelle elencate). Se una categoria OWASP "
            "(SQLi, XSS, path traversal, ecc.) non ha un segnale corrispondente qui sotto, non "
            "menzionarla come se fosse stata trovata nel dump. Oltre alle categorie storiche, i "
            "segnali coprono: injection/SSRF/upload/mass-assignment/JWT/host-header/cache/HPP/"
            "traversal/template-command candidates, directory listing, path sensibili (.env/.git/"
            "debug/actuator/swagger), phpinfo, version disclosure, flussi auth, WebSocket e CORS "
            "con credenziali. Tutti sono EURISTICI di priorità: solo i 'high' citano request+"
            "response incrociate, nessuno è una conferma."
        )

    return {
        "ground_truth_note": ground_truth_note,
        "total_requests": len(requests),
        "compaction": compaction,
        "requests_after_compaction": compaction.get("kept", 0),
        "flagged_requests": flagged_page,
        "flagged_requests_total": flagged_total,
        "flagged_requests_truncated": flagged_total > 200,
        "signals_overview": dict(sorted(signals_overview.items(), key=lambda kv: -kv[1])),
        "rate_limit_weak_candidates": rate_limit_candidates,
        "unique_endpoints_total": endpoints_total,
        "endpoints": endpoints_out[:endpoints_cap],
        "endpoints_truncated": endpoints_total > endpoints_cap,
    }
