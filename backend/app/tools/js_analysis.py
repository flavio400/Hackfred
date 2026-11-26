from __future__ import annotations

import re
from dataclasses import dataclass, field



def _find_safe_boundaries(raw: str) -> list[int]:
    n = len(raw)
    depth = 0
    i = 0
    boundaries: list[int] = [0]
    last_significant: str = ""

    while i < n:
        c = raw[i]

        if c in ("'", '"'):
            quote = c
            j = i + 1
            while j < n:
                if raw[j] == "\\":
                    j += 2
                    continue
                if raw[j] == quote:
                    j += 1
                    break
                if raw[j] == "\n":
                    break
                j += 1
            i = j
            last_significant = quote
            continue

        if c == "`":
            j = i + 1
            while j < n:
                if raw[j] == "\\":
                    j += 2
                    continue
                if raw[j] == "`":
                    j += 1
                    break
                j += 1
            i = j
            last_significant = "`"
            continue

        if c == "/" and i + 1 < n and raw[i + 1] == "/":
            j = raw.find("\n", i)
            i = n if j == -1 else j
            continue

        if c == "/" and i + 1 < n and raw[i + 1] == "*":
            j = raw.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue

        if c == "/" and last_significant not in _REGEX_PRECEDING_EXCLUDE:
            j = i + 1
            in_class = False
            ok = False
            while j < n:
                if raw[j] == "\\":
                    j += 2
                    continue
                if raw[j] == "\n":
                    break
                if raw[j] == "[":
                    in_class = True
                elif raw[j] == "]":
                    in_class = False
                elif raw[j] == "/" and not in_class:
                    j += 1
                    ok = True
                    break
                j += 1
            if ok:
                while j < n and raw[j].isalpha():
                    j += 1
                i = j
                last_significant = "/"
                continue

        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth = max(0, depth - 1)

        if not c.isspace():
            last_significant = c

        is_boundary_char = c in (";", "\n") or (c == "," and depth == 0) or (c == "}" and depth == 0)
        i += 1
        if depth == 0 and is_boundary_char:
            boundaries.append(i)

    if boundaries[-1] != n:
        boundaries.append(n)
    return boundaries


_REGEX_PRECEDING_EXCLUDE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$)]}")


@dataclass
class JSChunk:
    index: int
    start_char: int
    end_char: int
    start_line: int
    end_line: int
    text: str
    hard_cut: bool = False
    signals: dict = field(default_factory=dict)

    def to_meta_dict(self) -> dict:
        return {
            "index": self.index,
            "start_char": self.start_char,
            "end_char": self.end_char,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "char_count": self.end_char - self.start_char,
            "hard_cut": self.hard_cut,
            "signal_count": sum(len(v) for v in self.signals.values()),
            "signal_categories": sorted([k for k, v in self.signals.items() if v]),
        }

    def to_detail_dict(self) -> dict:
        d = self.to_meta_dict()
        d["text"] = self.text
        return d


def _line_of(raw: str, offset: int) -> int:
    return raw.count("\n", 0, offset) + 1


def chunk_js_source(
    raw: str,
    max_chunk_chars: int = 9000,
    overlap_chars: int = 300,
) -> list[JSChunk]:
    
    if not raw:
        return []

    boundaries = _find_safe_boundaries(raw)
    chunks: list[JSChunk] = []
    start = 0
    n = len(raw)
    idx = 0

    while start < n:
        limit = start + max_chunk_chars
        if limit >= n:
            end = n
            hard_cut = False
        else:
            candidates = [b for b in boundaries if start < b <= limit]
            if candidates:
                end = candidates[-1]
                hard_cut = False
            else:
                end = limit
                hard_cut = True

        chunk_start = max(0, start - overlap_chars) if (idx > 0 and chunks and chunks[-1].hard_cut) else start
        text = raw[chunk_start:end]
        chunks.append(
            JSChunk(
                index=idx,
                start_char=chunk_start,
                end_char=end,
                start_line=_line_of(raw, chunk_start),
                end_line=_line_of(raw, max(chunk_start, end - 1)),
                text=text,
                hard_cut=hard_cut,
            )
        )
        idx += 1
        start = end

    for c in chunks:
        c.signals = analyze_chunk_signals(c.text)
    return chunks



_SIGNAL_PATTERNS: dict[str, re.Pattern] = {
    "dangerous_sink": re.compile(
        r"\b(?:eval|new\s+Function|document\.write(?:ln)?|\.innerHTML\s*=|\.outerHTML\s*=|"
        r"insertAdjacentHTML|dangerouslySetInnerHTML|execScript)\b"
    ),
    "dom_xss_source": re.compile(
        r"\b(?:location\.(?:href|search|hash)|document\.(?:URL|documentURI|referrer)|"
        r"window\.name)\b"
    ),
    "postmessage": re.compile(r"\.postMessage\s*\(|addEventListener\(\s*['\"]message['\"]"),
    "prototype_pollution": re.compile(r"__proto__|constructor\s*\[\s*['\"]prototype['\"]\s*\]|Object\.assign\(\s*\{\s*\}"),
    "storage_access": re.compile(r"\b(?:localStorage|sessionStorage|document\.cookie)\b"),
    "crypto_weak": re.compile(r"\bMath\.random\(\)|\bMD5\(|\bcreateHash\(\s*['\"]md5['\"]|\bDES\b|\bRC4\b"),
    "url_endpoint": re.compile(
        r"""https?://[^\s'"`<>)]{4,200}|(?<!//)/(?:api|v1|v2|v3|graphql|internal|admin)[/'"][^\s'"`<>)]{0,150}""",
        re.IGNORECASE,
    ),
    "secret_like": re.compile(
        r"""(?i)\b(?:api[_-]?key|apikey|secret|access[_-]?token|auth[_-]?token|client[_-]?secret|"""
        r"""private[_-]?key|password|passwd|aws_access_key_id|aws_secret_access_key)\b\s*[:=]\s*"""
        r"""['"][A-Za-z0-9_\-/+=\.]{6,}['"]"""
    ),
    "jwt_like": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "debug_or_todo": re.compile(r"\bdebugger\b|//\s*(?:TODO|FIXME|HACK|XXX)\b", re.IGNORECASE),
    "sourcemap_ref": re.compile(r"//[#@]\s*sourceMappingURL\s*=\s*\S+"),
    "cors_related": re.compile(r"Access-Control-Allow-[A-Za-z-]+|\bcrossOrigin\b|\bwithCredentials\b"),
    "network_call": re.compile(r"\bfetch\s*\(|new\s+XMLHttpRequest\(|\$\.ajax\(|axios\.\w+\("),
    "websocket": re.compile(r"\bnew\s+WebSocket\("),
    # --- PROMPT SE: estensione della superficie di segnali (stesso schema
    # DOM clobbering: id/name che shadowano proprietà document/window note.
    "dom_clobbering": re.compile(
        r"""(?i)\b(?:id|name)\s*=\s*["'](location|forms|images|body|head|all|embeds|"""
        r"""plugins|scripts|styleSheets|window|document|self|top|parent|name|origin)["']"""
    ),
    "postmessage_handler": re.compile(
        r"""addEventListener\(\s*["']message["']"""
    ),
    "service_worker": re.compile(
        r"""serviceWorker\s*\.\s*register\s*\([^)]{0,200}(?:\{[^}]{0,200}scope[^}]{0,80}\})?"""
    ),
    "document_domain": re.compile(r"""document\s*\.\s*domain\s*="""),
    "window_open": re.compile(r"""window\s*\.\s*open\s*\("""),
    "iframe_no_sandbox": re.compile(
        r"""(?i)<iframe\b(?![^>]*\bsandbox\b)[^>]*>"""
    ),
    "takeover_candidate": re.compile(
        r"""(?i)[a-z0-9][a-z0-9._-]*\.(?:s3[.-]amazonaws\.com|s3\.[a-z0-9-]+\.amazonaws\.com|"""
        r"""cloudfront\.net|azurewebsites\.net|azureedge\.net|blob\.core\.windows\.net|"""
        r"""herokuapp\.com|herokudns\.com|github\.io|web\.app|firebaseapp\.com|"""
        r"""workers\.dev|netlify\.app|vercel\.app|bitbucket\.io|fastly\.net|"""
        r"""cloudflarestorage\.com|storage\.googleapis\.com)"""
    ),
    "internal_endpoint": re.compile(
        r"""(?i)\b[a-z0-9][a-z0-9._-]*\.(?:internal|local|corp|intranet)\b"""
        r"""|\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"""
        r"""|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"""
        r"""|\b(?:admin|portal|intranet|jenkins|grafana|kibana|jira|confluence)\.[a-z0-9.-]+\.[a-z]{2,}\b"""
    ),
    "cloud_key": re.compile(
        r"""\bAKIA[0-9A-Z]{16}\b"""
        r"""|\bgh[posu]_[A-Za-z0-9]{36,}\b"""
        r"""|\bsk-[A-Za-z0-9_-]{20,}\b"""
        r"""|\bAIza[0-9A-Za-z_\-]{35}\b"""
        r"""|\bxox[baprs]-[A-Za-z0-9_\-]{10,}\b"""
    ),
    "library_version": re.compile(
        r"""(?i)(?:jquery|react(?:-dom)?|vue|angular(?:js)?|lodash|bootstrap|"""
        r"""moment|axios|webpack)[@ /v-]{0,3}(\d+\.\d+\.\d+)"""
        r"""|(?:webpackChunk|webpackJsonp)\w*\s*[=(:]"""
    ),
    "graphql_client": re.compile(
        r"""(?i)\b(?:ApolloClient|apollo-client|graphql-request|\burql\b|"""
        r"""relay-runtime|createHttpLink|gql`|from ['"]graphql['"])"""
    ),
    "credentials_in_url": re.compile(
        r"""\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@'"`<>]{1,64}:[^/\s@'"`<>]{1,64}@"""
    ),
    "jwt_in_storage": re.compile(
        r"""(?i)(?:localStorage|sessionStorage|document\.cookie)[^;\n]{0,140}"""
        r"""eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.?"""
    ),
}

_MAX_SAMPLES_PER_CATEGORY = 8
_SAMPLE_MAX_LEN = 160


def analyze_chunk_signals(text: str) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for category, pattern in _SIGNAL_PATTERNS.items():
        samples = []
        for m in pattern.finditer(text):
            if len(samples) >= _MAX_SAMPLES_PER_CATEGORY:
                break
            s = m.group(0)
            if len(s) > _SAMPLE_MAX_LEN:
                s = s[:_SAMPLE_MAX_LEN] + "…"
            samples.append({"match": s, "offset": m.start()})
        if samples:
            out[category] = samples

    for pm in out.get("postmessage_handler", []):
        start = max(0, pm["offset"] - 300)
        window = text[start : pm["offset"] + 300]
        if not re.search(r"(?i)\.origin\b|origin\s*[=!]==?", window):
            pm["no_origin_check_in_context"] = True
    if out.get("postmessage_handler"):
        flagged = [pm for pm in out["postmessage_handler"] if pm.get("no_origin_check_in_context")]
        if flagged:
            out["postmessage_no_origin_check"] = flagged
    return out


def summarize_js_library(
    file_id: str,
    raw_len: int,
    chunks: list[JSChunk],
    top_n_chunks: int = 12,
) -> dict:
    
    total_lines = chunks[-1].end_line if chunks else 0

    aggregated: dict[str, list[str]] = {}
    for c in chunks:
        for category, samples in c.signals.items():
            bucket = aggregated.setdefault(category, [])
            for s in samples:
                val = s["match"]
                if val not in bucket and len(bucket) < 40:
                    bucket.append(val)

    ranked = sorted(
        chunks,
        key=lambda c: sum(len(v) for v in c.signals.values()),
        reverse=True,
    )
    top_chunks = [
        c.to_meta_dict() for c in ranked[:top_n_chunks] if sum(len(v) for v in c.signals.values()) > 0
    ]

    hard_cut_count = sum(1 for c in chunks if c.hard_cut)

    return {
        "file_id": file_id,
        "total_chars": raw_len,
        "total_lines": total_lines,
        "chunk_count": len(chunks),
        "hard_cut_chunks": hard_cut_count,
        "note_hard_cut": (
            f"{hard_cut_count} chunk sono stati tagliati a lunghezza fissa (nessun confine "
            "sicuro trovato entro il limite, tipico di codice minificato su riga unica): i "
            "bordi di quei chunk sono arbitrari, usa l'overlap per il contesto."
            if hard_cut_count
            else None
        ),
        "signals_aggregated": aggregated,
        "top_chunks_by_signal_density": top_chunks,
        "ground_truth_note": (
            "Questi segnali sono euristici (pattern matching, non un parser): servono SOLO a "
            "dare priorità a quali chunk leggere con get_js_chunk_detail o quali pattern "
            "cercare con search_js_library. Zero segnali in un chunk non significa che sia privo "
            "di problemi (logica non pattern-matchabile), e un segnale presente non è di per sé "
            "una vulnerabilità confermata: va letto nel contesto reale del chunk prima di "
            "concludere qualunque cosa. Oltre alle categorie storiche, i segnali coprono: DOM "
            "clobbering, handler postMessage senza 'origin' nel contesto immediato (categoria "
            "'postmessage_no_origin_check': da CONFERMARE leggendo il chunk, l'assenza di "
            "validazione non è provabile con una regex), service worker e scope, document.domain, "
            "window.open, iframe senza sandbox, candidati takeover (bucket/CDN terzi), endpoint "
            "interni (.internal/.local/IP privati/portali), chiavi cloud specifiche (AKIA, gh[pous]_, "
            "sk-, AIza, xox*), versioni di librerie (per il mapping CVE), client GraphQL embedded, "
            "credenziali in URL e JWT in storage."
        ),
    }


def search_js_source(chunks: list[JSChunk], pattern: str, regex: bool = False, max_matches: int = 50) -> list[dict]:
    if regex:
        try:
            compiled = re.compile(pattern)
        except re.error as e:
            return [{"error": f"regex non valida: {e}"}]
    else:
        compiled = re.compile(re.escape(pattern))

    results: list[dict] = []
    for c in chunks:
        if len(results) >= max_matches:
            break
        for m in compiled.finditer(c.text):
            if len(results) >= max_matches:
                break
            ctx_start = max(0, m.start() - 60)
            ctx_end = min(len(c.text), m.end() + 60)
            snippet = c.text[ctx_start:ctx_end].replace("\n", "\\n")
            results.append(
                {
                    "chunk_index": c.index,
                    "offset_in_chunk": m.start(),
                    "line": c.start_line + c.text.count("\n", 0, m.start()),
                    "match": m.group(0)[:200],
                    "context": snippet,
                }
            )
    return results
