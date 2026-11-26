from __future__ import annotations

import contextvars
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse

from . import sitemap
from .config import settings
from .events import emit_event
from .hunt_context import current_hunt_id
from .models import Operation, OperationStatus
from .operation_scheduler import schedule_operation
from .store import store
from .tools.registry import TOOLS_BY_NAME, _get_spec

_ACTIVE_INTENT_PATTERNS = [
    r"\bscan(sione|siona|ner?izza)?\b",
    r"\bport\s*scan\b",
    r"\bsubdomain\b",
    r"\bsottodomini",  # copre sottodominio/sottodomini/sottodomain - vedi nota sotto
    r"\benumera(zione|re)?\b",
    r"\btest(a|iamo|are|ing)?\b",
    r"\bverifica(re)?\s+(con\s+una\s+richiesta|il\s+vettore|questo\s+vettore)\b",
    r"\binvia\b",
    r"\bmanda\b",
    r"\bprova\b",
    r"\bsfrutta(re)?\b",
    r"\bexploit",
    r"\bfuzz",
    r"\bcrafted\b",
    r"\bsecret\s*scan\b",
    r"\bhttpx\b",
    r"\bprobe\b",
    r"\bdiff[_\s]?requests\b",
    r"\bmatrice\s+(di\s+)?access(o)?\b",
    r"\baccess\s*control\s*matrix\b",
    r"\bidor\b",
    r"\bbroken\s+access\s+control\b",
    r"\besegui\b",
    r"\blancia\b",
    # in inglese era coperto, non "sottodomini"). Un messaggio come "trova i
    # sottodomini di X" non matchava NESSUN pattern sopra, quindi il turno
    r"\btrova\b",
    r"\bcerca(re)?\b",
    r"\belenca\b",
    r"\bidentifica(re)?\b",
    r"\bmappa(tura)?\b",
    r"\bscopri(re)?\b",
    r"\braccogli(ere)?\b",
    r"\bricognizione\b",
    r"\brecon\b",
    r"\bfingerprint(ing)?\b",
    r"\bosint\b",
    r"\bwhois\b",
    r"\bdns\b",
    r"\bporte\s+(aperte|attive)\b",
    r"\bhost\s+att(ivi|ivo)\b",
    r"\btecnologie\s+(usate|rilevate)?\b",
    r"\bcontent\s+discovery\b",
    r"\bcrawl(ing)?\b",
    r"\bwordpress\b",
    r"\bnaabu\b", r"\bnmap\b", r"\bwpscan\b", r"\bdirsearch\b", r"\bkatana\b",
    r"\bbbot\b", r"\bwaymore\b", r"\bgau\b", r"\btheharvester\b", r"\bamass\b",
    r"\benum4linux\b", r"\bkiterunner\b", r"\bnetcat\b", r"\bassetfinder\b",
    r"\bwhatweb\b", r"\btrufflehog\b",
]
_CONFIRMATION_PATTERNS = [
    r"\b(si|sì|ok|va\s*bene|procedi|vai|fai\s*pure|confermo|approvo|autorizzo)\b",
    r"\bautorizz\w*\b",
    r"\bapprov\w*\b",
    r"\bconferm\w*\b",
]
_ACTIVE_INTENT_RE = re.compile("|".join(_ACTIVE_INTENT_PATTERNS), re.IGNORECASE)
_CONFIRMATION_RE = re.compile("|".join(_CONFIRMATION_PATTERNS), re.IGNORECASE)


def classify_turn_intent(user_message: str) -> str:
    detected_active = bool(
        _ACTIVE_INTENT_RE.search(user_message) or _CONFIRMATION_RE.search(user_message)
    )
    if detected_active:
        store.ever_active_intent = True
    return "active_allowed" if store.ever_active_intent else "analysis_only"


def describe_call(tool_name: str, args: dict) -> str:
    if tool_name == "send_crafted_request" or tool_name == "diff_requests":
        return f"Invio richiesta HTTP craftata: {json.dumps(args)[:400]}"
    if tool_name == "test_access_control_matrix":
        n_identities = len(args.get("identities") or [])
        n_resources = len(args.get("resources") or [])
        return (
            f"Test matrice accessi su {args.get('url_template')} "
            f"({n_identities} identità x {n_resources} risorse)"
        )
    if tool_name == "run_port_scan":
        return f"Port scan su {args.get('target')} (porte: {args.get('ports', 'top1000')})"
    if tool_name == "run_subdomain_enum":
        return f"Subdomain enumeration su {args.get('domain')}"
    if tool_name == "run_httpx_probe":
        return f"Probe HTTP su {len(args.get('targets', []))} target"
    if tool_name == "run_nuclei":
        return f"Nuclei su {len(_targets_for_nuclei(args))} target"
    if tool_name == "run_secret_scan":
        return f"Secret scan su {args.get('path_or_git_url')}"
    try:
        from .mcp_loader import is_mcp_tool
        if is_mcp_tool(tool_name):
            return f"MCP tool {tool_name}({json.dumps(args)[:200]})"
    except Exception:  # noqa: BLE001
        pass
    return f"{tool_name}({json.dumps(args)[:300]})"



_GIT_SSH_RE = re.compile(r"^[\w.\-]+@(?P<host>[\w.\-]+):")


def _extract_bare_host(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    raw = raw.strip()
    if not raw:
        return None
    if "://" in raw:
        host = urlparse(raw).hostname
    else:
        candidate = raw.split("/", 1)[0]
        if "@" in candidate:
            candidate = candidate.rsplit("@", 1)[1]
        host = candidate.split(":", 1)[0]
    if not host:
        return None
    host = host.strip().lower().rstrip(".")
    return host or None


def _targets_for_secret_scan(raw: str | None) -> list[str]:
    if not raw:
        return []
    raw = raw.strip()
    if "://" in raw:
        host = urlparse(raw).hostname
        return [host.lower().rstrip(".")] if host else []
    m = _GIT_SSH_RE.match(raw)
    if m:
        return [m.group("host").lower().rstrip(".")]
    return []


def _targets_for_access_control_matrix(args: dict) -> list[str]:
    return [h for h in [_extract_bare_host(args.get("url_template"))] if h]


# Nuclei accetta un target singolo, una lista di target oppure un file
# (uno per riga). Lo scope enforcement deve vedere TUTTI gli host, altrimenti
# il tool viene bloccato a priori (bug storico: run_nuclei non era mappato).
_SCOPE_LIST_FILE_MAX_LINES = 5000


def _targets_from_list_file(raw_path: Any) -> list[str]:
    """Legge un file di target (uno per riga) per lo scope enforcement.

    Fail-closed: un file non leggibile produce una lista vuota, così
    ``_enforce_scope`` blocca il tool invece di assumere che i target siano
    in scope.
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        return []
    targets: list[str] = []
    try:
        with open(
            raw_path.strip(), "r", encoding="utf-8", errors="replace"
        ) as fh:
            for line_no, line in enumerate(fh):
                if line_no >= _SCOPE_LIST_FILE_MAX_LINES:
                    break
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)
    except OSError:
        pass
    return targets


def _dedupe_hosts(hosts: list[str]) -> list[str]:
    out: list[str] = []
    for host in hosts:
        if host and host not in out:
            out.append(host)
    return out


def _values_to_hosts(values: Any, *, split_commas: bool = False) -> list[str]:
    """Estrae host da uno o più valori (stringa, lista, tupla, set)."""
    hosts: list[str] = []
    if values is None:
        return hosts
    if isinstance(values, (list, tuple, set)):
        for value in values:
            hosts.extend(_values_to_hosts(value, split_commas=split_commas))
        return _dedupe_hosts(hosts)
    if not isinstance(values, str):
        return hosts
    parts = values.split(",") if split_commas else [values]
    for part in parts:
        host = _extract_bare_host(part)
        if host:
            hosts.append(host)
    return _dedupe_hosts(hosts)


# Regex per estrarre host "veri" da campi OSINT (query/keyword), che possono
# contenere testo libero (es. "org:Example", "my-company"). A differenza di
# ``_extract_bare_host`` non trattiamo un token qualsiasi come host: solo
# domini con TLD o IPv4. Così una ricerca non riconducibile a un host resta
# utilizzabile, mentre un host citato nella query viene comunque verificato.
_OSINT_HOST_RE = re.compile(
    r"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}(?![\w.-])",
    re.IGNORECASE,
)
_OSINT_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def _hosts_from_osint_values(values: Any) -> list[str]:
    hosts: list[str] = []
    if values is None:
        return hosts
    if isinstance(values, (list, tuple, set)):
        for value in values:
            hosts.extend(_hosts_from_osint_values(value))
        return _dedupe_hosts(hosts)
    if not isinstance(values, str):
        return hosts
    for match in _OSINT_HOST_RE.findall(values):
        hosts.append(match.lower().rstrip("."))
    for match in _OSINT_IPV4_RE.findall(values):
        try:
            ipaddress.ip_address(match)
        except ValueError:
            continue
        hosts.append(match)
    return _dedupe_hosts(hosts)


def _targets_for_nuclei(args: dict) -> list[str]:
    targets: list[str] = []
    raw = args.get("target")
    if isinstance(raw, str):
        targets.append(raw)
    elif isinstance(raw, (list, tuple)):
        targets.extend(str(t) for t in raw if t)
    targets.extend(_targets_from_list_file(args.get("list_file")))
    return targets


# Mappa esplicita tool -> campi che contengono il target di rete. È la fonte
# primaria per lo scope enforcement: ogni tool che parla con un host deve
# comparire qui (o usare i campi generici sotto). I tool MCP possono anche
# dichiarare parametri target-like senza essere elencati, ma questa mappa evita
# che un tool built-in "sconosciuto" venga bloccato per un falso negativo.
_TOOL_TARGET_ARGS: dict[str, tuple[str, ...]] = {
    "run_subdomain_enum": ("domain",),
    "run_amass_enum": ("domain",),
    "run_assetfinder": ("domain",),
    "run_theharvester": ("domain",),
    "run_github_subdomains": ("domain",),
    "run_dnsrecon": ("domain",),
    "run_dnsx": ("domain",),
    "run_httpx_probe": ("targets",),
    "run_port_scan": ("target",),
    "run_netcat_probe": ("target",),
    "run_enum4linux": ("target",),
    "run_kiterunner_scan": ("target",),
    "run_testssl": ("target",),
    "run_puredns": ("target",),
    "run_naabu": ("host",),  # host può essere una lista comma-separated
    "send_crafted_request": ("url",),
    "run_katana": ("url",),
    "run_dirsearch": ("url",),
    "run_wpscan": ("url",),
    "run_wafw00f": ("url",),
    "run_arjun": ("url",),
    "run_graphw00f": ("url",),
    "run_fav_up": ("url",),
    "run_gowitness": ("url",),
    "run_browser_interaction": ("url",),
    "run_linkfinder": ("input_target",),
    "run_waymore": ("input_target",),
    "run_bbot": ("targets",),
    "run_whatweb": ("targets",),
    "run_gau": ("domains",),
    "run_dig": ("name",),
    "run_asnmap": ("domain", "ip"),
    "run_uncover": ("query",),
    "run_cloud_enum": ("keyword",),
}

# Campi che contengono un *file* con la lista dei target, non il target
# stesso. Vengono letti solo per i tool che li usano davvero come target list.
_TOOL_TARGET_LIST_FILE_ARGS: dict[str, tuple[str, ...]] = {
    "run_naabu": ("list_file",),
    "run_katana": ("list_file",),
    "run_arjun": ("list_file",),
    "run_gowitness": ("list_file",),
    "run_subjs": ("list_file",),
    "run_dnsx": ("list_file",),
    "run_massdns": ("list_file",),
    "run_subjack": ("list_file",),
    "run_asnmap": ("list_file",),
    "run_cloud_enum": ("keyword_file",),
    "run_uncover": ("query_file",),
}

_GENERIC_TARGET_ARGS: tuple[str, ...] = (
    "target", "targets", "url", "domain", "domains", "host", "hosts",
    "input_target", "query", "keyword", "ip", "name",
)
_GENERIC_TARGET_LIST_FILE_ARGS: tuple[str, ...] = (
    "list_file", "keyword_file", "query_file",
)

# Campi che rendono un tool MCP "target-oriented": se presenti ma senza host
# risolvibili, la chiamata viene bloccata (fail-closed). Deliberatamente NON
# include query/keyword: sono spesso ricerche OSINT (es. "org:Example") non
# riconducibili a un host e devono restare utilizzabili. Se però contengono un
# host, viene comunque estratto e verificato contro lo scope.
_MCP_TARGET_LIKE_KEYS: tuple[str, ...] = (
    "target", "url", "domain", "targets", "host", "domains",
    "input_target", "list_file", "name",
)
_OSINT_VALUE_KEYS = {"query", "keyword"}
_OSINT_FILE_KEYS = {"query_file", "keyword_file"}


def _targets_for_tool_call(tool_name: str, args: dict) -> list[str]:
    args = args or {}

    if tool_name == "run_secret_scan":
        return _targets_for_secret_scan(args.get("path_or_git_url"))

    if tool_name == "test_access_control_matrix":
        return _targets_for_access_control_matrix(args)

    if tool_name == "run_nuclei":
        return _dedupe_hosts(
            [h for h in (_extract_bare_host(t) for t in _targets_for_nuclei(args)) if h]
        )

    if tool_name == "diff_requests":
        raw = [
            (args.get("baseline") or {}).get("url"),
            (args.get("variant") or {}).get("url"),
        ]
        return _dedupe_hosts(
            [h for h in (_extract_bare_host(r) for r in raw) if h]
        )

    hosts: list[str] = []
    explicit_keys = _TOOL_TARGET_ARGS.get(tool_name)
    if explicit_keys is not None:
        for key in explicit_keys:
            value = args.get(key)
            if key in _OSINT_VALUE_KEYS:
                hosts.extend(_hosts_from_osint_values(value))
            else:
                hosts.extend(
                    _values_to_hosts(value, split_commas=(key == "host"))
                )
    else:
        # Tool MCP o sconosciuto: prova prima l'estrazione dichiarata dal
        # loader MCP, poi i campi target-like generici.
        try:
            from .mcp_loader import mcp_extract_hosts, is_mcp_tool

            if is_mcp_tool(tool_name):
                hosts.extend(mcp_extract_hosts(tool_name, args))
        except Exception:  # noqa: BLE001
            pass
        for key in _GENERIC_TARGET_ARGS:
            if key not in args:
                continue
            if key in _OSINT_VALUE_KEYS:
                hosts.extend(_hosts_from_osint_values(args.get(key)))
            else:
                hosts.extend(_values_to_hosts(args.get(key)))

    list_file_keys = _TOOL_TARGET_LIST_FILE_ARGS.get(
        tool_name, _GENERIC_TARGET_LIST_FILE_ARGS
    )
    for key in list_file_keys:
        if key not in args:
            continue
        for line in _targets_from_list_file(args.get(key)):
            if key in _OSINT_FILE_KEYS:
                hosts.extend(_hosts_from_osint_values(line))
            else:
                hosts.extend(_values_to_hosts(line))

    # run_subjs accetta anche una lista di URL direttamente su stdin.
    if tool_name == "run_subjs":
        hosts.extend(_values_to_hosts(args.get("input_data")))

    return _dedupe_hosts(hosts)


def _pattern_covers_host(pattern: str, host: str) -> bool:
    pattern = pattern.strip().lower().rstrip(".")
    if pattern.startswith("*."):
        pattern = pattern[2:]
    if not pattern:
        return False
    try:
        net = ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        net = None
    if net is not None:
        try:
            return ipaddress.ip_address(host) in net
        except ValueError:
            return False
    # dominio: match esatto o un suo sottodominio (il pattern "example.com"
    return host == pattern or host.endswith("." + pattern)


def is_host_in_scope(host: str) -> bool:
    return any(_pattern_covers_host(t.pattern, host) for t in store.list_scope_targets())




def extract_bare_host(raw: str | None) -> str | None:
    return _extract_bare_host(raw)


def host_matches_pattern(host: str, pattern: str) -> bool:
    return _pattern_covers_host(pattern, host)



_HTTP_CRAFTING_TOOLS = {"send_crafted_request", "diff_requests"}

_HUNT_RESERVED_OPERATOR_TOOLS = {"analyze_http_dump", "analyze_js_library"}


def _inject_session_cookie(tool_name: str, args: dict) -> dict:
    if tool_name not in _HTTP_CRAFTING_TOOLS:
        return args
    cookie = store.get_session_cookie()
    if not cookie:
        return args

    def _with_cookie(req: dict) -> dict:
        req = dict(req)
        headers = dict(req.get("headers") or {})
        headers.setdefault("Cookie", cookie)
        req["headers"] = headers
        return req

    args = dict(args)
    if tool_name == "send_crafted_request":
        return _with_cookie(args)
    for key in ("baseline", "variant"):
        sub = args.get(key)
        if isinstance(sub, dict):
            args[key] = _with_cookie(sub)
    return args


_HUNT_PHASE1_DIRECT_CATEGORIES = {"recon"}

# FIX: bug di autorizzazione tra propose_test_batch/approve_test_batch_candidate
_operator_approved_dispatch: "contextvars.ContextVar[bool]" = contextvars.ContextVar(
    "operator_approved_dispatch", default=False
)


def mark_operator_approved_dispatch() -> contextvars.Token:
    return _operator_approved_dispatch.set(True)


def reset_operator_approved_dispatch(token: contextvars.Token) -> None:
    _operator_approved_dispatch.reset(token)


def _enforce_scope(tool_name: str, args: dict) -> dict | None:
    if not settings.scope_enforcement_enabled:
        return None
    hosts = _targets_for_tool_call(tool_name, args)
    is_mcp = False
    try:
        from .mcp_loader import is_mcp_tool
        is_mcp = is_mcp_tool(tool_name)
    except Exception:  # noqa: BLE001
        is_mcp = False
    # Tool MCP senza target di rete (es. utility pure) sono ammessi; se
    # invece dichiarano parametri target-like ma non risolvono host, blocca.
    has_target_like = is_mcp and any(
        k in (args or {}) for k in _MCP_TARGET_LIKE_KEYS
    )
    if (not is_mcp or has_target_like) and tool_name != "run_secret_scan" and not hosts:
        return {
            "status": "blocked_out_of_scope",
            "error": (
                f"Impossibile determinare il target di rete per '{tool_name}' dagli "
                "argomenti forniti (manca il campo target/domain/url atteso, o è "
                "vuoto). Nessuna operazione creata."
            ),
            "instruction_for_model": (
                "Richiama questo tool specificando esplicitamente il target "
                "(host/dominio/URL) oppure un list_file leggibile che contenga "
                "i target, non lasciare il target implicito."
            ),
        }
    out_of_scope = [h for h in hosts if not is_host_in_scope(h)]
    if out_of_scope:
        emit_event(
            {
                "type": "tool_blocked",
                "reason": "out_of_scope",
                "tool": tool_name,
                "targets": out_of_scope,
            }
        )
        return {
            "status": "blocked_out_of_scope",
            "error": (
                f"Target fuori scope: {', '.join(out_of_scope)}. Tool '{tool_name}' "
                "NON eseguito, nessuna operazione creata."
            ),
            "instruction_for_model": (
                "Non ritentare questo tool su questo target: non è nella lista "
                "domini/IP in-scope configurata dall'operatore (tab Scope). Se "
                "ritieni che dovrebbe esserlo, dillo esplicitamente nella risposta "
                "testuale così l'operatore può aggiungerlo: non richiamare il tool "
                "sperando che nel frattempo lo scope sia cambiato."
            ),
        }
    return None


def dispatch_tool_call(tool_name: str, args: dict, tool_call_id: str | None = None) -> dict:
    spec = _get_spec(tool_name)
    if spec is None:
        return {"error": f"tool sconosciuto: {tool_name}"}

    args = _inject_session_cookie(tool_name, args)

    # per decisione del modello né per bug di qualche chiamante. I file
    if current_hunt_id.get() and tool_name in _HUNT_RESERVED_OPERATOR_TOOLS:
        emit_event(
            {
                "type": "tool_blocked",
                "reason": "analysis_reserved_to_operator",
                "tool": tool_name,
                "hunt_id": current_hunt_id.get(),
            }
        )
        return {
            "status": "blocked_analysis_reserved_to_operator",
            "error": (
                f"Tool '{tool_name}' rifiutato: l'analisi dei file è riservata "
                "all'operatore e NON è invocabile dal loop di hunt automatica. "
                "Nessun sub-agente è stato avviato."
            ),
            "instruction_for_model": (
                "Non ritentare questo tool: l'analisi di file è riservata "
                "all'operatore, usa i comandi /analyze-dump-<file_id> e "
                "/analyze-js-<file_id>. Limitati a registrare le osservazioni "
                "con update_capability_node e a proseguire la hunt."
            ),
        }

    if spec.category not in settings.gated_categories:
        try:
            result = spec.fn(**args)
        except Exception as e:  # noqa: BLE001
            return {"error": str(e)}
        sitemap.ingest_tool_result(tool_name, result)
        hunt_id = current_hunt_id.get()
        if hunt_id:
            store.record_hunt_tool_usage(hunt_id, tool_name)
        return result

    hunt_id = current_hunt_id.get()
    operator_approved = _operator_approved_dispatch.get()

    if hunt_id and not operator_approved:
        if spec.category not in _HUNT_PHASE1_DIRECT_CATEGORIES:
            emit_event(
                {
                    "type": "tool_blocked",
                    "reason": "not_allowed_in_hunt_direct_path",
                    "tool": tool_name,
                    "category": spec.category,
                    "hunt_id": hunt_id,
                }
            )
            return {
                "status": "blocked_not_allowed_in_hunt",
                "error": (
                    f"Tool '{tool_name}' (categoria '{spec.category}') non è raggiungibile "
                    "dal loop di hunt automatica: solo i tool delle categorie "
                    f"{sorted(_HUNT_PHASE1_DIRECT_CATEGORIES)} eseguono direttamente in "
                    "questo contesto. Nessuna operazione è stata creata o eseguita."
                ),
                "instruction_for_model": (
                    "Non ritentare questo tool in questo loop. Se è un passo offensive "
                    "che ritieni necessario, usa propose_test_batch per sottoporlo a "
                    "revisione/approvazione umana invece di chiamare il tool direttamente."
                ),
            }

        scope_error = _enforce_scope(tool_name, args)
        if scope_error is not None:
            return scope_error
        try:
            result = spec.fn(**args)
        except Exception as e:  # noqa: BLE001
            return {"error": str(e)}
        sitemap.ingest_tool_result(tool_name, result)
        store.record_hunt_tool_usage(hunt_id, tool_name)
        return result

    if not operator_approved and store.current_turn_intent != "active_allowed":
        return {
            "status": "blocked_analysis_only",
            "error": (
                f"Tool '{tool_name}' (categoria '{spec.category}') non invocabile in "
                "questo turno: non è stata rilevata una richiesta esplicita di azione "
                "attiva da parte dell'utente (il turno è stato classificato come sola "
                "analisi statica). Nessuna operazione è stata creata o accodata."
            ),
            "instruction_for_model": (
                "Non ritentare questo tool in questo turno. Completa l'analisi statica "
                "richiesta usando solo parse_uploaded_file / get_request_detail / "
                "update_capability_node e rispondi all'utente in testo con i vettori di "
                "attacco individuati. Se ritieni utile un passo attivo (scan, probe, test), "
                "scrivilo come proposta nella risposta testuale finale e chiedi "
                "conferma esplicita: non chiamare il tool."
            ),
        }

    scope_error = _enforce_scope(tool_name, args)
    if scope_error is not None:
        return scope_error


    op = Operation(
        tool_name=tool_name,
        category=spec.category,
        args=args,
        description=describe_call(tool_name, args),
        status=OperationStatus.PENDING,
        tool_call_id=tool_call_id,
        hunt_id=hunt_id,
    )
    store.add_operation(op)

    if schedule_operation(op):
        hunt_id = current_hunt_id.get()
        if hunt_id:
            store.record_hunt_tool_usage(hunt_id, tool_name)
        return {
            "status": "running",
            "operation_id": op.id,
            "message": (
                f"Operazione '{tool_name}' avviata (id: {op.id}): la conferma "
                "dell'utente in chat vale come autorizzazione, non c'è più "
                "un'approvazione separata da aspettare. Il risultato arriverà "
                "in background (tab Operazioni); l'utente può interromperla in "
                "qualunque momento dal bottone 'Ferma'. NON dire all'utente che "
                "il risultato è già disponibile: comunica solo che l'operazione "
                "è partita e dove seguirne l'esito."
            ),
        }

    return {
        "status": "pending_approval",
        "operation_id": op.id,
        "message": (
            f"Operazione '{tool_name}' creata e in attesa di autorizzazione "
            f"dell'utente (id: {op.id}). Non è stata eseguita. Informa l'utente "
            f"e attendi la sua approvazione dalla tab Operazioni."
        ),
    }


def dispatch_tool_call_inline(tool_name: str, args: dict) -> dict:
    """Esegue un tool sincronicamente, senza passare dalla coda delle Operation.

    Pensato per le pipeline scritte dall'operatore: salta i gate del loop LLM
    (intent, hunt direct-path, approvazione) ma mantiene lo scope enforcement.
    Gli errori vengono restituiti come ``{"error": ...}`` e non sollevati, così
    il chiamante può applicare la propria politica di ``on_failure``.
    """
    spec = _get_spec(tool_name)
    if spec is None:
        return {"error": f"tool sconosciuto: {tool_name}"}

    args = _inject_session_cookie(tool_name, args)

    scope_error = _enforce_scope(tool_name, args)
    if scope_error is not None:
        return scope_error

    try:
        result = spec.fn(**args)
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)}

    sitemap.ingest_tool_result(tool_name, result)
    hunt_id = current_hunt_id.get()
    if hunt_id:
        store.record_hunt_tool_usage(hunt_id, tool_name)
    return result


def start_operation(op_id: str) -> Operation:
    op = store.get_operation(op_id)
    if op is None:
        raise ValueError("operazione non trovata")
    if op.status != OperationStatus.PENDING:
        raise ValueError(f"operazione non in stato pending (stato attuale: {op.status})")
    op.status = OperationStatus.RUNNING
    store.update_operation(op)
    return op


def execute_operation(op: Operation) -> Operation:
    spec = _get_spec(op.tool_name)
    if spec is None:
        op.result = {"error": f"tool sconosciuto: {op.tool_name}"}
        op.status = OperationStatus.ERROR
        store.update_operation(op)
        return op
    try:
        result = spec.fn(**op.args)
        if op.status == OperationStatus.CANCELLED:
            return op
        op.result = result
        op.status = OperationStatus.DONE
        sitemap.ingest_tool_result(op.tool_name, result)
    except Exception as e:  # noqa: BLE001
        if op.status == OperationStatus.CANCELLED:
            return op
        op.result = {"error": str(e)}
        op.status = OperationStatus.ERROR
    store.update_operation(op)
    return op


def mark_operation_timeout(op_id: str) -> Operation:
    op = store.get_operation(op_id)
    if op is None:
        raise ValueError("operazione non trovata")
    op.status = OperationStatus.ERROR
    op.result = {"error": "timeout: il tool non ha risposto entro il limite configurato (tool_timeout_seconds)"}
    store.update_operation(op)
    return op


_BLUFF_CLAIM_RE = re.compile(
    r"(?i)("
    r"in\s+coda\b|"
    r"in\s+attesa\s+di\s+(approvazione|conferma)\b|"
    r"ho\s+(inviato|creato|avviato|preparato)\s+la\s+richiesta\b|"
    r"operazione\s+(creata|accodata|inviata|avviata|in\s+attesa)\b|"
    r"è\s+stata\s+(creata|accodata|inviata|avviata)\b|"
    r"richiesta\s+(inviata|accodata)\s+al\s+tool\b|"
    r"ho\s+avviato\s+la\s+richiesta\s+al\s+tool\b"
    r")"
)


def detect_bluffed_operation_claim(final_text: str, since_ts: float) -> str | None:
    if not _BLUFF_CLAIM_RE.search(final_text or ""):
        return None
    real_ops_this_turn = [op for op in store.list_operations() if op.created_at >= since_ts]
    if real_ops_this_turn:
        return None
    return (
        "\n\n⚠️ ATTENZIONE (controllo automatico, non del modello): il testo sopra "
        "sostiene che un'operazione sia stata creata/accodata, ma NESSUNA Operation "
        "reale risulta creata in questo turno. Il modello ha probabilmente descritto "
        "un'azione che non ha eseguito (nessun tool gated è stato chiamato con "
        "successo). Non aspettarti nulla nella tab Operazioni per questa richiesta: "
        "ripetila in modo più esplicito, indicando chiaramente tool e target."
    )


def request_cancel(op_id: str) -> Operation:
    op = store.get_operation(op_id)
    if op is None:
        raise ValueError("operazione non trovata")
    if op.status not in (OperationStatus.PENDING, OperationStatus.RUNNING):
        raise ValueError(f"operazione non interrompibile nello stato attuale ({op.status})")
    op.status = OperationStatus.CANCELLED
    op.result = op.result or {"cancelled": True, "note": "interrotta manualmente dall'operatore"}
    store.update_operation(op)
    return op


def deny_operation(op_id: str, reason: str = "") -> Operation:
    op = store.get_operation(op_id)
    if op is None:
        raise ValueError("operazione non trovata")
    op.status = OperationStatus.DENIED
    op.result = {"denied_reason": reason} if reason else {"denied": True}
    store.update_operation(op)
    return op
