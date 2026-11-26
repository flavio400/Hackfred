

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import browser_tool, http_analysis, js_analysis, offensive

# MCP loader (lazy import per evitare cicli)
def _mcp():
    from .. import mcp_loader
    return mcp_loader
from .. import sitemap
from ..config import settings
from ..store import canonical_target, store
from .. import signal_registry as _sr

logger = logging.getLogger(__name__)


@dataclass
class ToolSpec:
    name: str
    category: str
    schema: dict
    fn: Callable[..., Any]



def _tool_parse_uploaded_file(file_id: str, fmt: str = "auto") -> dict:
    f = store.get_file(file_id)
    if not f:
        listing = [uf.id for uf in store.list_files()][:20]
        return {
            "error": f"file_id '{file_id}' non trovato",
            "available_file_ids": listing,
            "hint": (
                "Il file non esiste più (probabile /clear, /delete o id "
                "inventato). Chiama list_uploaded_files e usa un id reale: "
                "NON dire all'utente che il dump non contiene richieste."
            ),
        }
    try:
        with open(f.path, "rb") as fh:
            raw_bytes = fh.read()
    except OSError as e:
        return {
            "error": (
                f"file '{f.filename}' non più leggibile su disco ({e}); "
                "probabile reset memoria (/clear o /delete) che ha svuotato "
                "uploads/."
            ),
            "file_id": file_id,
            "path": f.path,
            "hint": "Chiedi all'utente di ricaricare il file: non è un dump vuoto.",
        }
    raw = http_analysis.decode_uploaded_text(raw_bytes)

    try:
        requests_parsed = http_analysis.parse_http_dump(raw, fmt=fmt)
    except Exception as e:  # noqa: BLE001
        return {
            "error": (
                f"formato non riconosciuto: il parser ha fallito su "
                f"'{f.filename}' ({type(e).__name__}: {e})"
            ),
            "file_id": file_id,
            "size_chars": len(raw),
            "first_chars": raw[:300],
            "hint": (
                "Il file NON è vuoto. Non affermare che non contiene richieste: "
                "riporta l'errore e chiedi un export Burp XML / raw HTTP / JSON."
            ),
        }

    if not requests_parsed:
        return {
            "error": (
                f"nessuna richiesta HTTP riconosciuta in '{f.filename}' "
                f"({len(raw)} caratteri letti)"
            ),
            "file_id": file_id,
            "size_chars": len(raw),
            "first_chars": raw[:300],
            "hint": (
                "Formato non supportato o dump davvero vuoto. Riferisci "
                "esattamente questo al modello/utente (formato non riconosciuto), "
                "NON 'il dump non contiene richieste HTTP'."
            ),
        }

    store.parsed_requests[file_id] = requests_parsed
    store.mark_file_parsed(file_id)
    summary = http_analysis.summarize_requests(requests_parsed)
    return {"file_id": file_id, **summary}


def _tool_get_request_detail(file_id: str, index: int) -> dict:
    reqs = store.parsed_requests.get(file_id)
    if reqs is None:
        return {"error": "file non ancora analizzato, chiama prima parse_uploaded_file"}
    if index < 0 or index >= len(reqs):
        return {"error": "indice fuori range"}
    return reqs[index]


def _tool_list_uploaded_files() -> dict:
    return {"files": [f.model_dump() for f in store.list_files()]}


def _tool_add_finding(
    target: str,
    title: str,
    vector_type: str = "",
    confidence: str = "",
) -> dict:
    target = (target or "").strip()
    title = (title or "").strip()
    if not target or not title:
        return {"error": "target e title sono obbligatori"}
    from .. import sitemap

    sitemap.ingest_finding(
        target=target,
        title=title,
        vector_type=vector_type or "",
        confidence=confidence or "",
    )
    return {"status": "recorded", "target": target, "title": title}



def _tool_read_output_file(name: str) -> dict:
    from .recon import OUTPUT_DIR, _read_output_file

    if not name or not str(name).strip():
        return {"error": "'name' mancante: nome del file dentro app/outputs"}
    safe_name = Path(str(name)).name
    path = OUTPUT_DIR / safe_name
    if not path.exists():
        listing = sorted(p.name for p in OUTPUT_DIR.glob("*")) if OUTPUT_DIR.exists() else []
        return {
            "error": f"file '{safe_name}' non trovato in app/outputs",
            "available": listing[:50],
        }
    entry = _read_output_file(str(path))
    if entry is None:
        return {"error": f"impossibile leggere '{safe_name}'"}
    return entry




def _tool_get_sitemap() -> dict:
    return {"hosts": store.sitemap_tree()}


def _tool_list_capability_nodes(
    status: str | None = None,
    capability_type: str | None = None,
    search: str | None = None,
    regex: bool = False,
    limit: int = 20,
    offset: int = 0,
    include_evidence: bool = False,
    all_hunts: bool = False,
) -> dict:
    
    from ..hunt_context import current_hunt_id
    from ..models import CapabilityStatus, CapabilityType

    hunt_id = current_hunt_id.get()
    if not hunt_id:
        return {
            "error": (
                "list_capability_nodes è invocabile solo durante una hunt attiva "
                "(hunt_id mancante)"
            )
        }

    status_enum = None
    if status:
        try:
            status_enum = CapabilityStatus(status)
        except ValueError:
            return {
                "error": (
                    f"status '{status}' non valido, valori ammessi: "
                    f"{[s.value for s in CapabilityStatus]}"
                )
            }
    type_enum = None
    if capability_type:
        try:
            type_enum = CapabilityType(capability_type)
        except ValueError:
            return {
                "error": (
                    f"capability_type '{capability_type}' non valido, valori ammessi: "
                    f"{[t.value for t in CapabilityType]}"
                )
            }

    search_re = None
    if search and regex:
        try:
            search_re = re.compile(search, re.IGNORECASE)
        except re.error as exc:
            return {"error": f"regex di search non valida: {exc}"}

    all_nodes = store.list_capability_nodes(hunt_id=hunt_id)
    matching = []
    for n in all_nodes:
        if status_enum is not None and n.status != status_enum:
            continue
        if type_enum is not None and n.capability_type != type_enum:
            continue
        if search:
            if search_re is not None:
                if not search_re.search(n.target):
                    continue
            elif search.lower() not in n.target.lower():
                continue
        matching.append(n)

    matching.sort(key=lambda n: (-n.confidence, n.target, n.id))
    total = len(matching)

    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 20
    limit = max(1, min(limit, 50))
    try:
        offset = int(offset)
    except (TypeError, ValueError):
        offset = 0
    offset = max(0, offset)

    page = matching[offset : offset + limit]
    confirmed_elsewhere: dict[tuple[str, str], set[str]] = {}
    if all_hunts:
        for n_other in store.list_capability_nodes(status=CapabilityStatus.CONFIRMED):
            if n_other.hunt_id == hunt_id:
                continue
            key = (canonical_target(n_other.target), n_other.capability_type.value)
            confirmed_elsewhere.setdefault(key, set()).add(n_other.hunt_id)
    rows = []
    for n in page:
        row = {
            "id": n.id,
            "target": n.target,
            "capability_type": n.capability_type.value,
            "status": n.status.value,
            "confidence": n.confidence,
        }
        if all_hunts:
            others = sorted(
                confirmed_elsewhere.get(
                    (canonical_target(n.target), n.capability_type.value), set()
                )
            )
            if others:
                row["confirmed_in_other_hunts"] = others
        if include_evidence:
            evidence = (n.evidence or "").replace("\n", " ")
            if len(evidence) > 160:
                evidence = evidence[:160] + "…"
            row["evidence"] = evidence
        rows.append(row)

    logger.info(
        "list_capability_nodes: hunt %s - %d nodi nel grafo, %d matchano i filtri "
        "(status=%r, capability_type=%r, search=%r, regex=%s, include_evidence=%s), "
        "%d restituiti (limit=%d, offset=%d)",
        hunt_id, len(all_nodes), total,
        status, capability_type, search, regex, include_evidence,
        len(page), limit, offset,
    )
    return {
        "hunt_id": hunt_id,
        "total": total,
        "limit": limit,
        "offset": offset,
        "returned": len(page),
        "nodes": rows,
    }



def _tool_parse_js_library(file_id: str) -> dict:
    f = store.get_file(file_id)
    if not f:
        listing = [uf.id for uf in store.list_files()][:20]
        return {
            "error": f"file_id '{file_id}' non trovato",
            "available_file_ids": listing,
            "hint": "Chiama list_uploaded_files e usa un id reale.",
        }
    try:
        with open(f.path, "rb") as fh:
            raw_bytes = fh.read()
    except OSError as e:
        return {
            "error": f"file '{f.filename}' non più leggibile su disco ({e})",
            "file_id": file_id,
            "path": f.path,
            "hint": "Probabile reset memoria: chiedi di ricaricare la libreria.",
        }
    raw = http_analysis.decode_uploaded_text(raw_bytes)
    if not raw.strip():
        return {
            "error": f"file '{f.filename}' vuoto (0 caratteri)",
            "file_id": file_id,
            "hint": "Non affermare che non contiene codice: il file è vuoto.",
        }
    chunks = js_analysis.chunk_js_source(
        raw,
        max_chunk_chars=settings.js_chunk_max_chars,
        overlap_chars=settings.js_chunk_overlap_chars,
    )
    store.parsed_js_chunks[file_id] = chunks
    store.mark_file_parsed(file_id)
    return js_analysis.summarize_js_library(file_id, len(raw), chunks)


def _tool_get_js_chunk_detail(file_id: str, chunk_index: int) -> dict:
    chunks = store.parsed_js_chunks.get(file_id)
    if chunks is None:
        return {"error": "file non ancora analizzato, chiama prima parse_js_library"}
    if chunk_index < 0 or chunk_index >= len(chunks):
        return {"error": f"chunk_index fuori range (0..{len(chunks) - 1})"}
    return chunks[chunk_index].to_detail_dict()


def _tool_search_js_library(
    file_id: str, pattern: str, regex: bool = False, max_matches: int = 50
) -> dict:
    chunks = store.parsed_js_chunks.get(file_id)
    if chunks is None:
        return {"error": "file non ancora analizzato, chiama prima parse_js_library"}
    matches = js_analysis.search_js_source(chunks, pattern, regex=regex, max_matches=max_matches)
    return {"file_id": file_id, "pattern": pattern, "regex": regex, "matches": matches}



_FILE_ID_RE = re.compile(r"\bfile_[0-9a-zA-Z]{4,}\b")


def _analysis_target_error(file_id: str | None, kind: str, instruction: str) -> tuple[str | None, dict | None]:
    resolved = (file_id or "").strip() or None
    if resolved is None:
        match = _FILE_ID_RE.search(instruction or "")
        resolved = match.group(0) if match else None
    if resolved is None:
        return None, {
            "error": "file_id mancante: nessun id esplicito e nessun 'file_...' nell'istruzione",
            "available_file_ids": [uf.id for uf in store.list_files()][:20],
            "hint": (
                "Chiama list_uploaded_files e ripeti la chiamata passando "
                "'file_id'. Non analizzare un file inventato."
            ),
        }

    uf = store.get_file(resolved)
    if uf is None:
        return None, {
            "error": f"file_id '{resolved}' non trovato",
            "available_file_ids": [uf2.id for uf2 in store.list_files()][:20],
            "hint": (
                "Il file non esiste più (reset memoria o id inventato): "
                "chiama list_uploaded_files. NON dire che il dump è vuoto."
            ),
        }
    if kind == "http_dump" and uf.kind != "http_dump":
        return None, {
            "error": f"file '{uf.filename}' ha kind='{uf.kind}', atteso 'http_dump'",
            "file_id": resolved,
            "hint": "Usa analyze_js_library per le librerie JS.",
        }
    if kind == "js_library" and uf.kind != "js_library":
        return None, {
            "error": f"file '{uf.filename}' ha kind='{uf.kind}', atteso 'js_library'",
            "file_id": resolved,
            "hint": "Usa analyze_http_dump per i dump HTTP.",
        }
    if not Path(uf.path).exists():
        return None, {
            "error": f"file '{uf.filename}' manca su disco: {uf.path}",
            "file_id": resolved,
            "hint": "Probabile /clear o /delete: chiedi di ricaricare il file.",
        }
    return resolved, None


def _with_explicit_file_id(instruction: str, file_id: str) -> str:
    if file_id in (instruction or ""):
        return instruction
    return f"FILE_ID: {file_id}\n\n{instruction}"


def _tool_analyze_http_dump(
    instruction: str, file_id: str | None = None, verbatim_user_request: str | None = None
) -> dict:
    from ..analysis_agent import run_analysis_subagent

    resolved, error = _analysis_target_error(file_id, "http_dump", instruction)
    if error is not None:
        return error
    return run_analysis_subagent(
        _with_explicit_file_id(instruction, resolved),
        verbatim_user_request=verbatim_user_request,
    )


def _tool_analyze_js_library(
    instruction: str, file_id: str | None = None, verbatim_user_request: str | None = None
) -> dict:
    from ..js_analysis_agent import run_js_analysis_subagent

    resolved, error = _analysis_target_error(file_id, "js_library", instruction)
    if error is not None:
        return error
    return run_js_analysis_subagent(
        _with_explicit_file_id(instruction, resolved),
        verbatim_user_request=verbatim_user_request,
    )


# Tool ammessi in propose_recon_batch: probe HTTP e content discovery.
# Ora provengono dall'MCP; manteniamo i nomi noti per retrocompatibilità.
RECON_BATCH_ALLOWED_TOOLS = ("run_httpx_probe", "run_dirsearch")


TEST_BATCH_ALLOWED_CATEGORIES = ("recon", "offensive")


def _tool_propose_test_batch(candidates: list[dict]) -> dict:
    if not candidates:
        return {"error": "candidates non può essere vuoto"}
    for i, c in enumerate(candidates):
        if not isinstance(c, dict):
            return {"error": f"candidato #{i}: deve essere un oggetto"}
        if c.get("node_id"):
            continue
        if c.get("capability_type"):
            if not c.get("target"):
                return {"error": f"candidato #{i}: con 'capability_type' serve anche 'target'"}
            continue
        tool_name = c.get("tool_name")
        spec = _get_spec(tool_name)
        if spec is None:
            return {"error": f"candidato #{i}: tool_name '{tool_name}' sconosciuto"}
        if spec.category not in TEST_BATCH_ALLOWED_CATEGORIES:
            return {
                "error": (
                    f"candidato #{i}: tool_name '{tool_name}' ha categoria "
                    f"'{spec.category}', non ammessa in propose_test_batch "
                    f"(ammesse: {list(TEST_BATCH_ALLOWED_CATEGORIES)})"
                )
            }
        if not c.get("target"):
            return {"error": f"candidato #{i}: 'target' mancante"}
        if not isinstance(c.get("args"), dict):
            return {"error": f"candidato #{i}: 'args' deve essere un oggetto"}
        if not c.get("rationale"):
            return {"error": f"candidato #{i}: 'rationale' mancante"}
    return {"candidates": candidates}


def _tool_propose_access_matrix(
    identities: list,
    endpoints: list,
    method: str = "GET",
    extra_headers: dict | None = None,
    expected_access: list | None = None,
    rationale: str = "",
) -> dict:
    
    if not identities:
        return {"error": "identities non può essere vuoto"}
    if not endpoints:
        return {"error": "endpoints non può essere vuoto"}
    for i, ident in enumerate(identities):
        if isinstance(ident, str):
            continue
        if not isinstance(ident, dict) or not ident.get("name"):
            return {"error": f"identità #{i}: deve essere un nome (stringa, per riferire una identità nota già salvata) o un oggetto con almeno 'name'"}
    for i, ep in enumerate(endpoints):
        if isinstance(ep, str):
            continue
        if not isinstance(ep, dict) or not ep.get("url"):
            return {"error": f"endpoint #{i}: deve essere un URL (stringa) o un oggetto con almeno 'url'"}
    if expected_access is not None:
        for i, e in enumerate(expected_access):
            if not isinstance(e, dict) or "identity" not in e or "endpoint" not in e or "expected_access" not in e:
                return {"error": f"expected_access #{i}: servono 'identity', 'endpoint', 'expected_access'"}
    if not rationale:
        return {"error": "'rationale' mancante: perché questa matrice è utile ORA"}
    return {
        "identities": identities,
        "endpoints": endpoints,
        "method": method,
        "extra_headers": extra_headers or {},
        "expected_access": expected_access or [],
        "rationale": rationale,
    }


def _tool_propose_recon_batch(tool_name: str, targets: list[str]) -> dict:
    try:
        from ..mcp_loader import is_mcp_tool
        allowed = tool_name in RECON_BATCH_ALLOWED_TOOLS or is_mcp_tool(tool_name)
    except Exception:  # noqa: BLE001
        allowed = tool_name in RECON_BATCH_ALLOWED_TOOLS
    if not allowed:
        return {
            "error": (
                f"tool_name '{tool_name}' non ammesso in propose_recon_batch, "
                f"valori ammessi: {list(RECON_BATCH_ALLOWED_TOOLS)} o tool MCP"
            )
        }
    if not targets:
        return {"error": "targets non può essere vuoto"}
    return {"tool_name": tool_name, "targets": targets}



TOOLS: list[ToolSpec] = [
    ToolSpec(
        name="parse_uploaded_file",
        category="analysis",
        fn=_tool_parse_uploaded_file,
        schema={
            "type": "function",
            "function": {
                "name": "parse_uploaded_file",
                "description": (
                    "Analizza un file caricato dall'utente contenente richieste HTTP "
                    "(export XML Burp, JSON, o raw HTTP concatenate) e ritorna una "
                    "sintesi strutturata: endpoint unici, parametri visti, e le "
                    "richieste con parametri/header potenzialmente interessanti. "
                    "Usalo SEMPRE prima di ragionare su un file caricato, invece di "
                    "chiedere all'utente di incollare tutto in chat."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_id": {"type": "string", "description": "ID del file caricato"},
                        "fmt": {
                            "type": "string",
                            "enum": ["auto", "burp_xml", "json", "raw"],
                            "default": "auto",
                        },
                    },
                    "required": ["file_id"],
                },
            },
        },
    ),
    ToolSpec(
        name="get_request_detail",
        category="analysis",
        fn=_tool_get_request_detail,
        schema={
            "type": "function",
            "function": {
                "name": "get_request_detail",
                "description": "Ritorna il dettaglio completo (method, url, headers, body) di UNA richiesta già parsata, dato il suo indice.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_id": {"type": "string"},
                        "index": {"type": "integer"},
                    },
                    "required": ["file_id", "index"],
                },
            },
        },
    ),
    ToolSpec(
        name="list_uploaded_files",
        category="light",
        fn=_tool_list_uploaded_files,
        schema={
            "type": "function",
            "function": {
                "name": "list_uploaded_files",
                "description": (
                    "Elenca i file caricati dall'utente finora, con id, nome e campo "
                    "'kind' ('http_dump' o 'js_library'): usa 'kind' per decidere se "
                    "delegare con analyze_http_dump o analyze_js_library."
                ),
                "parameters": {"type": "object", "properties": {}},
            },
        },
    ),
    ToolSpec(
        name="add_finding",
        category="analysis",
        fn=_tool_add_finding,
        schema={
            "type": "function",
            "function": {
                "name": "add_finding",
                "description": (
                    "Registra UNA osservazione rilevante (endpoint interno, secret "
                    "hardcoded, sink XSS, CORS permissivo, ...) come nota di finding "
                    "sull'host/endpoint indicato: la nota compare subito nella sitemap "
                    "e in UI, collegata all'asset. Non crea un modello Finding (non "
                    "esiste più) e non tocca il grafo di capacità: per i nodi "
                    "strutturati usa report_capability_nodes (sub-agenti) o la seed "
                    "deterministica. Usalo man mano che trovi le cose, non solo alla "
                    "fine; cita solo elementi VERBATIM dal materiale analizzato."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "URL/host a cui si riferisce il finding",
                        },
                        "title": {
                            "type": "string",
                            "description": "titolo breve e specifico del finding",
                        },
                        "vector_type": {
                            "type": "string",
                            "enum": sorted(_sr.SIGNAL_SPECS.keys()),
                            "description": "tipo/vettore tra le chiavi di signal_registry.SIGNAL_SPECS",
                        },
                        "confidence": {
                            "type": "string",
                            "description": "confidence onesta: low/medium/high/confirmed",
                        },
                    },
                    "required": ["target", "title"],
                },
            },
        },
    ),
    ToolSpec(
        name="get_sitemap",
        category="light",
        fn=_tool_get_sitemap,
        schema={
            "type": "function",
            "function": {
                "name": "get_sitemap",
                "description": (
                    "Ritorna la sitemap costruita finora: host, porte, endpoint, "
                    "status/titolo/tecnologie e note sui findings collegati. "
                    "Aggiornata automaticamente dopo ogni tool di recon/analisi: "
                    "usala per capire cosa è già stato mappato prima di decidere "
                    "il prossimo passo, invece di richiedere la stessa recon due volte."
                ),
                "parameters": {"type": "object", "properties": {}},
            },
        },
    ),
    ToolSpec(
        name="list_capability_nodes",
        category="light",
        fn=_tool_list_capability_nodes,
        schema={
            "type": "function",
            "function": {
                "name": "list_capability_nodes",
                "description": (
                    "Interroga il grafo di capacità della hunt corrente (sola lettura, "
                    "deterministica): il grafo NON ti viene mai mostrato per intero nei "
                    "messaggi, solo un digest per stato - usa QUESTO tool per esplorarlo "
                    "e per rileggere le evidenze dei singoli nodi. Filtra per status "
                    "('open' = cosa resta da testare, 'testing' = verifiche in corso, "
                    "'confirmed' = già verificato, 'dead_end' = scartato e perché), per "
                    "capability_type, o cerca una sottostringa/regex nei target. Ritorna "
                    "righe compatte (target, capability_type, status, confidence, id) "
                    "ordinate per confidence decrescente, con 'total' = nodi che "
                    "matchano in tutto: continua a paginare con offset finché non li hai "
                    "visti tutti. Con include_evidence=true aggiunge l'evidenza (troncata) "
                    "di ogni riga: usalo prima di riaprire un dead_end o per giustificare "
                    "un test su un nodo. Con all_hunts=true ogni riga riporta anche "
                    "'confirmed_in_other_hunts' (le altre hunt in cui lo stesso "
                    "target+capability_type è già CONFIRMED): solo informativo, utile "
                    "per non re-investigare da zero ciò che è già confermato altrove."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "status": {
                            "type": "string",
                            "enum": ["open", "testing", "confirmed", "dead_end"],
                            "description": "filtra per stato del nodo (omesso = tutti)",
                        },
                        "capability_type": {
                            "type": "string",
                            "description": (
                                "uno dei capability_type tipizzati noti al sistema "
                                "(es. idor, ssrf, sqli_boolean, auth_bypass, ...)"
                            ),
                        },
                        "search": {
                            "type": "string",
                            "description": (
                                "sottostringa (case-insensitive) da cercare nei target; "
                                "con regex=true è una regex"
                            ),
                        },
                        "regex": {"type": "boolean", "default": False},
                        "limit": {
                            "type": "integer",
                            "default": 20,
                            "description": "nodi per pagina (tetto 50)",
                        },
                        "offset": {
                            "type": "integer",
                            "default": 0,
                            "description": "pagina successiva con lo stesso ordinamento",
                        },
                        "include_evidence": {
                            "type": "boolean",
                            "default": False,
                            "description": (
                                "aggiunge l'evidenza di ogni riga, troncata a 160 caratteri"
                            ),
                        },
                        "all_hunts": {
                            "type": "boolean",
                            "default": False,
                            "description": (
                                "se true, ogni riga riporta anche "
                                "'confirmed_in_other_hunts': le altre hunt in cui lo "
                                "stesso target+capability_type risulta già CONFIRMED "
                                "(solo informativo, nessun merge automatico: utile per "
                                "non re-investigare da zero un nodo già confermato "
                                "altrove)"
                            ),
                        },
                    },
                },
            },
        },
    ),
    ToolSpec(
        name="read_output_file",
        category="light",
        fn=_tool_read_output_file,
        schema={
            "type": "function",
            "function": {
                "name": "read_output_file",
                "description": (
                    "Rilegge il contenuto di UN file di output prodotto da un tool di "
                    "recon (katana, dirsearch, wpscan, waymore, nuclei, ...) nella "
                    "cartella app/outputs del backend. I tool scrivono lì i loro file "
                    "di output e il contenuto arriva già nel result del tool sotto "
                    "'output_files': usa QUESTO tool solo per rileggere un file in un "
                    "turno successivo o quando il result era stato troncato. Passa il "
                    "solo NOME del file (es. 'katana_output.jsonl'), non un path: la "
                    "lettura è confinata ad app/outputs. Con 'available' nell'errore "
                    "viene restituito l'elenco dei file presenti."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "name": {
                            "type": "string",
                            "description": "nome del file dentro app/outputs (basename, non un path)",
                        },
                    },
                    "required": ["name"],
                },
            },
        },
    ),
    ToolSpec(
        name="analyze_http_dump",
        category="meta",
        fn=_tool_analyze_http_dump,
        schema={
            "type": "function",
            "function": {
                "name": "analyze_http_dump",
                "description": (
                    "Delega l'analisi approfondita di UN file di dump HTTP già caricato "
                    "dall'utente (kind='http_dump') a un sub-agente specializzato, con "
                    "modello e contesto dedicati. USALO SEMPRE quando l'utente chiede di "
                    "analizzare un file di questo tipo: non leggere/parsare il dump tu "
                    "stesso, non hai i tool per farlo in questo turno. Il sub-agente "
                    "ritorna solo una sintesi testuale, mai il contenuto grezzo."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_id": {
                            "type": "string",
                            "description": (
                                "ID del file caricato da analizzare (da list_uploaded_files). "
                                "Obbligatorio: il backend valida che esista e che sia su disco "
                                "PRIMA di avviare il sub-agente."
                            ),
                        },
                        "instruction": {
                            "type": "string",
                            "description": (
                                "Istruzione dettagliata per il sub-agente: eventuali "
                                "vettori/parametri specifici richiesti esplicitamente "
                                "dall'utente."
                            ),
                        },
                    },
                    "required": ["file_id", "instruction"],
                },
            },
        },
    ),
    ToolSpec(
        name="analyze_js_library",
        category="meta",
        fn=_tool_analyze_js_library,
        schema={
            "type": "function",
            "function": {
                "name": "analyze_js_library",
                "description": (
                    "Delega l'analisi approfondita di UNA libreria/bundle JavaScript già "
                    "caricato dall'utente (kind='js_library') a un sub-agente specializzato, "
                    "con modello e contesto dedicati. USALO SEMPRE quando l'utente chiede di "
                    "analizzare un file .js: non leggere/parsare il file tu stesso, non hai "
                    "i tool per farlo in questo turno (il file può essere enorme e "
                    "minificato). Il sub-agente ritorna solo una sintesi testuale, mai il "
                    "codice grezzo."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_id": {
                            "type": "string",
                            "description": (
                                "ID della libreria JS caricata (da list_uploaded_files). "
                                "Obbligatorio: validato contro store e disco prima di "
                                "avviare il sub-agente."
                            ),
                        },
                        "instruction": {
                            "type": "string",
                            "description": (
                                "Istruzione dettagliata per il sub-agente: eventuali "
                                "pattern/vettori specifici richiesti esplicitamente "
                                "dall'utente (es. 'cerca endpoint API interni' o 'cerca "
                                "secret hardcoded')."
                            ),
                        },
                    },
                    "required": ["file_id", "instruction"],
                },
            },
        },
    ),
    ToolSpec(
        name="propose_recon_batch",
        category="meta",
        fn=_tool_propose_recon_batch,
        schema={
            "type": "function",
            "function": {
                "name": "propose_recon_batch",
                "description": (
                    "Lancia lo STESSO tool di ricognizione leggera in parallelo su più "
                    "target in una sola tool_call, invece di una tool_call per target. "
                    "USALO SOLO nella fase iniziale di mappatura della superficie, quando "
                    "hai già una lista di host/endpoint emersa dallo stesso passo "
                    "precedente (es. subito dopo una subdomain enum, per probare tutti "
                    "gli host trovati con run_httpx_probe; oppure dopo aver mappato più "
                    "endpoint noti, per lanciare run_dirsearch su ciascuno). NON usarlo "
                    "per un passo di approfondimento mirato su UN solo vettore già "
                    "individuato: in quel caso chiama il tool singolo come al solito. "
                    "Forma ESATTA: tool_name = 'run_httpx_probe' o 'run_dirsearch'; "
                    "targets = lista di STRINGHE nude (host o URL, MAI oggetti), una per "
                    "target. Esempio: {\"tool_name\": \"run_httpx_probe\", \"targets\": "
                    "[\"sub.example.com\", \"api.example.com\"]}. targets oltre il limite "
                    "configurato per singola chiamata vengono troncati."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "tool_name": {
                            "type": "string",
                            "enum": list(RECON_BATCH_ALLOWED_TOOLS),
                        },
                        "targets": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "lista di host/URL su cui lanciare tool_name, uno per uno",
                        },
                    },
                    "required": ["tool_name", "targets"],
                },
            },
        },
    ),
    ToolSpec(
        name="propose_test_batch",
        category="meta",
        fn=_tool_propose_test_batch,
        schema={
            "type": "function",
            "function": {
                "name": "propose_test_batch",
                "description": (
                    "Proponi in un colpo solo TUTTI i test mirati (recon o offensive) "
                    "che ritieni rilevanti ORA, uno per ciascun vettore d'attacco aperto "
                    "che vuoi verificare. NON comporre tu tool_name/args/rationale: il "
                    "codice li costruisce. Per ogni candidato passa SOLO una delle due "
                    "forme minime: {\"node_id\": \"<id nodo>\"} (PREFERITA, id presi da "
                    "list_capability_nodes status='open') oppure {\"capability_type\": "
                    "\"<tipo>\", \"target\": \"<url>\", \"param\": \"<nome>\"} (param "
                    "facoltativo). I candidati NON partono subito: vengono mostrati "
                    "all'operatore umano, che può modificarli o rimuoverli e poi li "
                    "approva riga per riga o in blocco PRIMA che qualunque tool venga "
                    "davvero eseguito. Dopo questa chiamata la hunt si mette in pausa "
                    "in attesa della revisione dell'operatore: non richiamarla di nuovo "
                    "finché non ricevi il risultato aggregato."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "candidates": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "object",
                                "properties": {
                                    "node_id": {
                                        "type": "string",
                                        "description": (
                                            "FORMA PREFERITA: id di un CapabilityNode del "
                                            "grafo (da list_capability_nodes, status='open'). "
                                            "Con questo campo NON serve nient'altro: target, "
                                            "tool, args e rationale sono costruiti dal codice "
                                            "a partire dal nodo."
                                        ),
                                    },
                                    "capability_type": {
                                        "type": "string",
                                        "description": (
                                            "Alternativa a node_id: tipo del vettore (es. "
                                            "'xss_reflected', 'prototype_pollution', "
                                            "'sqli_boolean', 'credential_leak', ...). Richiede "
                                            "anche 'target'."
                                        ),
                                    },
                                    "target": {
                                        "type": "string",
                                        "description": (
                                            "URL/host del vettore (richiesto con "
                                            "capability_type; opzionale con node_id)."
                                        ),
                                    },
                                    "param": {
                                        "type": "string",
                                        "description": (
                                            "Nome del parametro coinvolto, se noto "
                                            "(facoltativo)."
                                        ),
                                    },
                                    "tool_name": {
                                        "type": "string",
                                        "description": (
                                            "SOLO se vuoi forzare un tool specifico al posto "
                                            "di quello scelto dal codice: nome esatto di un "
                                            "tool recon/offensive esposto. Con node_id o "
                                            "capability_type NON serve."
                                        ),
                                    },
                                    "args": {
                                        "type": "object",
                                        "description": (
                                            "Argomenti per tool_name (solo con tool_name "
                                            "esplicito)."
                                        ),
                                    },
                                    "rationale": {
                                        "type": "string",
                                        "description": (
                                            "Facoltativo: se assente viene generato dal "
                                            "codice dall'evidenza del nodo."
                                        ),
                                    },
                                },
                            },
                        },
                    },
                    "required": ["candidates"],
                },
            },
        },
    ),
    ToolSpec(
        name="propose_access_matrix",
        category="meta",
        fn=_tool_propose_access_matrix,
        schema={
            "type": "function",
            "function": {
                "name": "propose_access_matrix",
                "description": (
                    "Proponi una matrice completa ruoli/sessioni note x endpoint "
                    "scoperti in sitemap per un test sistematico di controllo "
                    "accessi (RBAC/BAC): decidi tu liberamente quali identità e "
                    "quali endpoint includere, nessun limite di dimensione imposto "
                    "qui. A differenza di propose_test_batch (un candidato = una "
                    "tool_call intera), qui proponi UNA matrice e il prodotto "
                    "cartesiano identità x endpoint viene generato per te: "
                    "l'operatore la vede come tabella interattiva, PUÒ "
                    "DESELEZIONARE SINGOLE CELLE (non solo righe/colonne intere) "
                    "prima di approvare, e solo le celle rimaste selezionate "
                    "vengono davvero eseguite (1:1, via test_access_control_cells). "
                    "Ogni endpoint che fornisci viene verificato contro la sitemap "
                    "nota (sitemap.py): se non corrisponde a nulla di già scoperto "
                    "viene comunque incluso ma marcato come tale per l'operatore, "
                    "non bloccato. Usa un'identità per nome (stringa) se è già "
                    "salvata come nota nel pannello identità, altrimenti passa "
                    "l'oggetto completo {name, headers, cookies} per definirla al "
                    "volo. Dopo questa chiamata la hunt si mette in pausa in "
                    "attesa della revisione dell'operatore, esattamente come "
                    "propose_test_batch: non richiamarla di nuovo finché non "
                    "ricevi il risultato."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "identities": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "oneOf": [
                                    {"type": "string", "description": "nome di un'identità già salvata nel pannello identità"},
                                    {
                                        "type": "object",
                                        "properties": {
                                            "name": {"type": "string"},
                                            "headers": {"type": "object"},
                                            "cookies": {"type": "object"},
                                        },
                                        "required": ["name"],
                                    },
                                ]
                            },
                        },
                        "endpoints": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "oneOf": [
                                    {"type": "string", "description": "URL esatto di un endpoint, tipicamente da get_sitemap"},
                                    {
                                        "type": "object",
                                        "properties": {
                                            "url": {"type": "string"},
                                            "method": {"type": "string"},
                                        },
                                        "required": ["url"],
                                    },
                                ]
                            },
                        },
                        "method": {"type": "string", "default": "GET", "description": "default per gli endpoint che non specificano un metodo proprio"},
                        "extra_headers": {"type": "object"},
                        "expected_access": {
                            "type": "array",
                            "description": "opzionale: aspettative dichiarate per singole celle (identity x endpoint), usate per segnalare meccanicamente le anomalie, mai per inferirle dal contenuto",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "identity": {"type": "string"},
                                    "endpoint": {"type": "string"},
                                    "expected_access": {"type": "boolean"},
                                },
                                "required": ["identity", "endpoint", "expected_access"],
                            },
                        },
                        "rationale": {
                            "type": "string",
                            "description": "perché questa matrice è utile ORA, legato a evidenza concreta (ruoli noti, endpoint sensibili emersi)",
                        },
                    },
                    "required": ["identities", "endpoints", "rationale"],
                },
            },
        },
    ),
    ToolSpec(
        name="parse_js_library",
        category="js_analysis",
        fn=_tool_parse_js_library,
        schema={
            "type": "function",
            "function": {
                "name": "parse_js_library",
                "description": (
                    "Spezza in chunk gestibili e analizza euristicamente una libreria JS "
                    "caricata (grep strutturato per sink pericolosi, endpoint hardcoded, "
                    "secret-like, storage, postMessage, prototype pollution, ecc.). Ritorna "
                    "una sintesi con il numero di chunk, i segnali aggregati e gli indici dei "
                    "chunk più 'densi' di segnali da approfondire per primi con "
                    "get_js_chunk_detail. Chiamalo SEMPRE prima di ragionare su un file .js, "
                    "invece di chiedere all'utente di incollare il codice in chat."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_id": {"type": "string", "description": "ID del file .js caricato"},
                    },
                    "required": ["file_id"],
                },
            },
        },
    ),
    ToolSpec(
        name="get_js_chunk_detail",
        category="js_analysis",
        fn=_tool_get_js_chunk_detail,
        schema={
            "type": "function",
            "function": {
                "name": "get_js_chunk_detail",
                "description": (
                    "Ritorna il codice sorgente completo di UN chunk (dato il suo indice, "
                    "visto in parse_js_library o search_js_library), con i segnali euristici "
                    "già individuati su quel chunk."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_id": {"type": "string"},
                        "chunk_index": {"type": "integer"},
                    },
                    "required": ["file_id", "chunk_index"],
                },
            },
        },
    ),
    ToolSpec(
        name="search_js_library",
        category="js_analysis",
        fn=_tool_search_js_library,
        schema={
            "type": "function",
            "function": {
                "name": "search_js_library",
                "description": (
                    "Cerca una stringa letterale o una regex in TUTTO il sorgente già "
                    "chunkato (parse_js_library deve essere già stato chiamato) e ritorna, "
                    "per ogni match, chunk_index/riga/snippet di contesto. Usalo per saltare "
                    "dritto ai punti rilevanti (es. nome di un endpoint, 'apiKey', "
                    "'eval(', un dominio specifico) invece di leggere linearmente centinaia "
                    "di chunk."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_id": {"type": "string"},
                        "pattern": {"type": "string"},
                        "regex": {"type": "boolean", "default": False},
                        "max_matches": {"type": "integer", "default": 50},
                    },
                    "required": ["file_id", "pattern"],
                },
            },
        },
    ),
    ToolSpec(
        name="send_crafted_request",
        category="offensive",
        fn=offensive.send_crafted_request,
        schema={
            "type": "function",
            "function": {
                "name": "send_crafted_request",
                "description": (
                    "Invia UNA richiesta HTTP esattamente come specificata (nessun "
                    "payload generato automaticamente: il payload deve essere già "
                    "presente in url/headers/body). Usalo per testare un singolo "
                    "vettore noto con precisione. Richiede approvazione utente, che "
                    "vedrà la richiesta esatta prima dell'invio."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "method": {"type": "string"},
                        "url": {"type": "string"},
                        "headers": {"type": "object"},
                        "body": {"type": "string"},
                    },
                    "required": ["method", "url"],
                },
            },
        },
    ),
    ToolSpec(
        name="diff_requests",
        category="offensive",
        fn=offensive.diff_requests,
        schema={
            "type": "function",
            "function": {
                "name": "diff_requests",
                "description": (
                    "Invia una richiesta baseline e una variante (stesso schema di "
                    "send_crafted_request per entrambe) e ritorna il diff delle "
                    "risposte, inclusi segnali semantici deterministici (status "
                    "class, campi JSON presenti/assenti, header di autorizzazione "
                    "cambiati) e un flag `anomalia_sospetta` quando il pattern è "
                    "tipico di IDOR/broken access control (identità diversa tra le "
                    "due richieste + stato di accesso che passa da negato a "
                    "consentito). Utile per confermare IDOR/boolean-based/auth "
                    "bypass. Richiede approvazione utente."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "baseline": {
                            "type": "object",
                            "properties": {
                                "method": {"type": "string"},
                                "url": {"type": "string"},
                                "headers": {"type": "object"},
                                "body": {"type": "string"},
                            },
                            "required": ["method", "url"],
                        },
                        "variant": {
                            "type": "object",
                            "properties": {
                                "method": {"type": "string"},
                                "url": {"type": "string"},
                                "headers": {"type": "object"},
                                "body": {"type": "string"},
                            },
                            "required": ["method", "url"],
                        },
                    },
                    "required": ["baseline", "variant"],
                },
            },
        },
    ),
    ToolSpec(
        name="test_access_control_matrix",
        category="offensive",
        fn=offensive.test_access_control_matrix,
        schema={
            "type": "function",
            "function": {
                "name": "test_access_control_matrix",
                "description": (
                    "Test sistematico di Broken Access Control / IDOR: prova TUTTE le "
                    "combinazioni identità x risorsa su un endpoint parametrico, usando "
                    "sessioni/credenziali diverse, e segnala le celle anomale (un'identità "
                    "non proprietaria che ottiene accesso, o il proprietario a cui viene "
                    "negato). Usalo quando hai già più sessioni autenticate (es. due utenti "
                    "normali + un admin) e vuoi verificare se un endpoint rispetta "
                    "l'ownership delle risorse, invece di testare le coppie una per una con "
                    "send_crafted_request. Richiede approvazione utente, che vede l'intera "
                    "matrice di richieste prima dell'invio."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "url_template": {
                            "type": "string",
                            "description": "URL con {resource} come placeholder, es. 'https://target/api/orders/{resource}'",
                        },
                        "method": {"type": "string", "default": "GET"},
                        "body_template": {
                            "type": "string",
                            "description": "Body opzionale, stesso placeholder {resource} supportato",
                        },
                        "identities": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "name": {"type": "string"},
                                    "headers": {"type": "object"},
                                    "cookies": {"type": "object"},
                                },
                                "required": ["name"],
                            },
                        },
                        "resources": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "name": {"type": "string"},
                                    "value": {"type": "string"},
                                    "owner": {"type": "string"},
                                },
                                "required": ["name", "value", "owner"],
                            },
                        },
                        "extra_headers": {"type": "object"},
                        "success_status_codes": {
                            "type": "array",
                            "items": {"type": "integer"},
                            "description": "default 200-299",
                        },
                        "max_requests": {"type": "integer", "default": 200},
                    },
                    "required": ["url_template", "identities", "resources"],
                },
            },
        },
    ),
    ToolSpec(
        name="test_access_control_cells",
        category="offensive",
        fn=offensive.test_access_control_cells,
        schema={
            "type": "function",
            "function": {
                "name": "test_access_control_cells",
                "description": (
                    "Esecuzione 1:1, deterministica, di una lista ESPLICITA di celle "
                    "identità x endpoint (nessun prodotto cartesiano implicito, a "
                    "differenza di test_access_control_matrix): il numero di richieste "
                    "inviate è esattamente il numero di celle fornite. Pensato per "
                    "eseguire una matrice ruoli/sessioni x endpoint scoperti già "
                    "proposta con propose_access_matrix e filtrata dall'operatore "
                    "(deselezione di singole celle in UI): non chiamarlo direttamente "
                    "con celle scritte a mano, usa propose_access_matrix per quello, "
                    "che gestisce la revisione umana prima dell'esecuzione. Richiede "
                    "comunque approvazione utente come ogni tool offensive."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "cells": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "id": {"type": "string"},
                                    "identity": {
                                        "type": "object",
                                        "properties": {
                                            "name": {"type": "string"},
                                            "headers": {"type": "object"},
                                            "cookies": {"type": "object"},
                                        },
                                        "required": ["name"],
                                    },
                                    "url": {"type": "string", "description": "endpoint esplicito (tipico: da sitemap)"},
                                    "resource": {
                                        "type": "object",
                                        "description": "alternativa a 'url': richiede url_template",
                                        "properties": {
                                            "name": {"type": "string"},
                                            "value": {"type": "string"},
                                            "owner": {"type": "string"},
                                        },
                                    },
                                    "method": {"type": "string"},
                                    "body": {"type": "string"},
                                    "expected_access": {"type": "boolean"},
                                },
                                "required": ["identity"],
                            },
                        },
                        "url_template": {"type": "string", "description": "opzionale, solo per celle con 'resource' invece di 'url'"},
                        "method": {"type": "string", "default": "GET"},
                        "body_template": {"type": "string"},
                        "extra_headers": {"type": "object"},
                        "success_status_codes": {"type": "array", "items": {"type": "integer"}},
                        "max_requests": {"type": "integer", "default": 500},
                    },
                    "required": ["cells"],
                },
            },
        },
    ),
    ToolSpec(
        name="run_browser_interaction",
        category="offensive",
        fn=browser_tool.run_browser_interaction,
        schema={
            "type": "function",
            "function": {
                "name": "run_browser_interaction",
                "description": (
                    "Apre un browser headless sandboxato su un URL in scope ed "
                    "esegue una sequenza DICHIARATA di azioni (navigate/click/fill/"
                    "wait_for_selector/submit) - nessuna azione libera o JS "
                    "arbitrario: ogni passo è uno di questi cinque tipi, con "
                    "selettori che devi aver già osservato in un CapabilityNode o "
                    "in un dump/chunk analizzato in questa conversazione, mai "
                    "inventati. Usalo quando la verifica richiede un browser REALE "
                    "(XSS che deve eseguire in un contesto DOM vero, un form che "
                    "invia via JS invece di un submit HTML semplice, un redirect "
                    "lato client, un postMessage) - per una singola richiesta HTTP "
                    "pura usa send_crafted_request, molto più leggero. Cattura e "
                    "ritorna gli eventi osservati durante l'esecuzione (console "
                    "error/warning, errori di pagina, dialog intercettati e "
                    "scartati, richieste di rete scatenate, mutazioni DOM) più i "
                    "path degli screenshot presi (iniziale, dopo ogni azione, e "
                    "periodici). Ogni navigazione (inclusi redirect e click che "
                    "cambiano pagina) viene riverificata contro lo scope: se esce "
                    "dallo scope l'esecuzione si interrompe subito. Richiede "
                    "approvazione utente, che vede l'URL e l'intera sequenza di "
                    "azioni prima dell'esecuzione."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "URL iniziale da cui parte la sessione browser.",
                        },
                        "actions": {
                            "type": "array",
                            "description": (
                                "Sequenza ordinata di azioni, eseguite una alla "
                                "volta. Lista vuota = solo navigazione+osservazione "
                                "della pagina iniziale, nessuna interazione."
                            ),
                            "items": {
                                "type": "object",
                                "properties": {
                                    "action": {
                                        "type": "string",
                                        "enum": ["navigate", "click", "fill", "wait_for_selector", "submit"],
                                    },
                                    "selector": {
                                        "type": "string",
                                        "description": (
                                            "Richiesto per click/fill/wait_for_selector/submit. "
                                            "Deve essere un selettore già osservato realmente "
                                            "(CapabilityNode.params, o un frammento HTML/JS "
                                            "ispezionato in questa conversazione), mai indovinato."
                                        ),
                                    },
                                    "value": {
                                        "type": "string",
                                        "description": "Richiesto per 'fill': il valore da inserire nel campo.",
                                    },
                                    "url": {
                                        "type": "string",
                                        "description": "Richiesto per 'navigate': l'URL di destinazione.",
                                    },
                                    "timeout_seconds": {
                                        "type": "number",
                                        "description": f"Default 10, max {settings.browser_tool_action_timeout_seconds}.",
                                    },
                                },
                                "required": ["action"],
                            },
                        },
                    },
                    "required": ["url"],
                },
            },
        },
    ),
]

TOOLS_BY_NAME: dict[str, ToolSpec] = {t.name: t for t in TOOLS}

GATED_TOOL_NAMES: tuple[str, ...] = tuple(
    t.name for t in TOOLS if t.category in ("recon", "offensive")
)


def _get_spec(tool_name: str):
    spec = TOOLS_BY_NAME.get(tool_name)
    if spec is not None:
        return spec
    try:
        mcp = _mcp()
        if mcp.is_mcp_tool(tool_name):
            from types import SimpleNamespace
            tool = next((t for t in mcp.mcp_tools() if t["name"] == tool_name), None)
            if tool is None:
                return None
            schema = {
                "type": "function",
                "function": {
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "parameters": tool.get("input_schema", {}) or {"type": "object", "properties": {}},
                },
            }
            def _fn(**kwargs):
                return mcp.mcp_dispatch(tool_name, kwargs)
            return SimpleNamespace(name=tool_name, category=tool.get("category", "recon"),
                                  schema=schema, fn=_fn)
    except Exception:  # noqa: BLE001
        return None
    return None


def openai_tool_schemas(categories: set[str] | None = None) -> list[dict]:
    result = [t.schema for t in TOOLS if (categories is None or t.category in categories)]
    try:
        mcp = _mcp()
        result = result + mcp.mcp_openai_schemas(categories)
    except Exception:  # noqa: BLE001
        pass
    return result
