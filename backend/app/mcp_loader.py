"""Loader per tool MCP dichiarativi (file Python in /mcp).

Hackfred usa MCP solo-Python: ogni file ``*.py`` in ``/mcp`` è un modulo che
espone:

    name = "default"            # opzionale
    description = "..."         # opzionale
    version = 1                 # opzionale
    TOOLS = [                   # lista di tool
        {
            "name": "run_xxx",
            "description": "...",
            "category": "recon",
            "handler": {"type": "python", "module": "mcp.default",
                        "function": "run_xxx"},
            # oppure {"type": "binary", "binary": "xxx", "args": [...]},
            "input_schema": { ... },   # JSON Schema
        },
        ...
    ]

I tool vengono esposti all'agente come tool OpenAI normali, integrati in
registry.openai_tool_schemas() e dispatch_tool_call().
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Optional

from .config import settings
from .mcp_client import create_client, MCPClientError

logger_name = "hackfred.mcp"
import logging

logger = logging.getLogger(logger_name)

_current: dict[str, Any] = {"name": None, "path": None, "tools": []}
_lock = threading.RLock()


def _mcp_dir() -> Path:
    d = os.getenv("MCP_DIR", "").strip()
    if d:
        return Path(d).expanduser().resolve()
    return (Path(__file__).resolve().parent.parent.parent / "mcp").resolve()


def list_mcp_files() -> list[str]:
    d = _mcp_dir()
    if not d.is_dir():
        return []
    out = []
    for p in d.iterdir():
        if p.suffix in (".py", ".json") and p.name != "__init__.py":
            out.append(p.name)
    return sorted(out)


def _extract_hosts(args: dict) -> list[str]:
    from urllib.parse import urlparse

    keys = ("target", "url", "domain", "targets", "host", "name", "domains",
            "input_target", "list_file")
    raw: list[Any] = []
    for k in keys:
        v = (args or {}).get(k)
        if v is None:
            continue
        # "name" è target-like solo se assomiglia a un host (dominio/IP);
        # evita falsi blocchi per etichette/identificativi generici.
        if k == "name" and isinstance(v, str) and "." not in v.strip():
            continue
        if isinstance(v, (list, tuple)):
            raw.extend(v)
        else:
            raw.append(v)
    hosts = []
    for r in raw:
        if not isinstance(r, str):
            continue
        r = r.strip()
        if not r:
            continue
        if "://" in r:
            h = urlparse(r).hostname
        else:
            h = r.split("/", 1)[0].split(":", 1)[0]
        if h and h not in hosts:
            hosts.append(h.lower().rstrip("."))
    return hosts


def _to_openai_schema(tool: dict) -> dict:
    name = tool["name"]
    desc = tool.get("description", "")
    params = tool.get("input_schema", {}) or {}
    if "type" not in params:
        params = {"type": "object", "properties": params.get("properties", {}), "required": params.get("required", [])}
    return {
        "type": "function",
        "function": {"name": name, "description": desc, "parameters": params},
    }


def _render_args(template: Any, args: dict, ctx: dict) -> Any:
    if isinstance(template, str):
        import re

        def repl(m):
            key = m.group(1).strip()
            val = ctx.get(key, (args or {}).get(key))
            if val is None:
                return ""
            if isinstance(val, (list, tuple)):
                return ",".join(str(x) for x in val)
            return str(val)
        return re.sub(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", repl, template)
    if isinstance(template, dict):
        return {k: _render_args(v, args, ctx) for k, v in template.items()}
    if isinstance(template, list):
        return [_render_args(v, args, ctx) for v in template]
    return template


def _call_python(handler: dict, args: dict) -> Any:
    repo_root = str(Path(__file__).resolve().parent.parent.parent)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    module = importlib.import_module(handler["module"])
    fn = getattr(module, handler["function"])
    return fn(**(args or {}))


def _call_binary(handler: dict, args: dict) -> dict:
    binary = handler["binary"]
    ctx = dict(args or {})
    ctx.setdefault("default_user_agent", getattr(settings, "default_user_agent", ""))
    identity_cookie = ""
    try:
        from .store import store as _store
        hosts = _extract_hosts(args or {})
        if hosts:
            ident = _store.resolve_identity_for_target(hosts[0])
            if ident:
                cookies = ident.get("cookies") or {}
                identity_cookie = "; ".join(f"{k}={v}" for k, v in cookies.items())
    except Exception:  # noqa: BLE001
        identity_cookie = ""
    ctx["identity_cookie"] = identity_cookie

    cmd = [_render_args(c, args or {}, ctx) for c in (handler.get("args", []) or [])]
    cmd = [c for c in cmd if c != ""]
    header_flag = handler.get("header_flag", "-H")
    if handler.get("inject_user_agent", False) and ctx.get("default_user_agent"):
        cmd = cmd + [header_flag, f"User-Agent: {ctx['default_user_agent']}"]
    if handler.get("inject_identity_cookie", False) and identity_cookie:
        cmd = cmd + [header_flag, f"Cookie: {identity_cookie}"]
    cmd = [binary] + cmd

    timeout = handler.get("timeout", 300)
    out_dir = Path(__file__).resolve().parent / "outputs"
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return {"ok": False, "error": f"binario '{binary}' non trovato nel PATH"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"timeout ({timeout}s)"}
    result = {"ok": proc.returncode == 0, "returncode": proc.returncode,
              "stdout": proc.stdout[:20000], "stderr": proc.stderr[:5000],
              "cmd": " ".join(cmd)}
    for p in handler.get("output_files", []) or []:
        rp = _render_args(p, args or {}, ctx)
        if not rp:
            continue
        pp = Path(rp)
        if not pp.is_absolute():
            pp = out_dir / pp
        if pp.is_file():
            try:
                result.setdefault("output_files", {})[str(pp)] = pp.read_text(errors="replace")[:20000]
            except Exception:  # noqa: BLE001
                pass
        elif pp.is_dir():
            files = sorted(f for f in pp.rglob("*") if f.is_file())[:20]
            contents = {}
            for f in files:
                try:
                    contents[str(f)] = f.read_text(errors="replace")[:20000]
                except Exception:  # noqa: BLE001
                    contents[str(f)] = "<errore lettura>"
            if contents:
                result.setdefault("output_files", {})[str(pp)] = contents
    return result


def _call_tool(tool: dict, args: dict) -> Any:
    handler = tool.get("handler", {})
    htype = handler.get("type", "python")
    if htype == "python":
        return _call_python(handler, args)
    if htype == "binary":
        return _call_binary(handler, args)
    raise ValueError(f"handler type non supportato: {htype!r}")


def load_mcp(path) -> dict:
    global _current
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"MCP file non trovato: {p}")

    if p.suffix == ".py":
        return _load_python_mcp(p)
    if p.suffix == ".json":
        return _load_json_mcp(p)
    raise ValueError(f"formato MCP non supportato: {p.suffix} (usa .py o .json)")


def _load_python_mcp(p: Path) -> dict:
    global _current
    repo_root = str(Path(__file__).resolve().parent.parent.parent)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    mod_name = f"_mcp_{p.stem}"
    spec = importlib.util.spec_from_file_location(mod_name, p)
    if spec is None or spec.loader is None:
        raise ImportError(f"impossibile caricare {p}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)

    name = getattr(mod, "name", p.stem)
    tools_raw = getattr(mod, "TOOLS", None)
    if tools_raw is None and hasattr(mod, "get_tools"):
        tools_raw = mod.get_tools()
    tools_raw = tools_raw or []
    tools = []
    for t in tools_raw:
        if not isinstance(t, dict) or "name" not in t:
            logger.warning("mcp: tool malformato saltato: %r", t)
            continue
        tools.append({
            "name": t["name"],
            "description": t.get("description", ""),
            "category": t.get("category", "recon"),
            "handler": t.get("handler", {"type": "python"}),
            "input_schema": t.get("input_schema", t.get("schema", {})),
            "_server": name,
        })
    with _lock:
        # chiudi client precedente se presente
        old = _current.get("client")
        if old is not None:
            try:
                old.close()
            except Exception:  # noqa: BLE001
                pass
        _current = {"name": name, "path": str(p), "tools": tools, "client": None}
    logger.info("mcp: caricato '%s' (python) con %d tool da %s", name, len(tools), p)
    return {"name": name, "path": str(p), "tools": len(tools)}


def _load_json_mcp(p: Path) -> dict:
    global _current
    raw = json.loads(p.read_text(encoding="utf-8"))
    name = raw.get("name") or p.stem

    # costruisci e valida il nuovo client PRIMA di chiudere il precedente
    client = create_client(raw)
    client.initialize()
    remote_tools = client.list_tools()
    tools = []
    for t in remote_tools:
        tname = t.get("name")
        if not tname:
            continue
        schema = t.get("inputSchema") or t.get("input_schema") or {}
        tools.append({
            "name": tname,
            "description": t.get("description", ""),
            "category": raw.get("category", "recon"),
            "handler": {"type": "mcp"},
            "input_schema": schema,
            "_server": name,
        })

    with _lock:
        old_client = _current.get("client")
        _current = {"name": name, "path": str(p), "tools": tools, "client": client}
    if old_client is not None and old_client is not client:
        try:
            old_client.close()
        except Exception:  # noqa: BLE001
            pass
    logger.info("mcp: caricato '%s' (json/%s) con %d tool da %s", name, raw.get("transport", "auto"), len(tools), p)
    return {"name": name, "path": str(p), "tools": len(tools)}


def unload_mcp() -> None:
    with _lock:
        old = _current.get("client")
        _current["name"] = None
        _current["path"] = None
        _current["tools"] = []
        _current["client"] = None
    if old is not None:
        try:
            old.close()
        except Exception:  # noqa: BLE001
            pass


def current_mcp() -> dict:
    with _lock:
        return {"name": _current["name"], "path": _current["path"], "tools": list(_current["tools"])}


def mcp_tool_names() -> set[str]:
    with _lock:
        return {t["name"] for t in _current["tools"]}


def mcp_tools() -> list[dict]:
    with _lock:
        return [dict(t) for t in _current["tools"]]


def is_mcp_tool(name: str) -> bool:
    return name in mcp_tool_names()


def mcp_dispatch(name: str, args: dict) -> Any:
    with _lock:
        tool = next((t for t in _current["tools"] if t["name"] == name), None)
        client = _current.get("client")
    if tool is None:
        return None
    handler = tool.get("handler", {})
    htype = handler.get("type", "python")
    if htype == "mcp":
        if client is None:
            raise RuntimeError("client MCP non disponibile")
        res = client.call_tool(name, args or {})
        # estrai testo dal risultato
        content = res.get("content", []) if isinstance(res, dict) else []
        texts = []
        for c in content:
            if isinstance(c, dict) and c.get("type") == "text":
                texts.append(c.get("text", ""))
            elif isinstance(c, str):
                texts.append(c)
        if texts:
            return {"ok": not res.get("isError", False), "content": "\n".join(texts), "raw": res}
        return res
    return _call_tool(tool, args)


def mcp_tool_category(name: str) -> str:
    with _lock:
        tool = next((t for t in _current["tools"] if t["name"] == name), None)
    return tool["category"] if tool else "recon"


def mcp_openai_schemas(categories: set[str] | None = None) -> list[dict]:
    out = []
    for t in mcp_tools():
        cat = t.get("category", "recon")
        if categories is not None and cat not in categories:
            continue
        out.append(_to_openai_schema(t))
    return out


def mcp_extract_hosts(name: str, args: dict) -> list[str]:
    return _extract_hosts(args or {})


def autoload_default() -> None:
    d = _mcp_dir()
    if not d.is_dir():
        return
    for cand in ("default.py",):
        p = d / cand
        if p.is_file():
            try:
                load_mcp(p)
                return
            except Exception as exc:  # noqa: BLE001
                logger.exception("mcp: autoload fallita su %s: %s", p, exc)
    files = list_mcp_files()
    if files:
        try:
            load_mcp(d / files[0])
        except Exception as exc:  # noqa: BLE001
            logger.exception("mcp: autoload fallita: %s", exc)