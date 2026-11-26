"""Client MCP minimale (JSON-RPC 2.0) per server standard.

Supporta trasporti stdio e HTTP (streamable HTTP). Non dipende dall'SDK
ufficiale (incompatibile con starlette 0.38 / fastapi 0.115 su Python 3.14).

Usato da mcp_loader per caricare file *.json in /mcp.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
from typing import Any, Optional

import httpx


class MCPClientError(Exception):
    pass


class StdioMCPClient:
    def __init__(self, command: str, args: list[str] | None = None, env: dict | None = None):
        full_env = dict(os.environ)
        if env:
            full_env.update(env)
        self.proc = subprocess.Popen(
            [command] + (args or []),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=full_env,
        )
        self._id = 0
        self._lock = threading.Lock()

    def _request(self, method: str, params: Any = None) -> dict:
        with self._lock:
            self._id += 1
            rid = self._id
            req = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
            try:
                self.proc.stdin.write(json.dumps(req) + "\n")
                self.proc.stdin.flush()
            except (BrokenPipeError, OSError) as exc:
                raise MCPClientError(f"scrittura fallita: {exc}")
            # leggi fino a una risposta con id corrispondente
            while True:
                try:
                    line = self.proc.stdout.readline()
                except Exception as exc:  # noqa: BLE001
                    raise MCPClientError(f"lettura fallita: {exc}")
                if not line:
                    # processo terminato
                    err = ""
                    try:
                        err = self.proc.stderr.read(4096) or ""
                    except Exception:  # noqa: BLE001
                        pass
                    raise MCPClientError(f"server chiuso (stderr: {err[:500]})")
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    # log del server, ignora
                    continue
                if msg.get("id") == rid:
                    if "error" in msg:
                        err = msg["error"]
                        raise MCPClientError(err.get("message", str(err)) if isinstance(err, dict) else str(err))
                    return msg.get("result", {})
                # notifica o risposta per altro id: ignora

    def initialize(self) -> dict:
        res = self._request("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "hackfred", "version": "1.0"},
        })
        # notifica initialized (senza risposta)
        try:
            notif = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
            self.proc.stdin.write(json.dumps(notif) + "\n")
            self.proc.stdin.flush()
        except Exception:  # noqa: BLE001
            pass
        return res

    def list_tools(self) -> list[dict]:
        res = self._request("tools/list", {})
        return res.get("tools", [])

    def call_tool(self, name: str, arguments: dict | None = None) -> Any:
        res = self._request("tools/call", {"name": name, "arguments": arguments or {}})
        return res

    def close(self) -> None:
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            try:
                self.proc.kill()
            except Exception:  # noqa: BLE001
                pass


class HttpMCPClient:
    """Streamable HTTP (POST JSON-RPC). Fallback per server HTTP."""

    def __init__(self, url: str, headers: dict | None = None):
        self.url = url
        self.headers = headers or {}
        self._id = 0
        self._session_id: Optional[str] = None
        self._client = httpx.Client(timeout=60.0)

    def _request(self, method: str, params: Any = None) -> dict:
        self._id += 1
        rid = self._id
        req = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
        h = dict(self.headers)
        if self._session_id:
            h["Mcp-Session-Id"] = self._session_id
        h.setdefault("Content-Type", "application/json")
        h.setdefault("Accept", "application/json, text/event-stream")
        resp = self._client.post(self.url, json=req, headers=h)
        if resp.status_code not in (200, 202):
            raise MCPClientError(f"HTTP {resp.status_code}: {resp.text[:500]}")
        if "Mcp-Session-Id" in resp.headers:
            self._session_id = resp.headers["Mcp-Session-Id"]
        # parse body: JSON o SSE
        ct = resp.headers.get("content-type", "")
        if "text/event-stream" in ct:
            return self._parse_sse(resp.text, rid)
        try:
            msg = resp.json()
        except Exception:  # noqa: BLE001
            raise MCPClientError(f"risposta non JSON: {resp.text[:500]}")
        if isinstance(msg, list):
            msg = next((m for m in msg if m.get("id") == rid), msg[0] if msg else {})
        if "error" in msg:
            err = msg["error"]
            raise MCPClientError(err.get("message", str(err)) if isinstance(err, dict) else str(err))
        return msg.get("result", {})

    def _parse_sse(self, text: str, rid: int) -> dict:
        # cerca l'evento 'message' con il response
        for block in text.split("\n\n"):
            data_lines = [ln[5:] for ln in block.splitlines() if ln.startswith("data:")]
            if not data_lines:
                continue
            data = "\n".join(data_lines)
            try:
                msg = json.loads(data)
            except json.JSONDecodeError:
                continue
            if msg.get("id") == rid:
                if "error" in msg:
                    err = msg["error"]
                    raise MCPClientError(err.get("message", str(err)) if isinstance(err, dict) else str(err))
                return msg.get("result", {})
        raise MCPClientError("nessuna risposta JSON-RPC nello stream SSE")

    def initialize(self) -> dict:
        res = self._request("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "hackfred", "version": "1.0"},
        })
        try:
            self._request("notifications/initialized", {})
        except Exception:  # noqa: BLE001
            pass
        return res

    def list_tools(self) -> list[dict]:
        res = self._request("tools/list", {})
        return res.get("tools", [])

    def call_tool(self, name: str, arguments: dict | None = None) -> Any:
        return self._request("tools/call", {"name": name, "arguments": arguments or {}})

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:  # noqa: BLE001
            pass


class SSEMCPClient:
    """Legacy SSE transport: GET /sse per ottenere l'endpoint, poi POST."""

    def __init__(self, url: str, headers: dict | None = None):
        self.url = url.rstrip("/")
        self.headers = headers or {}
        self._id = 0
        self._client = httpx.Client(timeout=60.0)
        self._message_url: Optional[str] = None
        self._connect()

    def _connect(self) -> None:
        # GET /sse, leggi finché non arriva l'endpoint
        with self._client.stream("GET", self.url + "/sse", headers=self.headers) as resp:
            resp.raise_for_status()
            for line in resp.iter_lines():
                if line.startswith("event: endpoint"):
                    continue
                if line.startswith("data:"):
                    ep = line[5:].strip()
                    if ep:
                        self._message_url = ep if ep.startswith("http") else self.url + ep
                        break
        if not self._message_url:
            # prova /sse direttamente
            self._message_url = self.url

    def _request(self, method: str, params: Any = None) -> dict:
        self._id += 1
        rid = self._id
        req = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
        # invia via POST all'endpoint messaggi; la risposta arriva via SSE o JSON
        h = dict(self.headers)
        h.setdefault("Content-Type", "application/json")
        resp = self._client.post(self._message_url, json=req, headers=h)
        if resp.status_code not in (200, 202):
            raise MCPClientError(f"HTTP {resp.status_code}: {resp.text[:500]}")
        if resp.text.strip():
            try:
                msg = resp.json()
                if "error" in msg:
                    err = msg["error"]
                    raise MCPClientError(err.get("message", str(err)) if isinstance(err, dict) else str(err))
                return msg.get("result", {})
            except json.JSONDecodeError:
                pass
        # fallback: nessun body, non supportato
        raise MCPClientError("risposta vuota dal server SSE")

    def initialize(self) -> dict:
        res = self._request("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "hackfred", "version": "1.0"},
        })
        try:
            self._request("notifications/initialized", {})
        except Exception:  # noqa: BLE001
            pass
        return res

    def list_tools(self) -> list[dict]:
        res = self._request("tools/list", {})
        return res.get("tools", [])

    def call_tool(self, name: str, arguments: dict | None = None) -> Any:
        return self._request("tools/call", {"name": name, "arguments": arguments or {}})

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:  # noqa: BLE001
            pass


def create_client(config: dict):
    transport = (config.get("transport") or "").lower()
    if transport == "stdio":
        return StdioMCPClient(config["command"], config.get("args", []), config.get("env"))
    if transport in ("sse",):
        return SSEMCPClient(config["url"], config.get("headers"))
    if transport in ("http", "streamable-http", "streamable_http"):
        return HttpMCPClient(config["url"], config.get("headers"))
    # auto-detect: if command present → stdio, else url
    if config.get("command"):
        return StdioMCPClient(config["command"], config.get("args", []), config.get("env"))
    if config.get("url"):
        # try streamable HTTP first
        return HttpMCPClient(config["url"], config.get("headers"))
    raise MCPClientError("config MCP non valida: servono 'command' (stdio) o 'url' (http/sse)")