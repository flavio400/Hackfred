"""Pipeline personalizzate per Hackfred.

Una pipeline è una sequenza dichiarativa di step (tool, script, agent, condizioni,
loop, asserzioni, trasformazioni, notifiche, sotto-pipeline) che l'utente può
creare a mano o via TUI. Le pipeline possono essere associate a una hunt
(trigger ``hunt_start`` → bootstrap deterministico) oppure eseguite on-demand.

Modello di fiducia: le pipeline sono scritte dall'operatore, non dal modello.
Per questo gli step ``tool`` eseguono *inline* (senza passare dalla coda delle
Operation) e senza i gate pensati per il loop LLM; resta però attivo lo scope
enforcement. ``script``/``http`` sono parimenti privilegiati: l'operatore può
eseguire qualunque comando/URL. Non usare pipeline non fidate.

Schema completo in docs/PIPELINES.md.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shlex
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .config import settings
from .events import emit_event
from .store import store

logger = logging.getLogger("hackfred.pipelines")

_MISSING = object()
_LOOP_MISSING = object()

# ---------------------------------------------------------------------------
# Step types
# ---------------------------------------------------------------------------

STEP_TYPES = {
    "tool", "script", "agent", "condition", "loop", "parallel",
    "subpipeline", "assert", "notify", "transform", "wait", "http",
    "approval",
}

GATES = {"auto", "approval", "dry_run"}
ON_FAILURE = {"stop", "continue", "retry", "skip"}
TRIGGERS = {"hunt_start", "on_demand", "manual"}

_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_. -]{0,127}$")


class StepFailure(Exception):
    """Errore uniforme di uno step.

    Tutti i tipi di step usano questa eccezione, così ``on_failure`` e
    ``retries`` funzionano allo stesso modo per tool, script, http, assert…
    """

    def __init__(
        self,
        message: str,
        *,
        details: Optional[dict] = None,
        skip: bool = False,
    ):
        super().__init__(message)
        self.message = message
        self.details = details or {}
        self.skip = skip


class ConditionError(ValueError):
    """Espressione di condizione non valida."""


class PipelineBusyError(RuntimeError):
    """Troppe pipeline in esecuzione contemporaneamente."""


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


class PipelineStepCondition(BaseModel):
    """Condizione di esecuzione di uno step."""

    model_config = ConfigDict(populate_by_name=True)

    when: Optional[str] = None  # esegui solo se vera
    skip_if: Optional[str] = None  # salta se vera
    depends_on: list[str] = Field(default_factory=list)


class PipelineStep(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    type: str = "tool"
    description: str = ""

    # --- tool ---
    tool_name: Optional[str] = None
    args: dict[str, Any] = Field(default_factory=dict)

    # --- script ---
    script: Optional[str] = None
    command: Optional[str] = None
    script_args: list[str] = Field(default_factory=list)
    working_dir: Optional[str] = None

    # --- agent (LLM) ---
    prompt: Optional[str] = None
    agent_role: str = "hunt"

    # --- condition (if/then/else) ---
    if_expr: Optional[str] = Field(default=None, alias="if")
    then_steps: list["PipelineStep"] = Field(default_factory=list, alias="then")
    else_steps: list["PipelineStep"] = Field(default_factory=list, alias="else")

    # --- loop ---
    over: Optional[str] = None  # espressione che produce una lista
    as_var: str = Field(default="item", alias="as")
    max_iterations: int = 100
    loop_steps: list["PipelineStep"] = Field(default_factory=list, alias="steps")
    collect: Optional[str] = None  # variabile in cui accumulare i risultati
    collect_value: Optional[str] = None  # template/path del valore da accumulare
    break_if: Optional[str] = None  # interrompe il loop se vera

    # --- parallel ---
    parallel_steps: list["PipelineStep"] = Field(default_factory=list, alias="parallel")

    # --- subpipeline ---
    pipeline_name: Optional[str] = None
    # Target esplicito per la sotto-pipeline (template). Se assente eredita
    # ``ctx.target``; dentro un loop si usa ad es. ``target: "{loop.item}"``.
    target: Optional[str] = None

    # --- assert ---
    condition: Optional[str] = None  # per assert
    message: Optional[str] = None

    # --- notify ---
    notify_message: Optional[str] = None

    # --- transform ---
    set_var: Optional[str] = None  # nome variabile da impostare
    value: Optional[Any] = None  # valore (può essere template)

    # --- wait ---
    seconds: float = 0.0

    # --- http ---
    http_method: str = "GET"
    http_url: Optional[str] = None
    http_headers: dict[str, str] = Field(default_factory=dict)
    http_body: Optional[str] = None

    # --- controllo esecuzione ---
    gate: str = "auto"
    on_failure: str = "stop"
    retries: int = 0
    retry_delay_seconds: float = 1.0
    timeout_seconds: float = 300.0
    rate_limit_seconds: float = 0.0

    # --- estrazione output ---
    extract: dict[str, str] = Field(default_factory=dict)

    # --- condizioni di esecuzione ---
    cond: Optional[PipelineStepCondition] = None

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if not _ID_RE.match(value or ""):
            raise ValueError(
                "id step non valido: usa lettere, numeri, '_' o '-', "
                "iniziando con una lettera/underscore (max 64 caratteri)"
            )
        return value

    @model_validator(mode="after")
    def _validate_type(self) -> "PipelineStep":
        if self.type not in STEP_TYPES:
            raise ValueError(f"tipo di step non valido: {self.type!r}")
        if self.gate not in GATES:
            raise ValueError(f"gate non valido: {self.gate!r}")
        if self.on_failure not in ON_FAILURE:
            raise ValueError(f"on_failure non valido: {self.on_failure!r}")
        if self.retries < 0:
            raise ValueError("retries non può essere negativo")
        if self.timeout_seconds < 0:
            raise ValueError("timeout_seconds non può essere negativo")
        if self.rate_limit_seconds < 0:
            raise ValueError("rate_limit_seconds non può essere negativo")
        if self.max_iterations < 0:
            raise ValueError("max_iterations non può essere negativo")

        required = {
            "tool": ("tool_name", self.tool_name),
            "script": ("script/command", self.script or self.command),
            "agent": ("prompt", self.prompt),
            "condition": ("if", self.if_expr),
            "loop": ("over", self.over),
            "subpipeline": ("pipeline_name", self.pipeline_name),
            "assert": ("condition/if", self.condition or self.if_expr),
            "transform": ("set_var", self.set_var),
            "http": ("http_url", self.http_url),
        }
        if self.type in required:
            label, value = required[self.type]
            if not value:
                raise ValueError(f"step {self.id!r} di tipo {self.type!r} richiede {label}")
        if self.type == "parallel" and not self.parallel_steps:
            raise ValueError(f"step {self.id!r} parallel richiede almeno un ramo")
        if self.type == "loop" and self.as_var and not _ID_RE.match(self.as_var):
            raise ValueError(f"nome variabile loop non valido: {self.as_var!r}")
        if self.type == "transform" and self.set_var and not _ID_RE.match(self.set_var):
            raise ValueError(f"nome variabile transform non valido: {self.set_var!r}")
        if self.type == "loop" and self.collect and not _ID_RE.match(self.collect):
            raise ValueError(f"nome variabile collect non valido: {self.collect!r}")
        return self


class Pipeline(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str
    description: str = ""
    version: int = 1
    trigger: str = "on_demand"
    tags: list[str] = Field(default_factory=list)
    variables: dict[str, Any] = Field(default_factory=dict)
    steps: list[PipelineStep] = Field(default_factory=list)
    on_error: str = "stop"  # stop | continue
    timeout_seconds: float = 3600.0

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        if not _NAME_RE.match(value or ""):
            raise ValueError(
                "nome pipeline non valido: usa lettere, numeri, '.', '_', '-' o "
                "spazi (niente slash, max 128 caratteri)"
            )
        return value

    @model_validator(mode="after")
    def _validate(self) -> "Pipeline":
        if self.trigger not in TRIGGERS:
            raise ValueError(f"trigger non valido: {self.trigger!r}")
        if self.on_error not in ("stop", "continue"):
            raise ValueError(f"on_error non valido: {self.on_error!r}")
        if self.timeout_seconds < 0:
            raise ValueError("timeout_seconds non può essere negativo")

        # id univoci + raccolta dipendenze
        ids: set[str] = set()
        deps: dict[str, list[str]] = {}

        def _collect(steps: list[PipelineStep]) -> None:
            for s in steps:
                if s.id in ids:
                    raise ValueError(f"id step duplicato: {s.id!r}")
                ids.add(s.id)
                deps[s.id] = list(s.cond.depends_on) if s.cond else []
                _collect(s.then_steps)
                _collect(s.else_steps)
                _collect(s.loop_steps)
                _collect(s.parallel_steps)

        _collect(self.steps)

        for sid, wanted in deps.items():
            for dep in wanted:
                if dep not in ids:
                    raise ValueError(
                        f"step {sid!r}: depends_on sconosciuto {dep!r}"
                    )

        # rilevamento cicli (DFS a colori)
        WHITE, GRAY, BLACK = 0, 1, 2
        color = {sid: WHITE for sid in ids}
        stack: list[str] = []

        def _visit(sid: str) -> None:
            color[sid] = GRAY
            stack.append(sid)
            for dep in deps.get(sid, []):
                if color[dep] == GRAY:
                    cycle = " -> ".join(stack[stack.index(dep):] + [dep])
                    raise ValueError(f"dipendenze cicliche tra step: {cycle}")
                if color[dep] == WHITE:
                    _visit(dep)
            stack.pop()
            color[sid] = BLACK

        for sid in ids:
            if color[sid] == WHITE:
                _visit(sid)
        return self


# ---------------------------------------------------------------------------
# Storage (file-based in pipelines/)
# ---------------------------------------------------------------------------


def _pipelines_dir() -> Path:
    d = os.getenv("PIPELINES_DIR", "").strip()
    if d:
        return Path(d).expanduser().resolve()
    # default: <backend>/../pipelines  oppure ./pipelines
    base = Path(__file__).resolve().parent.parent  # backend/
    return base.parent / "pipelines"


def _ensure_dir() -> Path:
    d = _pipelines_dir()
    d.mkdir(parents=True, exist_ok=True)
    return d


def _pipeline_files(d: Path) -> list[Path]:
    seen: set[Path] = set()
    out: list[Path] = []
    for p in sorted(d.glob("*.yaml")) + sorted(d.glob("*.yml")):
        rp = p.resolve()
        if rp not in seen and p.is_file():
            seen.add(rp)
            out.append(p)
    return out


def _safe_filename(name: str) -> str:
    safe = re.sub(r"[^a-zA-Z0-9_.\-]", "_", name).strip("._") or "pipeline"
    return safe[:120]


def _load_pipeline_file(path: Path) -> Pipeline:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError("il file YAML deve contenere una mappa")
    return Pipeline(**raw)


def list_pipelines() -> list[dict]:
    d = _ensure_dir()
    out = []
    for p in _pipeline_files(d):
        try:
            pl = _load_pipeline_file(p)
            out.append({
                "name": pl.name,
                "description": pl.description,
                "version": pl.version,
                "trigger": pl.trigger,
                "tags": pl.tags,
                "steps": len(pl.steps),
                "path": str(p),
            })
        except Exception as exc:  # noqa: BLE001
            out.append({
                "name": p.stem,
                "description": f"ERRORE: {exc}",
                "version": 0,
                "trigger": "unknown",
                "tags": [],
                "steps": 0,
                "path": str(p),
                "error": str(exc),
            })
    return out


def get_pipeline_path(name: str) -> Optional[Path]:
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        return None
    d = _ensure_dir()
    direct = d / f"{name}.yaml"
    if direct.is_file():
        return direct
    direct = d / f"{name}.yml"
    if direct.is_file():
        return direct
    # search by name field (o per filename sanitizzato)
    safe = _safe_filename(name)
    for p in _pipeline_files(d):
        if p.stem == safe:
            return p
        try:
            raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            if isinstance(raw, dict) and raw.get("name") == name:
                return p
        except Exception:  # noqa: BLE001
            continue
    return None


def get_pipeline(name: str) -> Optional[Pipeline]:
    p = get_pipeline_path(name)
    if p is None:
        return None
    return _load_pipeline_file(p)


def save_pipeline(pipeline: Pipeline) -> Path:
    d = _ensure_dir()
    safe = _safe_filename(pipeline.name)
    target = d / f"{safe}.yaml"

    # Unicità del nome: nessun ALTRO file può dichiarare lo stesso nome.
    for p in _pipeline_files(d):
        if p.resolve() == target.resolve():
            continue
        try:
            raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except Exception:  # noqa: BLE001
            continue
        if isinstance(raw, dict) and raw.get("name") == pipeline.name:
            raise ValueError(
                f"esiste già una pipeline con nome {pipeline.name!r} ({p.name}); "
                "usa un nome diverso o modifica quel file"
            )

    text = yaml.safe_dump(
        pipeline.model_dump(by_alias=True),
        sort_keys=False,
        allow_unicode=True,
    )
    tmp = d / f".{safe}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, target)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
    return target


def delete_pipeline(name: str) -> bool:
    p = get_pipeline_path(name)
    if p is None:
        return False
    p.unlink()
    return True


# ---------------------------------------------------------------------------
# Templating / variable resolution
# ---------------------------------------------------------------------------


def _step_output(ctx: "PipelineContext", step_id: str) -> Any:
    return ctx.step_outputs.get(step_id, {})


def _dig(obj: Any, keys: list[str]) -> Any:
    cur = obj
    for key in keys:
        if isinstance(cur, dict):
            if key not in cur:
                return _MISSING
            cur = cur.get(key)
        elif isinstance(cur, (list, tuple)) and key.isdigit():
            idx = int(key)
            if idx >= len(cur):
                return _MISSING
            cur = cur[idx]
        else:
            return _MISSING
    return cur


def _scan_placeholders(template: str) -> list[tuple[int, int, str]]:
    """Trova i placeholder ``{...}`` con parentesi annidate.

    Supporta l'escape ``{{`` / ``}}`` per produrre parentesi letterali.
    Restituisce tuple ``(start, end, inner)``; ``end`` è esclusivo.
    """
    out: list[tuple[int, int, str]] = []
    i = 0
    n = len(template)
    while i < n:
        if template.startswith("{{", i):
            i += 2
            continue
        if template.startswith("}}", i):
            i += 2
            continue
        if template[i] != "{":
            i += 1
            continue
        depth = 0
        j = i
        quote: Optional[str] = None
        while j < n:
            c = template[j]
            if quote is not None:
                if c == "\\":
                    j += 2
                    continue
                if c == quote:
                    quote = None
                j += 1
                continue
            if c in ("'", '"'):
                quote = c
                j += 1
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if depth != 0:
            # parentesi non bilanciata: lascia il testo letterale
            break
        out.append((i, j + 1, template[i + 1:j]))
        i = j + 1
    return out


def _unescape_braces(text: str) -> str:
    return text.replace("{{", "{").replace("}}", "}")


def _render_nested(expr: str, ctx: "PipelineContext") -> str:
    """Sostituisce eventuali placeholder annidati dentro un'espressione."""
    spans = _scan_placeholders(expr)
    if not spans:
        return _unescape_braces(expr)
    pieces: list[str] = []
    cursor = 0
    for start, end, inner in spans:
        pieces.append(_unescape_braces(expr[cursor:start]))
        value = _resolve_one(_render_nested(inner, ctx), ctx, strict=False)
        if value is _MISSING or value is None:
            pieces.append("")
        elif isinstance(value, (dict, list)):
            pieces.append(json.dumps(value, ensure_ascii=False, default=str))
        else:
            pieces.append(str(value))
        cursor = end
    pieces.append(_unescape_braces(expr[cursor:]))
    return "".join(pieces)


def resolve_template(template: Any, ctx: "PipelineContext") -> Any:
    """Risolve placeholder dentro stringhe (ricorsivo su dict/list).

    Forme supportate: ``{target}``, ``{var:x.y}``, ``{step:id.output.x}``,
    ``{env:X}``, ``{loop.item.x}``, ``{loop.index}``, ``{loop.key}``,
    ``{loop.value}`` e placeholder annidati (``{step:{var:id}.output.x}``).
    Un placeholder singolo preserva il tipo; più placeholder producono una
    stringa interpolata.
    """
    if isinstance(template, str):
        stripped = template.strip()
        spans = _scan_placeholders(stripped)
        if (
            len(spans) == 1
            and spans[0][0] == 0
            and spans[0][1] == len(stripped)
        ):
            return _resolve_one(_render_nested(spans[0][2], ctx), ctx)
        if not spans:
            return _unescape_braces(template)

        pieces: list[str] = []
        cursor = 0
        for start, end, inner in spans:
            pieces.append(_unescape_braces(template[cursor:start]))
            value = _resolve_one(_render_nested(inner, ctx), ctx)
            if value is _MISSING or value is None:
                pieces.append("")
            elif isinstance(value, (dict, list)):
                pieces.append(json.dumps(value, ensure_ascii=False, default=str))
            else:
                pieces.append(str(value))
            cursor = end
        pieces.append(_unescape_braces(template[cursor:]))
        return "".join(pieces)
    if isinstance(template, dict):
        return {k: resolve_template(v, ctx) for k, v in template.items()}
    if isinstance(template, list):
        return [resolve_template(v, ctx) for v in template]
    return template


def _resolve_path(obj: Any, path: str) -> Any:
    if not path:
        return obj
    return _dig(obj, path.split("."))


def _resolve_one(expr: str, ctx: "PipelineContext", *, strict: bool = False) -> Any:
    expr = (expr or "").strip()
    if not expr:
        return "" if not strict else _MISSING

    # letterali
    if len(expr) >= 2 and expr[0] == expr[-1] and expr[0] in ("'", '"'):
        return expr[1:-1]
    low = expr.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "none"):
        return None
    try:
        if re.fullmatch(r"-?\d+", expr):
            return int(expr)
        if re.fullmatch(r"-?\d+\.\d+", expr):
            return float(expr)
    except ValueError:
        pass

    if expr in ("target", "target_url"):
        return ctx.target
    if expr == "target_host":
        return ctx.target_host
    if expr == "run_id":
        return ctx.run_id
    if expr == "pipeline":
        return ctx.pipeline.name
    if expr == "hunt_id":
        return ctx.hunt_id
    if expr == "dry_run":
        return ctx.dry_run

    if expr.startswith("var:"):
        value = _resolve_path(ctx.variables, expr[4:].strip())
        return value if (strict or value is not _MISSING) else None
    if expr.startswith("env:"):
        return os.getenv(expr[4:].strip())
    if expr.startswith("step:"):
        rest = expr[5:].strip()
        sid, _, path = rest.partition(".")
        out = ctx.step_outputs.get(sid, {})
        if not path:
            return out
        if path == "status":
            return ctx.step_status.get(sid)
        if path in ("output", "result"):
            return out
        if path.startswith("output."):
            field_path = path[len("output."):]
            val = _resolve_path(out, field_path)
            if val is _MISSING and isinstance(out, dict) and isinstance(out.get("result"), (dict, list)):
                val = _resolve_path(out["result"], field_path)
            return val if (strict or val is not _MISSING) else None
        val = _resolve_path(out, path)
        return val if (strict or val is not _MISSING) else None

    if expr.startswith("loop."):
        rest = expr[5:]
        if rest == "item":
            return ctx.loop_item
        if rest.startswith("item."):
            val = _resolve_path(ctx.loop_item, rest[5:])
            return val if (strict or val is not _MISSING) else None
        if rest == "index":
            return ctx.loop_index
        if rest == "list":
            return ctx.loop_list
        if rest == "key":
            return ctx.loop_key
        if rest == "value":
            return ctx.loop_value
        return _MISSING

    if expr in ctx.variables:
        return ctx.variables[expr]
    head, _, tail = expr.partition(".")
    if head in ctx.variables:
        val = _resolve_path(ctx.variables[head], tail)
        return val if (strict or val is not _MISSING) else None

    return _MISSING if strict else "{" + expr + "}"


def _extract_path(obj: Any, path: str) -> Any:
    keys = path.split(".") if path else []
    if keys and keys[0] == "output":
        keys = keys[1:]
    val = _dig(obj, keys)
    if val is _MISSING and isinstance(obj, dict) and isinstance(obj.get("result"), (dict, list)):
        val = _dig(obj["result"], keys)
    return None if val is _MISSING else val


# ---------------------------------------------------------------------------
# Condition evaluation (tokenizer + parser, nessun eval)
# ---------------------------------------------------------------------------


@dataclass
class _Token:
    kind: str
    value: Any = None


_COMPARISON_OPS = {"==", "!=", ">=", "<=", ">", "<", "="}
_KEYWORDS = {
    "and", "or", "not", "in", "contains", "startswith", "endswith",
    "true", "false", "null", "none",
}


def _tokenize(expr: str) -> list[_Token]:
    tokens: list[_Token] = []
    i = 0
    n = len(expr)
    while i < n:
        c = expr[i]
        if c.isspace():
            i += 1
            continue
        if c == "(":
            tokens.append(_Token("lparen")); i += 1; continue
        if c == ")":
            tokens.append(_Token("rparen")); i += 1; continue
        if c == "[":
            tokens.append(_Token("lbracket")); i += 1; continue
        if c == "]":
            tokens.append(_Token("rbracket")); i += 1; continue
        if c == ",":
            tokens.append(_Token("comma")); i += 1; continue
        if c in ("'", '"'):
            quote = c
            j = i + 1
            buf: list[str] = []
            while j < n:
                ch = expr[j]
                if ch == "\\" and j + 1 < n:
                    nxt = expr[j + 1]
                    buf.append({"n": "\n", "t": "\t", "r": "\r"}.get(nxt, nxt))
                    j += 2
                    continue
                if ch == quote:
                    break
                buf.append(ch)
                j += 1
            if j >= n:
                raise ConditionError("stringa non terminata nella condizione")
            tokens.append(_Token("str", "".join(buf)))
            i = j + 1
            continue
        if c == "{":
            depth = 0
            j = i
            quote: Optional[str] = None
            while j < n:
                ch = expr[j]
                if quote is not None:
                    if ch == "\\":
                        j += 2
                        continue
                    if ch == quote:
                        quote = None
                    j += 1
                    continue
                if ch in ("'", '"'):
                    quote = ch
                    j += 1
                    continue
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if depth != 0:
                raise ConditionError("placeholder non bilanciato nella condizione")
            tokens.append(_Token("ph", expr[i + 1:j]))
            i = j + 1
            continue
        two = expr[i:i + 2]
        if two in ("==", "!=", ">=", "<="):
            tokens.append(_Token("op", two)); i += 2; continue
        if c in "=<>":
            tokens.append(_Token("op", "==" if c == "=" else c)); i += 1; continue
        if c == "!":
            tokens.append(_Token("kw", "not")); i += 1; continue
        # numeri (anche negativi)
        m = re.match(r"-?\d+(?:\.\d+)?", expr[i:])
        if m:
            text = m.group(0)
            tokens.append(_Token("num", float(text) if "." in text else int(text)))
            i += len(text)
            continue
        # identificatori / percorsi puntati
        m = re.match(r"[A-Za-z_][A-Za-z0-9_.\-]*", expr[i:])
        if m:
            word = m.group(0)
            low = word.lower()
            if low in _KEYWORDS:
                tokens.append(_Token("kw", low))
            else:
                tokens.append(_Token("ident", word))
            i += len(word)
            continue
        raise ConditionError(f"carattere inatteso nella condizione: {c!r}")
    tokens.append(_Token("eof"))
    return tokens


def _as_number(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _as_bool(value: Any) -> bool:
    if value is _MISSING or value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        s = value.strip().lower()
        if s in ("true", "1", "yes", "on"):
            return True
        if s in ("false", "0", "no", "off", ""):
            return False
        return True
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, (list, tuple, set, dict)):
        return len(value) > 0
    return bool(value)


def _eq(left: Any, right: Any) -> bool:
    if left is _MISSING or right is _MISSING:
        return False
    if isinstance(left, bool) or isinstance(right, bool):
        return _as_bool(left) == _as_bool(right)
    ln, rn = _as_number(left), _as_number(right)
    if ln is not None and rn is not None:
        return ln == rn
    if isinstance(left, (list, tuple, dict)) or isinstance(right, (list, tuple, dict)):
        return left == right
    return str(left) == str(right)


def _order(op: str, left: Any, right: Any) -> bool:
    if left is _MISSING or right is _MISSING:
        return False
    ln, rn = _as_number(left), _as_number(right)
    if ln is not None and rn is not None:
        l, r = ln, rn
    elif isinstance(left, str) and isinstance(right, str):
        l, r = left, right
    else:
        return False
    if op == ">":
        return l > r
    if op == "<":
        return l < r
    if op == ">=":
        return l >= r
    if op == "<=":
        return l <= r
    return False


def _contains(left: Any, right: Any) -> bool:
    if left is _MISSING or right is _MISSING:
        return False
    if isinstance(left, str):
        return str(right) in left
    if isinstance(left, dict):
        return any(_eq(k, right) for k in left.keys())
    if isinstance(left, (list, tuple, set)):
        return any(_eq(item, right) for item in left)
    return False


def _in(left: Any, right: Any) -> bool:
    if left is _MISSING or right is _MISSING:
        return False
    if isinstance(right, str):
        return str(left) in right
    if isinstance(right, dict):
        return any(_eq(k, left) for k in right.keys())
    if isinstance(right, (list, tuple, set)):
        return any(_eq(item, left) for item in right)
    return False


class _ConditionParser:
    def __init__(self, tokens: list[_Token], ctx: "PipelineContext"):
        self.tokens = tokens
        self.pos = 0
        self.ctx = ctx

    def _peek(self) -> _Token:
        return self.tokens[self.pos]

    def _advance(self) -> _Token:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def _match_kw(self, word: str) -> bool:
        tok = self._peek()
        if tok.kind == "kw" and tok.value == word:
            self.pos += 1
            return True
        return False

    def parse(self) -> bool:
        value = self._parse_or()
        if self._peek().kind != "eof":
            raise ConditionError(f"token inatteso: {self._peek().value!r}")
        return _as_bool(value)

    def _parse_or(self) -> Any:
        left = self._parse_and()
        while self._match_kw("or"):
            right = self._parse_and()
            left = _as_bool(left) or _as_bool(right)
        return left

    def _parse_and(self) -> Any:
        left = self._parse_not()
        while self._match_kw("and"):
            right = self._parse_not()
            left = _as_bool(left) and _as_bool(right)
        return left

    def _parse_not(self) -> Any:
        if self._match_kw("not"):
            return not _as_bool(self._parse_not())
        return self._parse_comparison()

    def _parse_comparison(self) -> Any:
        left = self._parse_primary()

        # not in
        if self._peek().kind == "kw" and self._peek().value == "not":
            save = self.pos
            self._advance()
            if self._match_kw("in"):
                right = self._parse_primary()
                return not _in(left, right)
            self.pos = save

        tok = self._peek()
        if tok.kind == "kw" and tok.value in ("in", "contains", "startswith", "endswith"):
            self._advance()
            right = self._parse_primary()
            if tok.value == "in":
                return _in(left, right)
            if tok.value == "contains":
                return _contains(left, right)
            if left is _MISSING or right is _MISSING:
                return False
            if tok.value == "startswith":
                return str(left).startswith(str(right))
            return str(left).endswith(str(right))

        if tok.kind == "op" and tok.value in _COMPARISON_OPS:
            self._advance()
            right = self._parse_primary()
            if tok.value in ("==", "="):
                return _eq(left, right)
            if tok.value == "!=":
                return not _eq(left, right)
            return _order(tok.value, left, right)

        return left

    def _parse_primary(self) -> Any:
        tok = self._advance()
        if tok.kind == "lparen":
            value = self._parse_or()
            if self._advance().kind != "rparen":
                raise ConditionError("parentesi non chiusa nella condizione")
            return value
        if tok.kind == "lbracket":
            values: list[Any] = []
            if self._peek().kind == "rbracket":
                self._advance()
                return values
            while True:
                values.append(self._parse_primary())
                nxt = self._advance()
                if nxt.kind == "rbracket":
                    return values
                if nxt.kind != "comma":
                    raise ConditionError("lista non valida nella condizione")
        if tok.kind in ("str", "num"):
            return tok.value
        if tok.kind == "ph":
            return _resolve_one(_render_nested(tok.value, self.ctx), self.ctx, strict=True)
        if tok.kind == "kw":
            if tok.value == "true":
                return True
            if tok.value == "false":
                return False
            if tok.value in ("null", "none"):
                return None
            raise ConditionError(f"parola chiave inattesa: {tok.value!r}")
        if tok.kind == "ident":
            return _resolve_one(tok.value, self.ctx, strict=True)
        raise ConditionError(f"token inatteso: {tok.value!r}")


def _eval_condition(expr: str, ctx: "PipelineContext") -> bool:
    """Valuta un'espressione booleana in modo sicuro (nessun ``eval``)."""
    if not expr or not expr.strip():
        return True
    return _ConditionParser(_tokenize(expr), ctx).parse()


# ---------------------------------------------------------------------------
# Pipeline context
# ---------------------------------------------------------------------------


@dataclass
class PipelineContext:
    pipeline: Pipeline
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    target: str = ""
    target_host: str = ""
    variables: dict[str, Any] = field(default_factory=dict)
    step_outputs: dict[str, Any] = field(default_factory=dict)
    step_status: dict[str, str] = field(default_factory=dict)
    hunt_id: Optional[str] = None
    loop_item: Any = None
    loop_index: int = 0
    loop_list: Any = None
    loop_key: Any = None
    loop_value: Any = None
    cancel_event: threading.Event = field(default_factory=threading.Event)
    cancelled: bool = False
    dry_run: bool = False
    results: list[dict] = field(default_factory=list)
    status: str = "pending"
    error: Optional[str] = None
    started_at: float = field(default_factory=time.time)
    finished_at: Optional[float] = None
    plan: list[dict] = field(default_factory=list)
    depth: int = 0

    def request_cancel(self) -> None:
        self.cancelled = True
        self.cancel_event.set()

    def is_cancelled(self) -> bool:
        return self.cancelled or self.cancel_event.is_set()

    def branch(self) -> "PipelineContext":
        """Contesto isolato per un ramo ``parallel``.

        Condivide l'evento di cancellazione (e quindi lo stop globale) ma non
        gli output/stati, che vengono riconciliati dal ramo padre.
        """
        child = PipelineContext(
            pipeline=self.pipeline,
            run_id=self.run_id,
            target=self.target,
            target_host=self.target_host,
            variables=dict(self.variables),
            step_outputs=dict(self.step_outputs),
            step_status=dict(self.step_status),
            hunt_id=self.hunt_id,
            loop_item=self.loop_item,
            loop_index=self.loop_index,
            loop_list=self.loop_list,
            loop_key=self.loop_key,
            loop_value=self.loop_value,
            cancel_event=self.cancel_event,
            cancelled=self.cancelled,
            dry_run=self.dry_run,
            status=self.status,
            depth=self.depth,
        )
        return child

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "pipeline": self.pipeline.name,
            "target": self.target,
            "target_host": self.target_host,
            "hunt_id": self.hunt_id,
            "status": self.status,
            "error": self.error,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "dry_run": self.dry_run,
            "variables": self.variables,
            "step_outputs": self.step_outputs,
            "step_status": self.step_status,
            "results": self.results,
            "plan": self.plan,
        }


# ---------------------------------------------------------------------------
# Run / approval registry
# ---------------------------------------------------------------------------

_RUNS: dict[str, PipelineContext] = {}
_RUNS_LOCK = threading.Lock()
_MAX_RUNS = 200
_RUN_INDEX_KEY = "pipeline_runs_index"
_RUN_KEY_PREFIX = "pipeline_run."

_RUN_SLOTS = threading.BoundedSemaphore(max(1, int(getattr(settings, "pipelines_max_concurrent", 2) or 2)))


@dataclass
class _Approval:
    run_id: str
    step_id: str
    description: str
    event: threading.Event = field(default_factory=threading.Event)
    approved: Optional[bool] = None
    created_at: float = field(default_factory=time.time)


_pending_approvals: dict[str, _Approval] = {}
_pending_approvals_lock = threading.Lock()


def _approval_key(run_id: str, step_id: str) -> str:
    return f"{run_id}:{step_id}"


def _register_approval(run_id: str, step_id: str, description: str) -> _Approval:
    rec = _Approval(run_id=run_id, step_id=step_id, description=description)
    with _pending_approvals_lock:
        _pending_approvals[_approval_key(run_id, step_id)] = rec
    return rec


def _unregister_approval(run_id: str, step_id: str) -> None:
    with _pending_approvals_lock:
        _pending_approvals.pop(_approval_key(run_id, step_id), None)


def list_pipeline_approvals() -> list[dict]:
    with _pending_approvals_lock:
        records = list(_pending_approvals.values())
    return [
        {
            "run_id": r.run_id,
            "step_id": r.step_id,
            "description": r.description,
            "created_at": r.created_at,
        }
        for r in records
    ]


def approve_pipeline_step(run_id: str, step_id: str) -> bool:
    with _pending_approvals_lock:
        rec = _pending_approvals.get(_approval_key(run_id, step_id))
    if rec is None:
        return False
    rec.approved = True
    rec.event.set()
    return True


def deny_pipeline_step(run_id: str, step_id: str) -> bool:
    with _pending_approvals_lock:
        rec = _pending_approvals.get(_approval_key(run_id, step_id))
    if rec is None:
        return False
    rec.approved = False
    rec.event.set()
    return True


def _run_summary(ctx: PipelineContext) -> dict:
    statuses = list(ctx.step_status.values())
    return {
        "run_id": ctx.run_id,
        "pipeline": ctx.pipeline.name,
        "target": ctx.target,
        "hunt_id": ctx.hunt_id,
        "status": ctx.status,
        "error": ctx.error,
        "started_at": ctx.started_at,
        "finished_at": ctx.finished_at,
        "dry_run": ctx.dry_run,
        "steps_total": len(statuses),
        "steps_done": sum(1 for s in statuses if s == "done"),
        "steps_error": sum(1 for s in statuses if s == "error"),
        "steps_skipped": sum(1 for s in statuses if s == "skipped"),
    }


def _persist_run(ctx: PipelineContext) -> None:
    try:
        store.set_kv(_RUN_KEY_PREFIX + ctx.run_id, _run_summary(ctx))
        index = store.get_kv(_RUN_INDEX_KEY) or []
        if not isinstance(index, list):
            index = []
        index = [ctx.run_id] + [x for x in index if x != ctx.run_id]
        store.set_kv(_RUN_INDEX_KEY, index[:_MAX_RUNS])
    except Exception:  # noqa: BLE001
        logger.debug("pipeline: persistenza run %s fallita", ctx.run_id, exc_info=True)


def _register_run(ctx: PipelineContext) -> None:
    with _RUNS_LOCK:
        _RUNS[ctx.run_id] = ctx
        if len(_RUNS) > _MAX_RUNS:
            finished = [
                rid for rid, c in _RUNS.items()
                if c.status in ("done", "error", "cancelled")
            ]
            for rid in finished[: max(0, len(_RUNS) - _MAX_RUNS)]:
                _RUNS.pop(rid, None)
    _persist_run(ctx)


def list_pipeline_runs(limit: int = 50) -> list[dict]:
    limit = max(1, min(int(limit or 50), _MAX_RUNS))
    with _RUNS_LOCK:
        live = {rid: _run_summary(c) for rid, c in _RUNS.items()}
    try:
        index = store.get_kv(_RUN_INDEX_KEY) or []
    except Exception:  # noqa: BLE001
        index = []
    if not isinstance(index, list):
        index = []
    out: list[dict] = []
    seen: set[str] = set()
    for rid in index:
        rid = str(rid)
        if rid in seen:
            continue
        seen.add(rid)
        if rid in live:
            out.append(live[rid])
            continue
        try:
            summary = store.get_kv(_RUN_KEY_PREFIX + rid)
        except Exception:  # noqa: BLE001
            summary = None
        if isinstance(summary, dict):
            out.append(summary)
    for rid, summary in live.items():
        if rid not in seen:
            out.append(summary)
            seen.add(rid)
    out.sort(key=lambda r: r.get("started_at") or 0, reverse=True)
    return out[:limit]


def get_pipeline_run(run_id: str) -> Optional[dict]:
    with _RUNS_LOCK:
        ctx = _RUNS.get(run_id)
    if ctx is not None:
        return _run_summary(ctx)
    try:
        summary = store.get_kv(_RUN_KEY_PREFIX + run_id)
    except Exception:  # noqa: BLE001
        return None
    return summary if isinstance(summary, dict) else None


def request_cancel_pipeline_run(run_id: str) -> bool:
    with _RUNS_LOCK:
        ctx = _RUNS.get(run_id)
    if ctx is None:
        return False
    if ctx.status in ("done", "error", "cancelled"):
        return False
    ctx.request_cancel()
    _persist_run(ctx)
    emit_event({"type": "pipeline_cancelled", "run_id": run_id, "pipeline": ctx.pipeline.name})
    return True


def cancel_all_pipeline_runs() -> list[str]:
    with _RUNS_LOCK:
        active = [
            ctx for ctx in _RUNS.values()
            if ctx.status in ("pending", "running")
        ]
    for ctx in active:
        ctx.request_cancel()
        _persist_run(ctx)
        emit_event({"type": "pipeline_cancelled", "run_id": ctx.run_id, "pipeline": ctx.pipeline.name})
    return [ctx.run_id for ctx in active]


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def _should_stop(ctx: PipelineContext) -> bool:
    if ctx.is_cancelled():
        return True
    try:
        from .kill_switch import is_stop_requested

        if is_stop_requested():
            ctx.request_cancel()
            return True
    except Exception:  # noqa: BLE001
        pass
    return False


async def _cancelable_sleep(seconds: float, ctx: PipelineContext) -> None:
    deadline = time.monotonic() + max(0.0, seconds)
    while True:
        if _should_stop(ctx):
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        await asyncio.sleep(min(0.2, remaining))


class PipelineRunner:
    def __init__(
        self,
        pipeline: Pipeline,
        *,
        target: str = "",
        hunt_id: Optional[str] = None,
        dry_run: bool = False,
        on_event: Optional[Callable[[dict], None]] = None,
        on_step_start: Optional[Callable[[str], None]] = None,
        on_step_end: Optional[Callable[[str, dict], None]] = None,
        run_id: Optional[str] = None,
        depth: int = 0,
        manage_slot: bool = True,
    ):
        self.pipeline = pipeline
        self.ctx = PipelineContext(
            pipeline=pipeline,
            run_id=run_id or uuid.uuid4().hex[:12],
            target=target,
            target_host=_host_of(target),
            variables=dict(pipeline.variables or {}),
            hunt_id=hunt_id,
            dry_run=dry_run,
            depth=depth,
        )
        self.on_event = on_event
        self.on_step_start = on_step_start
        self.on_step_end = on_step_end
        self._lock = threading.Lock()
        self.manage_slot = manage_slot
        self._slot_acquired = False
        _register_run(self.ctx)

    # -- slot ---------------------------------------------------------------
    def try_acquire_slot(self, wait_seconds: float = 0.0) -> bool:
        if not self.manage_slot or self._slot_acquired:
            return True
        if wait_seconds and wait_seconds > 0:
            ok = _RUN_SLOTS.acquire(timeout=wait_seconds)
        else:
            ok = _RUN_SLOTS.acquire(blocking=False)
        if ok:
            self._slot_acquired = True
        return ok

    def release_slot(self) -> None:
        if self._slot_acquired:
            self._slot_acquired = False
            try:
                _RUN_SLOTS.release()
            except ValueError:
                pass

    def fail_pending(self, message: str) -> None:
        self.ctx.status = "error"
        self.ctx.error = message
        self.ctx.finished_at = time.time()
        _persist_run(self.ctx)

    # -- events -------------------------------------------------------------
    def _emit(self, event: dict) -> None:
        if self.on_event is not None:
            try:
                self.on_event(event)
            except Exception:  # noqa: BLE001
                logger.exception("pipeline: on_event fallita")

    # -- main ---------------------------------------------------------------
    async def run(self) -> PipelineContext:
        if not self.try_acquire_slot(
            float(getattr(settings, "pipeline_run_queue_timeout_seconds", 0.0) or 0.0)
        ):
            self.ctx.status = "error"
            self.ctx.error = "troppe pipeline in esecuzione, riprova più tardi"
            self.ctx.finished_at = time.time()
            _persist_run(self.ctx)
            self._emit({
                "type": "pipeline_error",
                "run_id": self.ctx.run_id,
                "name": self.pipeline.name,
                "error": self.ctx.error,
            })
            raise PipelineBusyError(self.ctx.error)

        self.ctx.status = "running"
        self.ctx.started_at = time.time()
        self._emit({
            "type": "pipeline_start",
            "run_id": self.ctx.run_id,
            "name": self.pipeline.name,
            "target": self.ctx.target,
            "dry_run": self.ctx.dry_run,
        })
        started = time.time()
        try:
            if self.ctx.dry_run:
                self._plan_steps(self.pipeline.steps, self.ctx)
            elif self.pipeline.timeout_seconds and self.pipeline.timeout_seconds > 0:
                await asyncio.wait_for(
                    self._run_steps(self.pipeline.steps, self.ctx),
                    timeout=self.pipeline.timeout_seconds,
                )
            else:
                await self._run_steps(self.pipeline.steps, self.ctx)
        except asyncio.TimeoutError:
            self.ctx.status = "error"
            self.ctx.error = f"timeout pipeline ({self.pipeline.timeout_seconds}s)"
            self._emit({
                "type": "pipeline_error",
                "run_id": self.ctx.run_id,
                "name": self.pipeline.name,
                "error": self.ctx.error,
            })
        except PipelineBusyError:
            raise
        except StepFailure as exc:
            self.ctx.status = "error"
            self.ctx.error = exc.message
            self._emit({
                "type": "pipeline_error",
                "run_id": self.ctx.run_id,
                "name": self.pipeline.name,
                "error": exc.message,
            })
        except Exception as exc:  # noqa: BLE001
            logger.exception("pipeline %s: errore non gestito", self.pipeline.name)
            self.ctx.status = "error"
            self.ctx.error = str(exc)
            self._emit({
                "type": "pipeline_error",
                "run_id": self.ctx.run_id,
                "name": self.pipeline.name,
                "error": str(exc),
            })
        finally:
            elapsed = time.time() - started
            self.ctx.finished_at = time.time()
            has_errors = any(v == "error" for v in self.ctx.step_status.values())
            if self.ctx.is_cancelled():
                self.ctx.status = "cancelled"
            elif self.ctx.status == "error" or has_errors:
                self.ctx.status = "error"
            else:
                self.ctx.status = "done"
            if self.ctx.status != "error":
                self.ctx.error = None
            self.release_slot()
            _persist_run(self.ctx)
            self._emit({
                "type": "pipeline_done",
                "run_id": self.ctx.run_id,
                "name": self.pipeline.name,
                "elapsed": elapsed,
                "status": self.ctx.status,
                "error": self.ctx.error,
            })
        return self.ctx

    # -- dry run ------------------------------------------------------------
    def _plan_steps(self, steps: list[PipelineStep], ctx: PipelineContext) -> None:
        for step in steps:
            ctx.step_status[step.id] = "dry_run"
            ctx.step_outputs[step.id] = {"dry_run": True, "type": step.type}
            ctx.plan.append({
                "id": step.id,
                "type": step.type,
                "description": step.description,
                "gate": step.gate,
                "on_failure": step.on_failure,
            })
            if self.on_step_end:
                self.on_step_end(step.id, ctx.step_outputs[step.id])
            self._emit({"type": "pipeline_step_dry_run", "step": step.id, "type": step.type})
            if step.type == "condition":
                branch = "then"
                try:
                    branch = "then" if _eval_condition(step.if_expr or "", ctx) else "else"
                except Exception:  # noqa: BLE001
                    branch = "then"
                self._plan_steps(step.then_steps if branch == "then" else step.else_steps, ctx)
            elif step.type == "loop":
                self._plan_steps(step.loop_steps, ctx)
            elif step.type == "parallel":
                for branch in step.parallel_steps:
                    self._plan_steps([branch], ctx)
            elif step.type == "subpipeline":
                sub = get_pipeline(step.pipeline_name or "")
                if sub is not None:
                    self._plan_steps(sub.steps, ctx)

    # -- step orchestration -------------------------------------------------
    async def _run_steps(self, steps: list[PipelineStep], ctx: PipelineContext) -> None:
        for step in steps:
            if _should_stop(ctx):
                break
            # depends_on
            missing = [
                dep for dep in (step.cond.depends_on if step.cond else [])
                if ctx.step_status.get(dep) not in ("done", "skipped", "dry_run")
            ]
            if missing:
                ctx.step_status[step.id] = "skipped"
                self._emit({
                    "type": "pipeline_step_skipped",
                    "step": step.id,
                    "reason": "depends_on",
                    "missing": missing,
                })
                continue
            # condizioni di esecuzione
            if step.cond is not None:
                try:
                    if step.cond.when and not _eval_condition(step.cond.when, ctx):
                        ctx.step_status[step.id] = "skipped"
                        self._emit({"type": "pipeline_step_skipped", "step": step.id, "reason": "when"})
                        continue
                    if step.cond.skip_if and _eval_condition(step.cond.skip_if, ctx):
                        ctx.step_status[step.id] = "skipped"
                        self._emit({"type": "pipeline_step_skipped", "step": step.id, "reason": "skip_if"})
                        continue
                except ConditionError as exc:
                    ctx.step_status[step.id] = "error"
                    ctx.step_outputs[step.id] = {"error": str(exc)}
                    self._emit({"type": "pipeline_step_error", "step": step.id, "error": str(exc)})
                    if self.pipeline.on_error == "stop":
                        raise StepFailure(f"condizione non valida nello step {step.id}: {exc}")
                    continue
            await self._run_one(step, ctx)

    async def _run_one(self, step: PipelineStep, ctx: PipelineContext) -> None:
        if _should_stop(ctx):
            return

        # rate limit
        if step.rate_limit_seconds and step.rate_limit_seconds > 0:
            await _cancelable_sleep(step.rate_limit_seconds, ctx)
            if _should_stop(ctx):
                return

        # dry run
        if ctx.dry_run or step.gate == "dry_run":
            ctx.step_status[step.id] = "dry_run"
            ctx.step_outputs[step.id] = {"dry_run": True, "type": step.type}
            self._emit({"type": "pipeline_step_dry_run", "step": step.id, "type": step.type})
            if self.on_step_end:
                self.on_step_end(step.id, ctx.step_outputs[step.id])
            return

        # approval gate
        if step.gate == "approval":
            approved = await self._approval_gate(step, ctx)
            if not approved:
                ctx.step_status[step.id] = "skipped"
                ctx.step_outputs[step.id] = {"skipped": "approval"}
                self._emit({"type": "pipeline_step_skipped", "step": step.id, "reason": "approval"})
                if self.on_step_end:
                    self.on_step_end(step.id, ctx.step_outputs[step.id])
                return
            if _should_stop(ctx):
                return

        max_attempts = (step.retries + 1) if step.on_failure == "retry" else 1
        last_failure: Optional[StepFailure] = None

        for attempt in range(1, max_attempts + 1):
            if _should_stop(ctx):
                return
            if self.on_step_start:
                self.on_step_start(step.id)
            self._emit({
                "type": "pipeline_step_start",
                "step": step.id,
                "type": step.type,
                "attempt": attempt,
            })
            started = time.time()
            try:
                coro = self._execute_step(step, ctx)
                timeout = None if step.type == "approval" else (step.timeout_seconds or None)
                result = await (asyncio.wait_for(coro, timeout=timeout) if timeout else coro)
                elapsed = time.time() - started
                ctx.step_outputs[step.id] = result if result is not None else {}
                ctx.step_status[step.id] = "done"
                for key, path in (step.extract or {}).items():
                    ctx.variables[key] = _extract_path(ctx.step_outputs[step.id], path)
                self._emit({
                    "type": "pipeline_step_done",
                    "step": step.id,
                    "elapsed": elapsed,
                    "attempt": attempt,
                })
                if self.on_step_end:
                    self.on_step_end(step.id, ctx.step_outputs[step.id])
                return
            except asyncio.TimeoutError:
                last_failure = StepFailure(f"timeout ({step.timeout_seconds}s)")
            except StepFailure as exc:
                last_failure = exc
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                last_failure = StepFailure(str(exc))

            assert last_failure is not None
            if last_failure.skip:
                ctx.step_status[step.id] = "skipped"
                ctx.step_outputs[step.id] = {"skipped": last_failure.message}
                self._emit({
                    "type": "pipeline_step_skipped",
                    "step": step.id,
                    "reason": last_failure.message,
                })
                return
            ctx.step_status[step.id] = "error"
            ctx.step_outputs[step.id] = {
                "error": last_failure.message,
                **(last_failure.details or {}),
            }
            self._emit({
                "type": "pipeline_step_error",
                "step": step.id,
                "error": last_failure.message,
                "attempt": attempt,
            })
            logger.warning("pipeline step %s: %s", step.id, last_failure.message)

            if attempt < max_attempts and step.on_failure == "retry":
                await _cancelable_sleep(step.retry_delay_seconds, ctx)
                continue

            if step.on_failure == "continue":
                return
            if step.on_failure == "skip":
                ctx.step_status[step.id] = "skipped"
                return
            if self.pipeline.on_error == "continue":
                return
            raise last_failure

    async def _execute_step(self, step: PipelineStep, ctx: PipelineContext) -> Any:
        t = step.type
        if t == "tool":
            return await self._step_tool(step, ctx)
        if t == "script":
            return await self._step_script(step, ctx)
        if t == "agent":
            return await self._step_agent(step, ctx)
        if t == "condition":
            return await self._step_condition(step, ctx)
        if t == "loop":
            return await self._step_loop(step, ctx)
        if t == "parallel":
            return await self._step_parallel(step, ctx)
        if t == "subpipeline":
            return await self._step_subpipeline(step, ctx)
        if t == "assert":
            return await self._step_assert(step, ctx)
        if t == "notify":
            return await self._step_notify(step, ctx)
        if t == "transform":
            return await self._step_transform(step, ctx)
        if t == "wait":
            await _cancelable_sleep(step.seconds, ctx)
            return {"waited": step.seconds}
        if t == "http":
            return await self._step_http(step, ctx)
        if t == "approval":
            approved = await self._approval_gate(step, ctx)
            if not approved:
                raise StepFailure("approvazione negata o scaduta", skip=True)
            return {"approved": True}
        raise StepFailure(f"tipo di step non gestito: {t!r}")

    # -- step implementations ----------------------------------------------
    async def _step_tool(self, step: PipelineStep, ctx: PipelineContext) -> dict:
        from .authorization import dispatch_tool_call_inline
        from .hunt_context import current_hunt_id, reset_current_hunt_id, set_current_hunt_id

        if not step.tool_name:
            raise StepFailure("tool step senza tool_name")
        args = resolve_template(step.args or {}, ctx)
        if not isinstance(args, dict):
            raise StepFailure("gli args del tool devono essere una mappa")

        hunt_token = set_current_hunt_id(ctx.hunt_id) if ctx.hunt_id else None
        try:
            result = await asyncio.to_thread(
                dispatch_tool_call_inline, step.tool_name, args
            )
        finally:
            if hunt_token is not None:
                reset_current_hunt_id(hunt_token)

        if isinstance(result, dict):
            status = str(result.get("status") or "")
            if result.get("error") or status.startswith("blocked") or status == "error":
                raise StepFailure(
                    str(result.get("error") or f"tool {step.tool_name} bloccato ({status})"),
                    details={"tool": step.tool_name, "args": args, "result": result},
                )
        return {"tool": step.tool_name, "args": args, "result": result}

    async def _step_script(self, step: PipelineStep, ctx: PipelineContext) -> dict:
        base_cmd: list[str] = []
        if step.script:
            script_path = Path(str(resolve_template(step.script, ctx)))
            if not script_path.is_absolute():
                script_path = _pipelines_dir().parent / script_path
            base_cmd = [str(script_path)]
        elif step.command:
            base_cmd = shlex.split(str(resolve_template(step.command, ctx)))
        if not base_cmd:
            raise StepFailure("script step senza command/script")

        args = [str(resolve_template(a, ctx)) for a in (step.script_args or [])]
        full_cmd = base_cmd + args
        cwd = step.working_dir
        if cwd:
            cwd = str(resolve_template(cwd, ctx))
            if not Path(cwd).is_absolute():
                cwd = str(_pipelines_dir().parent / cwd)

        def _run() -> dict:
            try:
                proc = subprocess.run(
                    full_cmd,
                    cwd=cwd,
                    capture_output=True,
                    text=True,
                    timeout=step.timeout_seconds or None,
                )
                return {
                    "returncode": proc.returncode,
                    "stdout": (proc.stdout or "")[:20000],
                    "stderr": (proc.stderr or "")[:5000],
                    "cmd": " ".join(full_cmd),
                }
            except subprocess.TimeoutExpired as exc:
                return {
                    "returncode": -1,
                    "stdout": ((exc.stdout or "") if isinstance(exc.stdout, str) else "")[:20000],
                    "stderr": f"timeout ({step.timeout_seconds}s)",
                    "cmd": " ".join(full_cmd),
                }
            except OSError as exc:
                return {
                    "returncode": -1,
                    "stdout": "",
                    "stderr": str(exc),
                    "cmd": " ".join(full_cmd),
                }

        result = await asyncio.to_thread(_run)
        if result["returncode"] != 0:
            raise StepFailure(
                f"script exit {result['returncode']}: {result['stderr'][:500]}",
                details=result,
            )
        return result

    async def _step_agent(self, step: PipelineStep, ctx: PipelineContext) -> dict:
        prompt = str(resolve_template(step.prompt or "", ctx))
        role = (step.agent_role or "hunt").strip().lower()
        client = _llm_client_for_role(role)
        if client is None:
            raise StepFailure(f"ruolo agente sconosciuto: {role!r}")

        messages = [{"role": "user", "content": prompt}]
        self._emit({
            "type": "pipeline_agent_step",
            "step": step.id,
            "role": role,
            "prompt": prompt[:2000],
        })

        def _call() -> dict:
            response = client.chat(messages)
            content = ""
            try:
                content = response.choices[0].message.content or ""
            except Exception:  # noqa: BLE001
                content = ""
            return {"content": content, "role": role, "model": getattr(client, "model", "")}

        result = await asyncio.to_thread(_call)
        if not result.get("content"):
            raise StepFailure(f"agent {role} non ha prodotto contenuto")
        return result

    async def _step_condition(self, step: PipelineStep, ctx: PipelineContext) -> dict:
        expr = step.if_expr or ""
        try:
            branch = "then" if _eval_condition(expr, ctx) else "else"
        except ConditionError as exc:
            raise StepFailure(f"condizione non valida: {exc}")
        steps = step.then_steps if branch == "then" else step.else_steps
        await self._run_steps(steps, ctx)
        return {"branch": branch, "executed": [s.id for s in steps]}

    async def _step_loop(self, step: PipelineStep, ctx: PipelineContext) -> dict:
        resolved = resolve_template(step.over or "", ctx)
        if isinstance(resolved, str):
            if "{" not in (step.over or ""):
                candidate = _resolve_one(step.over or "", ctx, strict=True)
                if candidate is not _MISSING:
                    resolved = candidate
            if isinstance(resolved, str):
                try:
                    resolved = json.loads(resolved)
                except Exception:  # noqa: BLE001
                    resolved = [resolved] if resolved else []
        if isinstance(resolved, dict):
            items = [{"key": k, "value": v} for k, v in resolved.items()]
        elif isinstance(resolved, (list, tuple, set)):
            items = list(resolved)
        elif resolved is None or resolved is _MISSING:
            items = []
        else:
            try:
                items = list(resolved)
            except TypeError:
                items = [resolved]
        items = items[: max(0, step.max_iterations)]

        prev_item = ctx.loop_item
        prev_index = ctx.loop_index
        prev_list = ctx.loop_list
        prev_key = ctx.loop_key
        prev_value = ctx.loop_value
        prev_var = ctx.variables.get(step.as_var, _LOOP_MISSING)
        collected: list[Any] = []
        executed: list[str] = [s.id for s in step.loop_steps]
        iterations = 0
        ctx.loop_list = items
        try:
            for i, item in enumerate(items):
                if _should_stop(ctx):
                    break
                ctx.loop_item = item
                ctx.loop_index = i
                ctx.variables[step.as_var] = item
                if isinstance(item, dict) and "key" in item and "value" in item:
                    ctx.loop_key = item.get("key")
                    ctx.loop_value = item.get("value")
                else:
                    ctx.loop_key = None
                    ctx.loop_value = item
                iterations += 1
                await self._run_steps(step.loop_steps, ctx)

                if step.collect:
                    if step.collect_value:
                        if "{" in step.collect_value:
                            value = resolve_template(step.collect_value, ctx)
                        else:
                            value = _resolve_one(step.collect_value, ctx, strict=True)
                            if value is _MISSING:
                                value = _dig(item, step.collect_value.split("."))
                                if value is _MISSING:
                                    value = None
                    else:
                        value = item
                    collected.append(value)

                if step.break_if:
                    try:
                        if _eval_condition(step.break_if, ctx):
                            break
                    except ConditionError as exc:
                        raise StepFailure(f"break_if non valido: {exc}")
        finally:
            ctx.loop_item = prev_item
            ctx.loop_index = prev_index
            ctx.loop_list = prev_list
            ctx.loop_key = prev_key
            ctx.loop_value = prev_value
            if prev_var is _LOOP_MISSING:
                ctx.variables.pop(step.as_var, None)
            else:
                ctx.variables[step.as_var] = prev_var

        if step.collect:
            ctx.variables[step.collect] = collected
        return {
            "iterations": iterations,
            "executed": executed,
            "collected": collected if step.collect else None,
        }

    async def _step_parallel(self, step: PipelineStep, ctx: PipelineContext) -> dict:
        branches = [ctx.branch() for _ in step.parallel_steps]

        async def _run_branch(branch_ctx: PipelineContext, branch_steps: list[PipelineStep]):
            await self._run_steps(branch_steps, branch_ctx)

        results = await asyncio.gather(
            *[
                _run_branch(branch_ctx, [branch_step])
                for branch_ctx, branch_step in zip(branches, step.parallel_steps)
            ],
            return_exceptions=True,
        )

        # riconcilia output/stati/variabili in ordine di dichiarazione.
        # I rami partono da una copia del padre: mergiamo SOLO le chiavi
        # cambiate, altrimenti il ramo B sovrascriverebbe con la copia vecchia
        # ciò che il ramo A ha appena prodotto.
        base_vars = dict(ctx.variables)
        base_outputs = dict(ctx.step_outputs)
        base_status = dict(ctx.step_status)
        for branch_ctx in branches:
            for key, value in branch_ctx.step_outputs.items():
                if key not in base_outputs or value != base_outputs[key]:
                    ctx.step_outputs[key] = value
            for key, value in branch_ctx.step_status.items():
                if key not in base_status or value != base_status[key]:
                    ctx.step_status[key] = value
            for key, value in branch_ctx.variables.items():
                if key not in base_vars or value != base_vars[key]:
                    ctx.variables[key] = value
            if branch_ctx.is_cancelled():
                ctx.request_cancel()

        errors = [r for r in results if isinstance(r, BaseException)]
        if errors:
            first = errors[0]
            if isinstance(first, StepFailure):
                raise first
            if isinstance(first, asyncio.CancelledError):
                raise first
            raise StepFailure(str(first))
        return {
            "parallel": [s.id for s in step.parallel_steps],
            "statuses": {s.id: ctx.step_status.get(s.id) for s in step.parallel_steps},
        }

    async def _step_subpipeline(self, step: PipelineStep, ctx: PipelineContext) -> dict:
        if not step.pipeline_name:
            raise StepFailure("subpipeline step senza pipeline_name")
        max_depth = int(getattr(settings, "pipeline_max_subpipeline_depth", 8) or 8)
        if ctx.depth >= max_depth:
            raise StepFailure(
                f"profondità massima di subpipeline raggiunta ({max_depth})"
            )
        sub = get_pipeline(step.pipeline_name)
        if sub is None:
            raise StepFailure(f"pipeline non trovata: {step.pipeline_name}")

        sub_target = ctx.target
        if step.target is not None:
            resolved_target = resolve_template(step.target, ctx)
            sub_target = "" if resolved_target is None else str(resolved_target).strip()
            if not sub_target:
                raise StepFailure(
                    f"subpipeline {step.pipeline_name}: target esplicito vuoto "
                    f"(espressione {step.target!r})"
                )

        sub_runner = PipelineRunner(
            sub,
            target=sub_target,
            hunt_id=ctx.hunt_id,
            dry_run=ctx.dry_run,
            on_event=self.on_event,
            depth=ctx.depth + 1,
            manage_slot=False,
        )
        sub_runner.ctx.variables = ctx.variables
        sub_runner.ctx.step_outputs = ctx.step_outputs
        sub_runner.ctx.step_status = ctx.step_status
        sub_runner.ctx.cancel_event = ctx.cancel_event
        sub_runner.ctx.cancelled = ctx.cancelled
        await sub_runner.run()

        ctx.variables = sub_runner.ctx.variables
        ctx.step_outputs = sub_runner.ctx.step_outputs
        ctx.step_status = sub_runner.ctx.step_status
        if sub_runner.ctx.is_cancelled():
            ctx.request_cancel()
            return {
                "subpipeline": step.pipeline_name,
                "run_id": sub_runner.ctx.run_id,
                "target": sub_target,
                "status": sub_runner.ctx.status,
            }
        if sub_runner.ctx.status == "error" and sub.on_error != "continue":
            raise StepFailure(
                f"subpipeline {step.pipeline_name} fallita: {sub_runner.ctx.error or 'errore'}",
                details={"subpipeline": step.pipeline_name, "run_id": sub_runner.ctx.run_id},
            )
        return {
            "subpipeline": step.pipeline_name,
            "run_id": sub_runner.ctx.run_id,
            "target": sub_target,
            "status": sub_runner.ctx.status,
        }

    async def _step_assert(self, step: PipelineStep, ctx: PipelineContext) -> dict:
        expr = step.condition or step.if_expr or ""
        try:
            ok = _eval_condition(expr, ctx)
        except ConditionError as exc:
            raise StepFailure(f"condizione assert non valida: {exc}")
        if not ok:
            msg = step.message or f"assertion fallita: {expr}"
            self._emit({"type": "pipeline_assert_failed", "step": step.id, "message": msg})
            raise StepFailure(msg)
        return {"assert": True}

    async def _step_notify(self, step: PipelineStep, ctx: PipelineContext) -> dict:
        msg = str(resolve_template(step.notify_message or step.message or "", ctx))
        self._emit({"type": "pipeline_notify", "step": step.id, "message": msg})
        return {"message": msg}

    async def _step_transform(self, step: PipelineStep, ctx: PipelineContext) -> dict:
        if not step.set_var:
            raise StepFailure("transform step senza set_var")
        val = resolve_template(step.value, ctx)
        ctx.variables[step.set_var] = val
        return {"set": step.set_var, "value": val}

    async def _step_http(self, step: PipelineStep, ctx: PipelineContext) -> dict:
        import httpx

        url = str(resolve_template(step.http_url or "", ctx))
        headers = resolve_template(step.http_headers or {}, ctx)
        body = resolve_template(step.http_body, ctx) if step.http_body is not None else None
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
            headers = dict(headers or {})
            headers.setdefault("Content-Type", "application/json")
        method = (step.http_method or "GET").upper()

        def _do() -> dict:
            try:
                with httpx.Client(
                    timeout=step.timeout_seconds or None,
                    follow_redirects=True,
                ) as client:
                    response = client.request(method, url, headers=headers, content=body)
                    parsed = None
                    content_type = response.headers.get("content-type", "")
                    if "json" in content_type.lower():
                        try:
                            parsed = response.json()
                        except Exception:  # noqa: BLE001
                            parsed = None
                    return {
                        "status_code": response.status_code,
                        "headers": dict(response.headers),
                        "body": response.text[:20000],
                        "json": parsed,
                        "url": str(response.url),
                    }
            except Exception as exc:  # noqa: BLE001
                return {"error": str(exc), "url": url}

        result = await asyncio.to_thread(_do)
        if result.get("error"):
            raise StepFailure(f"http {method} {url}: {result['error']}", details=result)
        if int(result.get("status_code") or 0) >= 400:
            raise StepFailure(
                f"http {method} {url}: status {result.get('status_code')}",
                details=result,
            )
        return result

    async def _approval_gate(self, step: PipelineStep, ctx: PipelineContext) -> bool:
        if ctx.dry_run:
            return True
        description = step.description or step.id
        rec = _register_approval(ctx.run_id, step.id, description)
        self._emit({
            "type": "pipeline_approval_required",
            "run_id": ctx.run_id,
            "step": step.id,
            "description": description,
            "pipeline": self.pipeline.name,
        })
        emit_event({
            "type": "pipeline_approval_required",
            "run_id": ctx.run_id,
            "step": step.id,
            "description": description,
            "pipeline": self.pipeline.name,
        })

        timeout = float(getattr(settings, "pipeline_approval_timeout_seconds", 3600) or 0)
        deadline = time.monotonic() + timeout if timeout > 0 else None
        approved: Optional[bool] = None
        try:
            while True:
                if _should_stop(ctx):
                    approved = False
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    approved = False
                    break
                if rec.event.is_set():
                    approved = bool(rec.approved)
                    break
                # non bloccare l'event loop: l'approvazione arriva via HTTP
                # sullo stesso loop che sta eseguendo la pipeline.
                await asyncio.sleep(0.1)
        finally:
            _unregister_approval(ctx.run_id, step.id)

        if approved:
            self._emit({
                "type": "pipeline_step_approved",
                "run_id": ctx.run_id,
                "step": step.id,
            })
            return True
        self._emit({
            "type": "pipeline_step_denied",
            "run_id": ctx.run_id,
            "step": step.id,
            "reason": "cancelled" if ctx.is_cancelled() else "denied_or_timeout",
        })
        logger.warning("pipeline step %s: approvazione negata/scaduta, skip", step.id)
        return False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _llm_client_for_role(role: str):
    try:
        from . import llm_client as llm

        mapping = {
            "hunt": getattr(llm, "llm_client_hunt", None),
            "analysis": getattr(llm, "llm_client_analysis", None),
            "tools": getattr(llm, "llm_client_tools", None),
            "js_analysis": getattr(llm, "llm_client_js_analysis", None),
            "ops_analysis": getattr(llm, "llm_client_ops_analysis", None),
            "payload": getattr(llm, "llm_client_payload", None),
            "curation": getattr(llm, "llm_client_curation", None),
            "fast_capture": getattr(llm, "llm_client_fast_capture", None),
            "verdict": getattr(llm, "llm_client_verdict", None),
            "micro_judge": getattr(llm, "llm_client_micro_judge", None),
        }
        return mapping.get(role) or mapping["hunt"]
    except Exception:  # noqa: BLE001
        return None


def _host_of(url: str) -> str:
    from urllib.parse import urlparse

    if not url:
        return ""
    try:
        host = urlparse(url).hostname
    except Exception:  # noqa: BLE001
        host = None
    if host:
        return host.lower().rstrip(".")
    # Target passati come host nudo (es. "app.example.com:8443" o
    # "app.example.com/path") non hanno uno scheme: urlparse li interpreta
    # come scheme e hostname resta vuoto. Fallback esplicito.
    candidate = str(url).strip().split("/", 1)[0]
    if "@" in candidate:
        candidate = candidate.rsplit("@", 1)[1]
    candidate = candidate.split(":", 1)[0].strip().lower().rstrip(".")
    return candidate


# ---------------------------------------------------------------------------
# High-level helpers
# ---------------------------------------------------------------------------


async def run_pipeline(
    name: str,
    *,
    target: str = "",
    hunt_id: Optional[str] = None,
    dry_run: bool = False,
    on_event: Optional[Callable[[dict], None]] = None,
    run_id: Optional[str] = None,
) -> PipelineContext:
    pipeline = get_pipeline(name)
    if pipeline is None:
        raise FileNotFoundError(f"pipeline non trovata: {name}")
    runner = PipelineRunner(
        pipeline,
        target=target,
        hunt_id=hunt_id,
        dry_run=dry_run,
        on_event=on_event,
        run_id=run_id,
    )
    return await runner.run()


def run_pipeline_sync(
    name: str, *, target: str = "", hunt_id: Optional[str] = None, dry_run: bool = False,
    on_event: Optional[Callable[[dict], None]] = None, run_id: Optional[str] = None,
) -> PipelineContext:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        pass
    else:
        raise RuntimeError(
            "run_pipeline_sync non può essere chiamata con un event loop attivo; usa run_pipeline"
        )
    return asyncio.run(
        run_pipeline(
            name,
            target=target,
            hunt_id=hunt_id,
            dry_run=dry_run,
            on_event=on_event,
            run_id=run_id,
        )
    )


# allow forward refs
PipelineStep.model_rebuild()
