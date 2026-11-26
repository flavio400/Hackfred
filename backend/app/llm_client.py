from __future__ import annotations

import contextvars
import json
import logging
import math
import re
import threading
import time
import types
import uuid
from contextlib import contextmanager
from typing import Any, Callable, Iterator, Optional

from openai import OpenAI
from openai.types.chat.chat_completion_message import ChatCompletionMessage
from openai.types.chat.chat_completion_message_tool_call import (
    ChatCompletionMessageToolCall,
    Function as ToolCallFunction,
)

from .config import settings
from .events import emit_event
from .hunt_scheduler import HIGH_PRIORITY, LOW_PRIORITY, llm_priority_slot

logger = logging.getLogger(__name__)

_HUNT_LLM_CALL_COUNTS: dict[str, dict[str, int]] = {}
_HUNT_LLM_CALL_COUNTS_LOCK = threading.Lock()
_hunt_telemetry_ctx: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "hunt_telemetry_ctx", default=None
)


@contextmanager
def llm_hunt_telemetry_scope(hunt_id: str) -> Iterator[None]:
    token = _hunt_telemetry_ctx.set(hunt_id)
    try:
        yield
    finally:
        _hunt_telemetry_ctx.reset(token)


def hunt_llm_call_counts(hunt_id: str) -> dict[str, int]:
    with _HUNT_LLM_CALL_COUNTS_LOCK:
        return dict(_HUNT_LLM_CALL_COUNTS.get(hunt_id, {}))


def _count_hunt_llm_call(role: str) -> None:
    hunt_id = _hunt_telemetry_ctx.get()
    if hunt_id is None:
        return
    with _HUNT_LLM_CALL_COUNTS_LOCK:
        per_role = _HUNT_LLM_CALL_COUNTS.setdefault(hunt_id, {})
        per_role[role] = per_role.get(role, 0) + 1


_VALID_PRIORITIES = (HIGH_PRIORITY, LOW_PRIORITY)

# all'LLM (il "reasoning" già inoltrato via on_reasoning/hunt_reasoning è
_PREVIEW_CHARS = 600


def _preview(text: str | None, limit: int = _PREVIEW_CHARS) -> str | None:
    if text is None:
        return None
    text = str(text)
    if len(text) <= limit:
        return text
    return text[:limit] + f"... [troncato, {len(text)} caratteri totali]"


def _extract_tool_call_from_text(
    text: str | None, tool_names: set[str] | None
) -> dict | None:
    
    if not text or not tool_names:
        return None
    candidates: list[tuple[int, int]] = []
    depth = 0
    start = -1
    in_string = False
    escape = False
    for i, ch in enumerate(text):
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif depth == 0:
            if ch in "{[":
                depth = 1
                start = i
        elif ch in "{[":
            depth += 1
        elif ch in "}]":
            depth -= 1
            if depth == 0:
                candidates.append((start, i + 1))
    best: dict | None = None
    for span_start, span_end in candidates:
        try:
            parsed = json.loads(text[span_start:span_end])
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(parsed, list):
            if len(parsed) != 1 or not isinstance(parsed[0], dict):
                continue
            parsed = parsed[0]
        if not isinstance(parsed, dict):
            continue
        name = parsed.get("name")
        arguments = parsed.get("arguments")
        if isinstance(parsed.get("function"), dict):
            name = name if name is not None else parsed["function"].get("name")
            arguments = (
                arguments
                if arguments is not None
                else parsed["function"].get("arguments")
            )
        if name not in tool_names:
            continue
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments)
            except (json.JSONDecodeError, ValueError):
                continue
        if not isinstance(arguments, dict):
            continue
        best = {"name": name, "arguments": arguments}
    return best


def _is_tool_call_parse_truncation(exc: Exception) -> bool:
    message = str(exc)
    return (
        "error parsing tool call" in message
        and "unexpected end of JSON input" in message
    )


def _is_tool_call_malformed_json(exc: Exception) -> bool:
    message = str(exc)
    if "error parsing tool call" not in message:
        return False
    if _is_tool_call_parse_truncation(exc):
        return False
    return (
        "invalid character" in message
        or "cannot unmarshal" in message
        or "looking for beginning" in message
    )


def _normalize_provider(provider: str | None) -> str:
    value = (provider if provider is not None else getattr(settings, "llm_provider", "ollama"))
    value = str(value).strip().lower()
    if value in ("llama", "llamacpp", "llama.cpp", "llama-cpp"):
        return "llamacpp"
    return value or "ollama"


def _vary_sampling_for_json_retry(kwargs: dict, attempt: int) -> None:
    import random

    # repeat_penalty e' supportato solo da llama.cpp come parametro top-level
    # (inviato via extra_body): lo azzero solo se gia' presente.
    extra = kwargs.get("extra_body")
    if isinstance(extra, dict) and "repeat_penalty" in extra:
        extra["repeat_penalty"] = 1.0
    kwargs["seed"] = random.randint(1, 2**31 - 1)
    base_temp = kwargs.get("temperature")
    if isinstance(base_temp, (int, float)):
        kwargs["temperature"] = min(0.7, max(base_temp, 0.0) + 0.1 * attempt)


class LLMReasoningLoopError(RuntimeError):
    def __init__(self, reason: str, reasoning_chars: int) -> None:
        super().__init__(
            f"Loop di ripetizione nel reasoning rilevato dopo {reasoning_chars} caratteri "
            f"({reason}): generazione interrotta."
        )
        self.reason = reason
        self.reasoning_chars = reasoning_chars


class LLMOutputTruncatedError(RuntimeError):
    def __init__(self, finish_reason: str) -> None:
        super().__init__(
            f"Output troncato dal tetto di generazione "
            f"(finish_reason={finish_reason!r}): risposta rifiutata, "
            "mai accettata come valida."
        )
        self.finish_reason = finish_reason


class LLMContextOverflowError(RuntimeError):
    def __init__(self, role: str, num_ctx: int, est_tokens: int, reserve: int) -> None:
        super().__init__(
            f"Prompt stimato ({est_tokens} token) + riserva di generazione "
            f"({reserve} token) supera il num_ctx del ruolo '{role}' "
            f"({num_ctx} token) anche dopo la compressione della cronologia: "
            "chiamata rifiutata prima dell'invio. Alza il num_ctx del profilo "
            "o riduci l'input (istruzione più mirata / risultati più piccoli)."
        )
        self.role = role
        self.num_ctx = num_ctx
        self.est_tokens = est_tokens
        self.reserve = reserve


def _estimate_prompt_tokens(messages: list[dict], tools: list[dict] | None) -> int:
    chars = len(json.dumps(messages, default=str, ensure_ascii=False))
    if tools:
        chars += len(json.dumps(tools, default=str, ensure_ascii=False))
    per_token = max(1.0, getattr(settings, "llm_context_chars_per_token", 4.0))
    return int(math.ceil(chars / per_token))


_SIGNAL_RES: list[re.Pattern] = [
    re.compile(p, re.IGNORECASE)
    for p in getattr(settings, "llm_context_signal_patterns", ())
] or [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"eval\s*\(", r"innerHTML", r"apiKey|api_key|apikey",
        r"secret|token|password|bearer", r"https?://[A-Za-z0-9.\-]+",
    )
]


_COMPRESSED_NOTE = (
    "richiedibile per intero con read_output_file (file in app/outputs) "
    "o rieseguendo il tool originario]"
)



def _extract_output_files_section(content: str) -> str | None:
    try:
        parsed = json.loads(content)
    except (json.JSONDecodeError, ValueError):
        parsed = None
    if isinstance(parsed, dict) and "output_files" in parsed:
        try:
            return json.dumps(
                parsed["output_files"], indent=2, ensure_ascii=False, default=str
            )
        except (TypeError, ValueError):
            return None
    marker = content.rfind('"output_files"')
    if marker < 0:
        return None
    return content[marker:]


def _has_heuristic_signal(text: str) -> bool:
    return any(p.search(text) for p in _SIGNAL_RES)


def _compress_history_for_fit(messages: list[dict]) -> bool:
    k = max(3, getattr(settings, "llm_context_sliding_window_k", 3))
    tool_indices = [i for i, m in enumerate(messages) if m.get("role") == "tool"]
    integral_window = set(tool_indices[-k:])
    changed = False
    for i in tool_indices:
        if i in integral_window:
            continue
        content = messages[i].get("content") or ""
        if len(content) < 200:
            continue
        name = messages[i].get("name") or "tool_result"
        # esplicito. Il resto del result (stdout, summary, note) sparisce:
        of_section = _extract_output_files_section(content)
        hard_cap = max(
            500,
            int(getattr(settings, "llm_context_compressed_result_max_chars", 2000)),
        )
        if of_section is not None:
            of_cap = min(
                max(500, getattr(settings, "llm_context_output_files_max_chars", 6000)),
                hard_cap,
            )
            if len(of_section) > of_cap:
                omitted_of = len(of_section) - of_cap
                of_section = (
                    of_section[:of_cap]
                    + f"\n[...output_files TRONCATO: {omitted_of} caratteri omessi su "
                    f"{len(of_section)} totali; file integrale in app/outputs, "
                    "leggibile con read_output_file]"
                )
            messages[i]["content"] = (
                f"[{name} compresso per limite di contesto: {len(content)} caratteri "
                f"originali, sezioni non-output omesse. Sezione output_files "
                f"PRESERVATA sotto (file in app/outputs, anche leggibili con "
                f"read_output_file)]:\n{of_section}"
            )
            changed = True
            continue
        if _has_heuristic_signal(content):
            if len(content) <= hard_cap:
                continue
            omitted = len(content) - hard_cap
            messages[i]["content"] = (
                content[:hard_cap]
                + f"\n[...{name} TRONCATO: {omitted} caratteri omessi su "
                f"{len(content)} totali (segnali euristici preservati in parte); "
                "result integrale in app/outputs / rieseguendo il tool]"
            )
            changed = True
            continue
        messages[i]["content"] = (
            f"[{name} compresso per limite di contesto: 0 segnali euristici, "
            f"{len(content)} caratteri - {_COMPRESSED_NOTE}"
        )
        changed = True
    return changed


class _ReasoningLoopGuard:
    def __init__(
        self,
        max_chars: int,
        line_prefix_chars: int,
        min_occurrences: int,
        min_line_chars: int = 0,
    ) -> None:
        self._max_chars = max_chars
        self._line_prefix_chars = line_prefix_chars
        self._min_occurrences = min_occurrences
        self._min_line_chars = min_line_chars
        self._total_chars = 0
        self._line_buffer = ""
        self._prefix_counts: dict[str, int] = {}

    def feed(self, piece: str) -> None:
        self._total_chars += len(piece)
        if self._max_chars and self._total_chars > self._max_chars:
            raise LLMReasoningLoopError("tetto di caratteri superato", self._total_chars)

        self._line_buffer += piece
        while "\n" in self._line_buffer:
            line, self._line_buffer = self._line_buffer.split("\n", 1)
            self._register_line(line)

    def _register_line(self, line: str) -> None:
        normalized = " ".join(line.strip().split())
        if len(normalized) < self._min_line_chars:
            # (vedi docstring/LLM_REASONING_REPEAT_MIN_LINE_CHARS in
            return
        prefix = normalized[: self._line_prefix_chars]
        if not prefix:
            return
        count = self._prefix_counts.get(prefix, 0) + 1
        self._prefix_counts[prefix] = count
        if count >= self._min_occurrences:
            raise LLMReasoningLoopError(
                f"prefisso di riga ripetuto {count} volte: {prefix!r}", self._total_chars
            )


class LLMClient:
    def __init__(
        self,
        model: str,
        request_timeout_seconds: int,
        num_ctx: int | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
        temperature: float | None = None,
        provider: str | None = None,
        role: str = "unknown",
        priority: str = HIGH_PRIORITY,
        # con un modello reasoning (qwen3 thinking) i token di pensiero
        # guardia fail-closed su finish_reason=="length" qui sotto resta
        soft_compress_ratio: float | None = None,
        num_predict: int | None = None,
    ) -> None:
        self._client = OpenAI(
            base_url=base_url or settings.llm_base_url,
            api_key=(api_key or settings.llm_api_key) or "not-set",
            timeout=request_timeout_seconds,
        )
        self.model = model
        self.num_ctx = num_ctx
        self.temperature = temperature if temperature is not None else settings.llm_temperature
        self.provider = _normalize_provider(provider)
        self.role = role
        if priority not in _VALID_PRIORITIES:
            raise ValueError(
                f"priority deve essere {HIGH_PRIORITY!r} o {LOW_PRIORITY!r}, "
                f"ricevuto {priority!r} (client role={role!r})"
            )
        self.priority = priority
        self.num_predict = num_predict
        if soft_compress_ratio is not None and not (0.0 < soft_compress_ratio <= 1.0):
            raise ValueError(
                f"soft_compress_ratio deve essere fra 0 e 1, ricevuto "
                f"{soft_compress_ratio!r} (client role={role!r})"
            )
        self.soft_compress_ratio = soft_compress_ratio

    @staticmethod
    def _structured_request_unsupported(exc: Exception) -> bool:
        status = getattr(exc, "status_code", None)
        if status in (400, 404, 422, 501):
            return True
        name = type(exc).__name__.lower()
        if "badrequest" in name or "unprocessable" in name:
            return True
        text = str(exc).lower()
        return "response_format" in text or "json_schema" in text or "format" in text and "400" in text

    def _apply_structured_output(
        self,
        kwargs: dict,
        *,
        json_mode: bool,
        json_schema: dict | None,
    ) -> str:
        mode = str(getattr(settings, "llm_structured_output_mode", "json_object")).lower()
        if mode == "off":
            return "off"
        if json_schema is not None and mode == "json_schema":
            kwargs["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "hackfred_slot_output",
                    "schema": json_schema,
                    "strict": False,
                },
            }
            return "json_schema"
        if json_mode or json_schema is not None:
            kwargs["response_format"] = {"type": "json_object"}
            return "json_object"
        return "off"

    def _degrade_structured_output(self, kwargs: dict, level: str) -> str:
        if level == "json_schema":
            kwargs["response_format"] = {"type": "json_object"}
            return "json_object"
        kwargs.pop("response_format", None)
        return "off"

    def chat(
        self,
        messages: list[dict],
        tools: list[dict] | None = None,
        tool_choice: str | dict = "auto",
        on_reasoning: Callable[[str], None] | None = None,
        temperature: float | None = None,
        seed: int | None = None,
        json_mode: bool = False,
        json_schema: dict | None = None,
    ) -> Any:
        kwargs: dict = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
        }
        if temperature is not None:
            kwargs["temperature"] = temperature
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = tool_choice
        structured_level = self._apply_structured_output(
            kwargs, json_mode=json_mode, json_schema=json_schema
        )
        # Provider-aware parametri di generazione. L'SDK OpenAI invia solo chiavi
        # standard; i parametri Ollama-specifici (num_ctx, repeat_penalty dentro
        # "options") non sono onorati dallo shim OpenAI di Ollama ne' da
        # llama.cpp/OpenAI, e su OpenAI causano HTTP 400. num_ctx resta un
        # guard locale (self.num_ctx) e deve essere allineato al server.
        if self.num_predict is not None:
            if self.provider == "openai":
                kwargs["max_completion_tokens"] = self.num_predict
            else:
                kwargs["max_tokens"] = self.num_predict
        if seed is not None:
            kwargs["seed"] = seed
        # repeat_penalty e' supportato solo da llama.cpp come parametro top-level.
        # Va passato via extra_body perche' l'SDK OpenAI non accetta chiavi
        # sconosciute come kwargs tipizzati (verrebbero rifiutate lato client).
        if self.provider == "llamacpp":
            kwargs.setdefault("extra_body", {})["repeat_penalty"] = settings.llm_repeat_penalty

        num_ctx = self.num_ctx or int(getattr(settings, "llm_default_num_ctx", 8192))
        reserve = self.num_predict or int(
            getattr(settings, "llm_generation_reserve_tokens", 2048)
        )
        est_tokens = _estimate_prompt_tokens(messages, tools)
        if self.soft_compress_ratio is not None:
            soft_limit = int(num_ctx * self.soft_compress_ratio)
            while est_tokens > soft_limit:
                if not _compress_history_for_fit(messages):
                    break
                est_tokens = _estimate_prompt_tokens(messages, tools)
        while est_tokens + reserve > num_ctx:
            if not _compress_history_for_fit(messages):
                break
            est_tokens = _estimate_prompt_tokens(messages, tools)
        if est_tokens + reserve > num_ctx:
            emit_event({
                "type": "llm_context_overflow",
                "role": self.role,
                "model": self.model,
                "num_ctx": num_ctx,
                "prompt_tokens_est": est_tokens,
                "generation_reserve_tokens": reserve,
                "message_count": len(messages),
                "ts": time.time(),
            })
            raise LLMContextOverflowError(self.role, num_ctx, est_tokens, reserve)

        call_id = f"llmcall_{uuid.uuid4().hex[:10]}"
        _count_hunt_llm_call(self.role)
        last_message = messages[-1] if messages else {}
        emit_event({
            "type": "llm_call_start",
            "call_id": call_id,
            "role": self.role,
            "model": self.model,
            "message_count": len(messages),
            "last_message_role": last_message.get("role"),
            "last_message_preview": _preview(last_message.get("content")),
            "tool_names": [
                t.get("function", {}).get("name") for t in (tools or []) if isinstance(t, dict)
            ],
            "streaming": on_reasoning is not None,
            "ts": time.time(),
        })

        started_at = time.time()
        try:
            with llm_priority_slot(self.priority):
                response = self._create_with_loop_retry(kwargs, on_reasoning, call_id)
        except Exception as exc:  # noqa: BLE001
            if structured_level != "off" and self._structured_request_unsupported(exc):
                previous_level = structured_level
                structured_level = self._degrade_structured_output(kwargs, structured_level)
                emit_event({
                    "type": "llm_structured_output_unsupported",
                    "call_id": call_id,
                    "role": self.role,
                    "model": self.model,
                    "from_level": previous_level,
                    "to_level": structured_level,
                    "error": _preview(str(exc), 300),
                    "ts": time.time(),
                })
                try:
                    with llm_priority_slot(self.priority):
                        response = self._create_with_loop_retry(
                            kwargs, on_reasoning, call_id
                        )
                except Exception as retry_exc:  # noqa: BLE001
                    emit_event({
                        "type": "llm_call_error",
                        "call_id": call_id,
                        "role": self.role,
                        "model": self.model,
                        "elapsed_seconds": round(time.time() - started_at, 3),
                        "error_type": type(retry_exc).__name__,
                        "error": _preview(str(retry_exc), 800),
                        "ts": time.time(),
                    })
                    raise
            else:
                emit_event({
                    "type": "llm_call_error",
                    "call_id": call_id,
                    "role": self.role,
                    "model": self.model,
                    "elapsed_seconds": round(time.time() - started_at, 3),
                    "error_type": type(exc).__name__,
                    "error": _preview(str(exc), 800),
                    "ts": time.time(),
                })
                raise

        # llm_finish_reason_missing quando NON c'è reidratazione).
        self._maybe_rehydrate_tool_call_from_text(response, tools)
        self._emit_call_end(call_id, response, started_at, num_ctx, est_tokens)
        # PROMPT 5 5.6: osservabilità del finish_reason nullo (vedi il
        # metodo): DOPO la telemetria di llm_call_end, non prima, e SENZA
        # al solo finish_reason=="length").
        self._maybe_emit_finish_reason_missing(response)
        return response

    def _reasoning_as_content_fallback(self, response: Any) -> None:
        if not response or not getattr(response, "choices", None):
            return
        message = response.choices[0].message
        if getattr(message, "tool_calls", None):
            return
        if (getattr(message, "content", None) or "").strip():
            return
        reasoning = (
            getattr(message, "reasoning_content", None)
            or getattr(message, "reasoning", None)
            or ""
        )
        if not reasoning.strip():
            return
        message.content = reasoning
        logger.warning(
            "llm_client[%s]: message.content vuota ma reasoning presente (%d caratteri) "
            "- reasoning promosso a content (backend gpt-oss/qwen3 via Ollama che "
            "emettono la risposta finale nel canale reasoning)",
            self.role, len(reasoning),
        )
        emit_event({
            "type": "llm_reasoning_as_content_fallback",
            "role": self.role,
            "model": self.model,
            "reasoning_chars": len(reasoning),
            "ts": time.time(),
        })

    def _create_with_loop_retry(
        self, kwargs: dict, on_reasoning: Callable[[str], None] | None, call_id: str
    ) -> Any:
        
        if on_reasoning is None:
            malformed_max = max(0, getattr(settings, "llm_tool_call_malformed_max_retries", 3))
            malformed_try = 0
            while True:
                try:
                    response = self._client.chat.completions.create(**kwargs)
                    break
                except Exception as exc:  # noqa: BLE001
                    if not _is_tool_call_malformed_json(exc) or malformed_try >= malformed_max:
                        raise
                    malformed_try += 1
                    _vary_sampling_for_json_retry(kwargs, malformed_try)
                    if malformed_try == malformed_max and kwargs.get("tool_choice") == "required":
                        kwargs["tool_choice"] = "auto"
                    emit_event({
                        "type": "llm_tool_call_json_malformed",
                        "call_id": call_id,
                        "role": self.role,
                        "model": self.model,
                        "attempt": malformed_try,
                        "max_retries": malformed_max,
                        "ts": time.time(),
                    })
            finish_reason = (
                getattr(response.choices[0], "finish_reason", None)
                if response.choices
                else None
            )
            if finish_reason == "length":
                emit_event({
                    "type": "llm_output_truncated",
                    "call_id": call_id,
                    "role": self.role,
                    "model": self.model,
                    "attempt": 1,
                    "max_retries": 0,
                    "ts": time.time(),
                })
                raise LLMOutputTruncatedError(finish_reason)
            self._reasoning_as_content_fallback(response)
            return response

        max_retries = max(0, settings.llm_reasoning_loop_max_retries)
        # fenomeni (loop di reasoning vs tetto di generazione) si calibrano
        max_truncated_retries = max(0, getattr(settings, "llm_output_truncated_max_retries", 2))
        attempt = 0
        truncated_attempts = 0
        malformed_max = max(0, getattr(settings, "llm_tool_call_malformed_max_retries", 3))
        malformed_attempts = 0
        while True:
            try:
                candidate = self._chat_streaming_with_reasoning(kwargs, on_reasoning)
            except LLMReasoningLoopError as exc:
                emit_event({
                    "type": "llm_reasoning_loop_detected",
                    "call_id": call_id,
                    "role": self.role,
                    "model": self.model,
                    "attempt": attempt + 1,
                    "max_retries": max_retries,
                    "reason": exc.reason,
                    "reasoning_chars": exc.reasoning_chars,
                    "ts": time.time(),
                })
                on_reasoning(
                    f"\n\n⚠️ [loop di ripetizione nel reasoning rilevato dopo "
                    f"{exc.reasoning_chars} caratteri, generazione interrotta"
                    + (
                        f" - nuovo tentativo ({attempt + 1}/{max_retries})...]"
                        if attempt < max_retries
                        else " - nessun ulteriore tentativo, il turno fallisce qui.]"
                    )
                )
                if attempt >= max_retries:
                    raise
                attempt += 1
                continue

            # tipica è il canale reasoning che consuma la riserva di
            except Exception as exc:  # noqa: BLE001
                if _is_tool_call_malformed_json(exc):
                    if malformed_attempts >= malformed_max:
                        raise
                    malformed_attempts += 1
                    _vary_sampling_for_json_retry(kwargs, malformed_attempts)
                    if (
                        malformed_attempts == malformed_max
                        and kwargs.get("tool_choice") == "required"
                    ):
                        kwargs["tool_choice"] = "auto"
                    emit_event({
                        "type": "llm_tool_call_json_malformed",
                        "call_id": call_id,
                        "role": self.role,
                        "model": self.model,
                        "attempt": malformed_attempts,
                        "max_retries": malformed_max,
                        "ts": time.time(),
                    })
                    on_reasoning(
                        f"\n\n⚠️ [tool call con JSON malformato rifiutato dal "
                        f"provider - rigenero con campionamento diverso "
                        f"({malformed_attempts}/{malformed_max})...]"
                    )
                    continue
                if not _is_tool_call_parse_truncation(exc):
                    raise
                if truncated_attempts >= max_truncated_retries:
                    raise
                if not _compress_history_for_fit(kwargs["messages"]):
                    raise
                truncated_attempts += 1
                emit_event({
                    "type": "llm_tool_call_json_truncated",
                    "call_id": call_id,
                    "role": self.role,
                    "model": self.model,
                    "attempt": truncated_attempts,
                    "max_retries": max_truncated_retries,
                    "history_compressed": True,
                    "ts": time.time(),
                })
                on_reasoning(
                    f"\n\n⚠️ [tool call troncata dal tetto di generazione "
                    f"(JSON incompleto rifiutato da Ollama) - cronologia "
                    f"compressa, nuovo tentativo "
                    f"({truncated_attempts}/{max_truncated_retries})...]"
                )
                continue

            # NUOVO: guardia troncamento sul ramo streaming. Il finish_reason
            # _chat_streaming_with_reasoning); un JSON tagliato a metà non è
            finish_reason = (
                getattr(candidate.choices[0], "finish_reason", None)
                if candidate.choices
                else None
            )
            if finish_reason == "length":
                truncated_attempts += 1
                emit_event({
                    "type": "llm_output_truncated",
                    "call_id": call_id,
                    "role": self.role,
                    "model": self.model,
                    "attempt": truncated_attempts,
                    "max_retries": max_truncated_retries,
                    "ts": time.time(),
                })
                on_reasoning(
                    f"\n\n⚠️ [output troncato dal tetto di generazione "
                    f"(finish_reason=length)"
                    + (
                        f" - nuovo tentativo ({truncated_attempts}/{max_truncated_retries})...]"
                        if truncated_attempts <= max_truncated_retries
                        else " - nessun ulteriore tentativo, il turno fallisce qui.]"
                    )
                )
                if truncated_attempts > max_truncated_retries:
                    raise LLMOutputTruncatedError(finish_reason)
                continue

            return candidate

    def _maybe_rehydrate_tool_call_from_text(
        self, response: Any, tools: list[dict] | None
    ) -> None:
        
        if not response or not getattr(response, "choices", None):
            return
        choice = response.choices[0]
        message = getattr(choice, "message", None)
        if message is None:
            return
        if getattr(message, "tool_calls", None):
            return
        if getattr(choice, "finish_reason", None) is not None:
            # caso osservato (finish_reason nullo + zero tool_call): su
            # una risposta normale (finish_reason="stop"/"tool_calls"/
            return
        tool_names = {
            t.get("function", {}).get("name")
            for t in (tools or [])
            if isinstance(t, dict) and isinstance(t.get("function"), dict)
        }
        content = getattr(message, "content", None) or ""
        extracted = _extract_tool_call_from_text(content, tool_names)
        if extracted is None:
            return
        arguments_json = json.dumps(
            extracted["arguments"], ensure_ascii=False, indent=2
        )
        message.tool_calls = [
            ChatCompletionMessageToolCall(
                id=f"rehydrated_{uuid.uuid4().hex[:10]}",
                type="function",
                function=ToolCallFunction(
                    name=extracted["name"], arguments=arguments_json
                ),
            )
        ]
        choice.finish_reason = "tool_calls"
        logger.warning(
            "llm_client[%s]: tool call '%s' emessa come TESTO dal backend "
            "(finish_reason nullo, zero tool_call, content %d caratteri) - "
            "reidratata deterministicamente nel canale tool_calls, vedi "
            "evento llm_tool_call_rehydrated_from_text",
            self.role, extracted["name"], len(content),
        )
        emit_event({
            "type": "llm_tool_call_rehydrated_from_text",
            "role": self.role,
            "model": self.model,
            "tool_name": extracted["name"],
            "arguments_chars": len(arguments_json),
            "source_content_chars": len(content),
            "original_finish_reason": None,
            "ts": time.time(),
        })

    def _emit_call_end(
        self,
        call_id: str,
        response: Any,
        started_at: float,
        num_ctx: int,
        est_tokens: int,
    ) -> None:
        message = response.choices[0].message if response.choices else None
        finish_reason = getattr(response.choices[0], "finish_reason", None) if response.choices else None
        tool_calls_preview = [
            {
                "name": tc.function.name,
                "arguments_preview": _preview(tc.function.arguments, 400),
            }
            for tc in (getattr(message, "tool_calls", None) or [])
        ]
        usage = getattr(response, "usage", None)
        usage_dict = None
        if usage is not None:
            usage_dict = usage.model_dump() if hasattr(usage, "model_dump") else usage
        emit_event({
            "type": "llm_call_end",
            "call_id": call_id,
            "role": self.role,
            "model": self.model,
            "elapsed_seconds": round(time.time() - started_at, 3),
            "finish_reason": finish_reason,
            "content_preview": _preview(getattr(message, "content", None)) if message else None,
            "tool_calls": tool_calls_preview,
            "usage": usage_dict,
            "num_ctx": num_ctx,
            "prompt_tokens_est": est_tokens,
            "prompt_ctx_ratio_est": round(est_tokens / num_ctx, 3) if num_ctx else None,
            "prompt_tokens_actual": (usage_dict or {}).get("prompt_tokens"),
            "prompt_ctx_ratio": (
                round((usage_dict or {}).get("prompt_tokens") / num_ctx, 3)
                if (usage_dict or {}).get("prompt_tokens") and num_ctx
                else None
            ),
            "ts": time.time(),
        })

    def _maybe_emit_finish_reason_missing(self, response: Any) -> None:
        if not response or not getattr(response, "choices", None):
            return
        choice = response.choices[0]
        finish_reason = getattr(choice, "finish_reason", None)
        message = getattr(choice, "message", None)
        tool_calls = getattr(message, "tool_calls", None) or []
        if finish_reason is not None or tool_calls:
            return
        content = getattr(message, "content", None) or ""
        logger.warning(
            "llm_client[%s]: risposta con finish_reason nullo e zero tool_call "
            "(content %d caratteri) - firma del 'turno piano', vedi evento "
            "llm_finish_reason_missing",
            self.role, len(content),
        )
        emit_event({
            "type": "llm_finish_reason_missing",
            "role": self.role,
            "model": self.model,
            "content_chars": len(content),
            "tool_calls_count": 0,
            "ts": time.time(),
        })

    def _chat_streaming_with_reasoning(
        self, kwargs: dict, on_reasoning: Callable[[str], None]
    ) -> Any:
        
        stream = self._client.chat.completions.create(
            **kwargs, stream=True, stream_options={"include_usage": True}
        )

        content_parts: list[str] = []
        # FIX (bug "conclusa senza sintesi", vedi
        # _reasoning_as_content_fallback): nel ramo streaming il reasoning
        # per sempre dopo l'inoltro a on_reasoning - la message ricostruita
        # sotto non ha alcun campo reasoning_content da cui il fallback
        # il caso content-vuota-senza-tool_call (mai per altro: il reasoning
        reasoning_parts: list[str] = []
        tool_call_chunks: dict[int, dict] = {}
        usage_dict: dict | None = None
        # NUOVO: finish_reason REALE del provider (arriva sull'ultimo chunk
        chunk_finish_reason: str | None = None
        # Guardia anti-loop (vedi _ReasoningLoopGuard/LLMReasoningLoopError
        # sopra e i commenti su LLM_REASONING_* in config.py): alimentata
        # SOLO dai pezzi di reasoning_content/reasoning, mai da delta.content
        loop_guard = _ReasoningLoopGuard(
            max_chars=settings.llm_reasoning_max_chars,
            line_prefix_chars=settings.llm_reasoning_repeat_line_prefix_chars,
            min_occurrences=settings.llm_reasoning_repeat_min_occurrences,
            min_line_chars=settings.llm_reasoning_repeat_min_line_chars,
        )

        try:
            for chunk in stream:
                chunk_usage = getattr(chunk, "usage", None)
                if chunk_usage is not None:
                    usage_dict = (
                        chunk_usage.model_dump() if hasattr(chunk_usage, "model_dump") else chunk_usage
                    )
                if not chunk.choices:
                    continue
                # NUOVO: cattura del finish_reason reale PRIMA di leggere il
                chunk_finish = getattr(chunk.choices[0], "finish_reason", None)
                if chunk_finish:
                    chunk_finish_reason = chunk_finish
                delta = chunk.choices[0].delta

                reasoning_piece = (
                    getattr(delta, "reasoning_content", None)
                    or getattr(delta, "reasoning", None)
                )
                if reasoning_piece:
                    on_reasoning(reasoning_piece)
                    loop_guard.feed(reasoning_piece)
                    reasoning_parts.append(reasoning_piece)

                if delta.content:
                    content_parts.append(delta.content)

                if delta.tool_calls:
                    for tc_delta in delta.tool_calls:
                        slot = tool_call_chunks.setdefault(
                            tc_delta.index, {"id": "", "name": "", "arguments": ""}
                        )
                        if tc_delta.id:
                            slot["id"] = tc_delta.id
                        if tc_delta.function:
                            if tc_delta.function.name:
                                slot["name"] += tc_delta.function.name
                            if tc_delta.function.arguments:
                                slot["arguments"] += tc_delta.function.arguments
        except LLMReasoningLoopError:
            close = getattr(stream, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001
                    pass
            raise

        tool_calls_objs = None
        if tool_call_chunks:
            tool_calls_objs = [
                ChatCompletionMessageToolCall(
                    id=slot["id"],
                    type="function",
                    function=ToolCallFunction(name=slot["name"], arguments=slot["arguments"]),
                )
                for _, slot in sorted(tool_call_chunks.items())
            ]

        # FIX (bug "conclusa senza sintesi", vedi _reasoning_as_content_fallback
        # finale nel canale reasoning lasciando content vuota E non ci sono
        # tool_call, il reasoning accumulato viene promosso a content.
        final_content = "".join(content_parts) or None
        if not final_content and not tool_calls_objs and reasoning_parts:
            final_content = "".join(reasoning_parts)
            logger.warning(
                "llm_client[%s]: stream con content vuota ma reasoning presente "
                "(%d caratteri) - reasoning promosso a content (backend gpt-oss/"
                "qwen3 via Ollama che emettono la risposta finale nel canale "
                "reasoning)",
                self.role, len(final_content),
            )
            emit_event({
                "type": "llm_reasoning_as_content_fallback",
                "role": self.role,
                "model": self.model,
                "reasoning_chars": len(final_content),
                "ts": time.time(),
            })

        message = ChatCompletionMessage(
            role="assistant",
            content=final_content,
            tool_calls=tool_calls_objs,
        )
        # NUOVO: il choice ricostruito porta ora il finish_reason REALE
        choice = types.SimpleNamespace(message=message, finish_reason=chunk_finish_reason)
        return types.SimpleNamespace(choices=[choice], usage=usage_dict)



llm_client_tools = LLMClient(
    model=settings.llm_tools_model,
    request_timeout_seconds=settings.llm_tools_timeout_seconds,
    num_ctx=settings.llm_tools_num_ctx,
    role="tools",
    num_predict=getattr(settings, "llm_tools_num_predict", None),
)

llm_client_analysis = LLMClient(
    model=settings.llm_analysis_model,
    request_timeout_seconds=settings.llm_analysis_timeout_seconds,
    num_ctx=settings.llm_analysis_num_ctx,
    role="analysis",
    num_predict=getattr(settings, "llm_analysis_num_predict", None),
)

llm_client_js_analysis = LLMClient(
    model=settings.llm_js_analysis_model,
    request_timeout_seconds=settings.llm_js_analysis_timeout_seconds,
    num_ctx=settings.llm_js_analysis_num_ctx,
    role="js_analysis",
    num_predict=getattr(settings, "llm_js_analysis_num_predict", None),
)

llm_client_ops_analysis = LLMClient(
    model=settings.llm_ops_analysis_model,
    request_timeout_seconds=settings.llm_ops_analysis_timeout_seconds,
    num_ctx=settings.llm_ops_analysis_num_ctx,
    role="ops_analysis",
    num_predict=getattr(settings, "llm_ops_analysis_num_predict", None),
)

llm_client_hunt = LLMClient(
    model=settings.llm_hunt_model,
    request_timeout_seconds=settings.llm_hunt_timeout_seconds,
    num_ctx=settings.llm_hunt_num_ctx,
    role="hunt",
    soft_compress_ratio=getattr(settings, "hunt_soft_compress_ratio", None),
    num_predict=getattr(settings, "llm_hunt_num_predict", None),
)

llm_client_payload = LLMClient(
    model=settings.llm_payload_model,
    request_timeout_seconds=settings.llm_payload_timeout_seconds,
    num_ctx=settings.llm_payload_num_ctx,
    temperature=settings.llm_payload_temperature,
    role="payload",
    num_predict=getattr(settings, "llm_payload_num_predict", None),
)

llm_client_curation = LLMClient(
    model=settings.llm_curation_model,
    request_timeout_seconds=settings.llm_curation_timeout_seconds,
    num_ctx=settings.llm_curation_num_ctx,
    role="curation",
    priority=LOW_PRIORITY,
    num_predict=getattr(settings, "llm_curation_num_predict", None),
)

llm_client_fast_capture = LLMClient(
    model=settings.llm_fast_capture_model,
    request_timeout_seconds=settings.llm_fast_capture_timeout_seconds,
    num_ctx=settings.llm_fast_capture_num_ctx,
    role="fast_capture",
    priority=LOW_PRIORITY,
    num_predict=getattr(settings, "llm_fast_capture_num_predict", None),
)

llm_client_verdict = LLMClient(
    model=settings.llm_verdict_model,
    request_timeout_seconds=settings.llm_verdict_timeout_seconds,
    num_ctx=settings.llm_verdict_num_ctx,
    temperature=settings.llm_verdict_temperature,
    role="verdict",
    num_predict=getattr(settings, "llm_verdict_num_predict", None),
)

llm_client_micro_judge = LLMClient(
    model=settings.llm_micro_judge_model,
    request_timeout_seconds=settings.llm_micro_judge_timeout_seconds,
    num_ctx=settings.llm_micro_judge_num_ctx,
    temperature=settings.llm_micro_judge_temperature,
    role="micro_judge",
    num_predict=getattr(settings, "llm_micro_judge_num_predict", None),
)

llm_client = llm_client_tools
