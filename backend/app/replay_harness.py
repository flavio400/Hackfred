from __future__ import annotations

import concurrent.futures
import logging
import statistics
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from . import (
    browser_execution,
    browser_payload_instantiation,
    kill_switch,
    out_of_band_callback,
    payload_instantiation,
    planner,
    sqlmap_output_parser,
    technique_library,
    verdict,
)

from app.tools import offensive
from .authorization import is_host_in_scope
from .config import settings
from .models import Chain, ChainStatus, CapabilityNode, HopVerificationOutcome, ReplayLogEntry
from .store import store

logger = logging.getLogger("hackfred.replay_harness")

# principio di on_reasoning in hunt_agent.py). Nessun comportamento
ChainEventCallback = Callable[[dict], None]


def _emit(on_event: Optional[ChainEventCallback], event: dict) -> None:
    if on_event is None:
        return
    try:
        on_event(event)
    except Exception:  # noqa: BLE001
        logger.exception("execute_chain: on_event ha sollevato un'eccezione, ignorata")


@dataclass
class ChainResult:
    chain_id: str
    entries: list[ReplayLogEntry] = field(default_factory=list)
    completed: bool = True
    stop_reason: Optional[str] = None
    break_hop_index: Optional[int] = None
    break_detail: Optional[dict] = None

    @property
    def hop_count(self) -> int:
        return len(self.entries)


def _node_by_id(chain: Chain, node_id: str) -> Optional[CapabilityNode]:
    return next((n for n in chain.nodes if n.id == node_id), None)


def _extract_host(url: str) -> Optional[str]:
    try:
        parsed = urlparse(url)
        if not parsed.hostname and url and "://" not in url:
            parsed = urlparse("//" + url)
    except ValueError:
        return None
    return parsed.hostname


# ricade nel fallback "non supportato" sotto - fail-closed, non un bug.
# un bug: quella funzione valuta solo risposte HTTP sincrone, un
# qualunque richiesta, stop_reason "unsupported_hop_configuration").
_SUPPORTED_VERIFICATION_TYPES = {
    "status_code",
    "body_contains",
    "body_regex",
    "header_present",
    "header_absent",
    "diff_between_requests",
    "out_of_band_callback",
}

_SIMPLE_DETERMINISTIC_VERIFICATION_TYPES = {
    "status_code",
    "body_contains",
    "body_regex",
    "header_present",
    "header_absent",
}


def _parse_header_expected(expected: str) -> tuple[str, str]:
    name, sep, pattern = expected.partition(":")
    name = name.strip()
    pattern = pattern.strip()
    if not sep or not pattern:
        return name, "*"
    return name, pattern


def _find_header_value(headers: Optional[dict], name: str) -> Optional[str]:
    if not headers:
        return None
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def _evaluate_verification(
    verification: "technique_library.Verification", response: dict
) -> tuple[bool, str]:
    
    import re as _re

    vtype = verification.type
    expected = verification.expected
    body = response.get("body") or ""

    if vtype == "status_code":
        wanted = {s.strip() for s in expected.split(",") if s.strip()}
        actual = str(response.get("status_code"))
        if actual in wanted:
            return True, f"status_code {actual} in {sorted(wanted)}"
        return False, f"status_code atteso in {sorted(wanted)}, osservato {actual}"

    if vtype == "body_contains":
        if expected in body:
            return True, f"body contiene {expected!r}"
        return False, f"body NON contiene {expected!r}"

    if vtype == "body_regex":
        try:
            match = _re.search(expected, body) is not None
        except _re.error as exc:
            return False, f"regex di verifica non valida ({expected!r}): {exc}"
        if match:
            return True, f"body soddisfa la regex {expected!r}"
        return False, f"body NON soddisfa la regex {expected!r}"

    if vtype == "header_present":
        header_name, pattern = _parse_header_expected(expected)
        value = _find_header_value(response.get("headers"), header_name)
        if technique_library._pattern_matches(pattern, value):
            return True, f"header {header_name!r} presente con valore conforme a {pattern!r} (osservato: {value!r})"
        return False, f"header {header_name!r} assente o valore non conforme a {pattern!r} (osservato: {value!r})"

    if vtype == "header_absent":
        header_name, pattern = _parse_header_expected(expected)
        value = _find_header_value(response.get("headers"), header_name)
        if not technique_library._pattern_matches(pattern, value):
            return True, f"header {header_name!r} assente o valore non conforme a {pattern!r} (osservato: {value!r})"
        return False, f"header {header_name!r} presente con valore conforme a {pattern!r} (osservato: {value!r}), atteso assente"

    return False, f"verification.type {vtype!r} non supportato da replay_harness"


def _evaluate_sqlmap_injectable_verification(
    technique: "technique_library.Technique", tool_result: dict
) -> tuple[bool, str, Optional[dict]]:
    
    if not isinstance(tool_result, dict):
        return (
            False,
            f"tool_result non interpretabile (atteso dict, ricevuto {type(tool_result).__name__})",
            None,
        )

    stub = SimpleNamespace(
        ok=bool(tool_result.get("ok", False)),
        stdout=tool_result.get("stdout") or "",
    )
    parsed = sqlmap_output_parser.parse_sqlmap_output(stub)
    parsed_dump = parsed.model_dump()

    if not parsed.executed:
        return (
            False,
            "sqlmap non ha prodotto un esito valutabile (timeout/kill-switch/crash) - "
            "verifica NON raggiunta, non un esito negativo di merito",
            parsed_dump,
        )

    if parsed.injectable:
        params = ", ".join(p.parameter for p in parsed.parameters) or "n/d"
        return True, f"sqlmap ha identificato parametro/i iniettabile/i: {params}", parsed_dump
    return False, "sqlmap non ha identificato nessun parametro iniettabile", parsed_dump


def _evaluate_tool_verification(
    technique: "technique_library.Technique", tool_result: dict
) -> tuple[bool, str]:
    
    import re as _re

    verification = technique.verification
    vtype = verification.type
    expected = verification.expected

    if vtype == "tool_sqlmap_injectable":
        if technique.tool_invocation is None or technique.tool_invocation.tool_name != "sqlmap":
            observed = (
                technique.tool_invocation.tool_name
                if technique.tool_invocation is not None
                else None
            )
            return False, (
                "verification.type=='tool_sqlmap_injectable' richiede "
                f"tool_invocation.tool_name=='sqlmap' (osservato: {observed!r}) - "
                "errore di autoring della tecnica, non un fallimento dell'hop"
            )
        passed, detail, _parsed_dump = _evaluate_sqlmap_injectable_verification(technique, tool_result)
        return passed, detail

    if not isinstance(tool_result, dict):
        return False, f"tool_result non interpretabile (atteso dict, ricevuto {type(tool_result).__name__})"

    stdout = tool_result.get("stdout")
    stderr = tool_result.get("stderr")
    if stdout is None and stderr is None:
        return False, "tool_result privo sia di stdout sia di stderr: output non interpretabile"
    combined_output = (stdout or "") + (stderr or "")

    if vtype == "tool_output_contains":
        if expected in combined_output:
            return True, f"output del tool contiene {expected!r}"
        return False, f"output del tool NON contiene {expected!r}"

    if vtype == "tool_output_regex":
        try:
            match = _re.search(expected, combined_output) is not None
        except _re.error as exc:
            return False, f"regex di verifica non valida ({expected!r}): {exc}"
        if match:
            return True, f"output del tool soddisfa la regex {expected!r}"
        return False, f"output del tool NON soddisfa la regex {expected!r}"

    if vtype == "tool_exit_code":
        returncode = tool_result.get("returncode")
        if not isinstance(returncode, int):
            return False, f"returncode assente o non interpretabile (osservato: {returncode!r})"
        wanted = {s.strip() for s in expected.split(",") if s.strip()}
        actual = str(returncode)
        if actual in wanted:
            return True, f"returncode {actual} in {sorted(wanted)}"
        return False, f"returncode atteso in {sorted(wanted)}, osservato {actual}"

    return False, f"verification.type {vtype!r} non supportato da _evaluate_tool_verification (non e' un tipo tool-backed)"


_BROWSER_EVENT_SOURCES = frozenset(
    {"console", "pageerror", "dialog", "network_request", "dom_mutation"}
)


def _browser_event_haystack(event: dict) -> str:
    source = event.get("source")
    if source in ("console", "pageerror"):
        return str(event.get("text") or "")
    if source == "dialog":
        return f"{event.get('dialog_type') or ''} {event.get('message') or ''}"
    if source == "network_request":
        return f"{event.get('method') or ''} {event.get('url') or ''}"
    if source == "dom_mutation":
        added = event.get("added") or []
        removed = event.get("removed") or []
        return " ".join([*added, *removed])
    return ""


def _evaluate_browser_verification(
    verification: "technique_library.Verification", browser_response: dict
) -> tuple[bool, str]:
    
    import re as _re

    vtype = verification.type
    if vtype != "dom_event_observed":
        return False, (
            f"verification.type {vtype!r} non supportato da "
            "_evaluate_browser_verification (non e' dom_event_observed)"
        )

    expected = verification.expected or ""
    if ":" not in expected:
        return False, (
            f"verification.expected {expected!r} non nel formato "
            "'<source>:<regex>' atteso per dom_event_observed"
        )
    source, _, pattern = expected.partition(":")
    source = source.strip()
    if source not in _BROWSER_EVENT_SOURCES:
        return False, (
            f"source {source!r} non fra quelli osservabili "
            f"({sorted(_BROWSER_EVENT_SOURCES)})"
        )

    if not isinstance(browser_response, dict):
        return False, (
            "browser_response non interpretabile (atteso dict, ricevuto "
            f"{type(browser_response).__name__})"
        )
    events = browser_response.get("events")
    if not isinstance(events, list):
        return False, "nessun evento browser disponibile per la verifica (events assente o non valido)"

    try:
        compiled = _re.compile(pattern)
    except _re.error as exc:
        return False, f"regex di verifica non valida ({pattern!r}): {exc}"

    for ev in events:
        if not isinstance(ev, dict) or ev.get("type") != "dom_event" or ev.get("source") != source:
            continue
        haystack = _browser_event_haystack(ev)
        if compiled.search(haystack):
            return True, f"evento {source!r} osservato, {haystack!r} soddisfa {pattern!r}"

    return False, f"nessun evento {source!r} osservato che soddisfi {pattern!r}"


def _evaluate_hop_verification(technique: "technique_library.Technique", result: dict) -> tuple[bool, str]:
    if technique.execution_kind == "tool":
        return _evaluate_tool_verification(technique, result)
    if technique.execution_kind == "browser":
        return _evaluate_browser_verification(technique.verification, result)
    return _evaluate_verification(technique.verification, result)


_SUPPORTED_DIFF_EXPECTED = {
    "anomalia_sospetta",
    "identity_changed",
    "status_code_changed",
    "status_code_unchanged",
    "body_differs",
    "body_identical",
}


def _evaluate_diff_verification(expected: str, diff_result: dict) -> tuple[bool, str]:
    key = (expected or "").strip()
    if key not in _SUPPORTED_DIFF_EXPECTED:
        return False, (
            f"verification.expected {key!r} non supportato per "
            f"diff_between_requests (ammessi: {sorted(_SUPPORTED_DIFF_EXPECTED)})"
        )

    if key == "anomalia_sospetta":
        found = diff_result.get("anomalia_sospetta")
        if found:
            return True, f"anomalia rilevata: {found}"
        return False, "nessuna anomalia rilevata dal confronto baseline/variant"

    if key == "identity_changed":
        signals = diff_result.get("semantic_signals") or {}
        if signals.get("identity_changed"):
            return True, "identity_changed=True"
        return False, "identity_changed=False"

    if key == "status_code_changed":
        if diff_result.get("status_code_changed"):
            return True, "status_code_changed=True"
        return False, f"status_code_changed={diff_result.get('status_code_changed')!r}"

    if key == "status_code_unchanged":
        if diff_result.get("status_code_changed") is False:
            return True, "status_code_changed=False"
        return False, f"status_code_changed={diff_result.get('status_code_changed')!r}, atteso False"

    if key == "body_differs":
        if (diff_result.get("diff") or "").strip():
            return True, "diff del body non vuoto"
        return False, "diff del body vuoto"

    if not (diff_result.get("diff") or "").strip():
        return True, "diff del body vuoto"
    return False, "diff del body non vuoto"


_MIN_CONCURRENT_DUPLICATE_SUCCESSES = 2

_CONCURRENT_SHOT_BARRIER_TIMEOUT_SECONDS = 30.0


def _fire_concurrent_shots(request: dict, count: int) -> list[dict]:
    barrier = threading.Barrier(count)

    def _one_shot() -> dict:
        try:
            barrier.wait(timeout=_CONCURRENT_SHOT_BARRIER_TIMEOUT_SECONDS)
        except threading.BrokenBarrierError:
            logger.warning(
                "_fire_concurrent_shots: barrier rotta entro %.1fs, invio comunque "
                "(finestra di concorrenza potenzialmente degradata)",
                _CONCURRENT_SHOT_BARRIER_TIMEOUT_SECONDS,
            )
        try:
            response = offensive.send_crafted_request(
                method=request["method"],
                url=request["url"],
                headers=request["headers"],
                body=request["body"],
            )
        except Exception as exc:  # noqa: BLE001 - un thread del pool non deve mai propagare, solo riportare
            response = {"ok": False, "error": f"eccezione nel thread di invio concorrente: {exc}"}
        response = dict(response)
        response["_shot_completed_at"] = time.time()
        return response

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=count, thread_name_prefix="hackfred-race-shot"
    ) as pool:
        futures = [pool.submit(_one_shot) for _ in range(count)]
        return [f.result() for f in futures]


def _evaluate_concurrent_duplicate_verification(
    expected: str, shot_responses: list[dict]
) -> tuple[bool, str, int]:
    
    per_shot_check = SimpleNamespace(type="body_regex", expected=expected)
    matches = 0
    for shot in shot_responses:
        if not shot.get("ok"):
            continue
        shot_passed, _ = _evaluate_verification(per_shot_check, shot)
        if shot_passed:
            matches += 1

    total = len(shot_responses)
    passed = matches >= _MIN_CONCURRENT_DUPLICATE_SUCCESSES
    if passed:
        return (
            True,
            (
                f"{matches}/{total} richieste concorrenti hanno soddisfatto il criterio di "
                f"successo per-shot ({expected!r}) - doppio consumo della risorsa one-time "
                f"confermato (soglia: {_MIN_CONCURRENT_DUPLICATE_SUCCESSES})"
            ),
            matches,
        )
    return (
        False,
        (
            f"solo {matches}/{total} richieste concorrenti hanno soddisfatto il criterio di "
            f"successo per-shot ({expected!r}) - nessun doppio consumo osservato "
            f"(servono almeno {_MIN_CONCURRENT_DUPLICATE_SUCCESSES})"
        ),
        matches,
    )




def _timing_margin(baseline_latencies: list[float]) -> tuple[Optional[float], str]:
    method = settings.timing_verification_method
    if method != "stdev_multiplier":
        return None, (
            f"timing_verification_method non riconosciuto in config: {method!r} "
            "(ammesso solo 'stdev_multiplier')"
        )
    if len(baseline_latencies) < 2:
        return None, (
            f"baseline insufficiente per calcolare una soglia affidabile "
            f"({len(baseline_latencies)} campioni validi, ne servono almeno 2)"
        )
    mean = statistics.mean(baseline_latencies)
    stdev = statistics.stdev(baseline_latencies)
    margin = mean + max(
        settings.timing_verification_stdev_multiplier * stdev,
        settings.timing_verification_min_margin_seconds,
    )
    return margin, (
        f"baseline: media={mean:.3f}s stdev={stdev:.3f}s su {len(baseline_latencies)} campioni validi -> "
        f"soglia={margin:.3f}s (moltiplicatore stdev={settings.timing_verification_stdev_multiplier}, "
        f"margine minimo assoluto={settings.timing_verification_min_margin_seconds}s)"
    )


def _evaluate_time_based_verification(
    baseline_responses: list[dict], probe_responses: list[dict]
) -> tuple[str, str, dict]:
    
    baseline_latencies = [r["_latency_seconds"] for r in baseline_responses if r.get("ok")]
    probe_latencies = [r["_latency_seconds"] for r in probe_responses if r.get("ok")]

    margin, margin_detail = _timing_margin(baseline_latencies)
    summary = {
        "margin_seconds": margin,
        "baseline_valid_samples": len(baseline_latencies),
        "probe_valid_samples": len(probe_latencies),
        "anomalous_samples": None,
    }
    if margin is None:
        return "error", margin_detail, summary
    if not probe_latencies:
        return "error", "nessun campione probe valido (tutti falliti a livello di trasporto)", summary

    anomalous_count = sum(1 for lat in probe_latencies if lat >= margin)
    summary["anomalous_samples"] = anomalous_count
    passed = anomalous_count >= settings.timing_verification_min_anomalous_samples
    detail = (
        f"{margin_detail}; probe: {anomalous_count}/{len(probe_latencies)} campioni validi sopra soglia "
        f"(servono almeno {settings.timing_verification_min_anomalous_samples})"
    )
    return ("success" if passed else "failed"), detail, summary


def _timed_sequential_shots(request: dict, count: int) -> tuple[list[dict], bool]:
    results: list[dict] = []
    for _ in range(count):
        if kill_switch.is_stop_requested():
            return results, True
        start = time.perf_counter()
        try:
            response = offensive.send_crafted_request(
                method=request["method"], url=request["url"],
                headers=request["headers"], body=request["body"],
            )
        except Exception as exc:  # noqa: BLE001 - un campione non deve mai far perdere l'intera sequenza
            response = {"ok": False, "error": f"eccezione durante l'invio: {exc}"}
        elapsed = time.perf_counter() - start
        response = dict(response)
        response["_latency_seconds"] = elapsed
        results.append(response)
    return results, False


def _budget_exceeded(chain: Chain, requests_sent: int, started_at: float) -> bool:
    budget = chain.budget
    if budget is None:
        return False
    if budget.max_requests is not None and requests_sent >= budget.max_requests:
        return True
    if budget.max_duration_seconds is not None:
        if (time.time() - started_at) >= budget.max_duration_seconds:
            return True
    return False


def _residual_max_hops(chain: Chain, requests_sent: int) -> Optional[int]:
    budget = chain.budget
    if budget is None or budget.max_requests is None:
        return None
    return max(0, budget.max_requests - requests_sent)


def _oob_wait_deadline_seconds(chain: Chain, started_at: float) -> float:
    budget = chain.budget
    if budget is not None and budget.max_duration_seconds is not None:
        remaining = budget.max_duration_seconds - (time.time() - started_at)
        return max(0.0, remaining)
    return float(getattr(settings, "oob_callback_default_wait_seconds", 30.0))


def _try_reroute_after_hop_failure(
    chain: Chain,
    hop_index: int,
    requests_sent: int,
    failure_reason: str,
    on_event: Optional[ChainEventCallback] = None,
) -> Optional[Chain]:
    
    residual = _residual_max_hops(chain, requests_sent)
    if residual is not None and residual <= 0:
        return None

    alternative = planner.find_reroute_for_failed_hop(
        chain=chain,
        hop_index=hop_index,
        max_hops=residual,
        now=time.time(),
    )
    if alternative is None:
        return None

    snapshot = planner.build_rerouted_chain_snapshot(chain, hop_index, alternative)
    updated_chain = store.reroute_chain_from_hop(
        chain.id,
        nodes=snapshot["nodes"],
        edges=snapshot["edges"],
        technique_ids=snapshot["technique_ids"],
        score=snapshot["score"],
        score_detail=snapshot["score_detail"],
    )
    if updated_chain is None:
        return None

    reroute_entry = ReplayLogEntry(
        chain_id=updated_chain.id,
        hop_index=hop_index,
        request={},
        response={
            "reroute": True,
            "reason": failure_reason,
            "new_technique_ids": alternative.technique_ids,
        },
        timestamp=time.time(),
        verification_outcome=HopVerificationOutcome.REROUTED,
    )
    store.append_replay_log_entry(reroute_entry)
    logger.info(
        "chain %s: hop %s fallito (%s), reroute trovato (%d nuove tecniche)",
        updated_chain.id, hop_index, failure_reason, len(alternative.technique_ids),
    )
    _emit(
        on_event,
        {
            "type": "chain_reroute",
            "chain_id": updated_chain.id,
            "hop_index": hop_index,
            "reason": failure_reason,
            "new_technique_ids": alternative.technique_ids,
        },
    )
    return updated_chain


def execute_chain(
    chain: Chain, on_event: Optional[ChainEventCallback] = None
) -> ChainResult:
    
    entries: list[ReplayLogEntry] = []
    started_at = time.time()
    stop_reason: Optional[str] = None
    break_hop_index: Optional[int] = None
    break_detail: Optional[dict] = None

    store.update_chain_status(chain.id, ChainStatus.EXECUTING)
    _emit(on_event, {"type": "chain_status", "chain_id": chain.id, "status": ChainStatus.EXECUTING.value})

    stop_event = kill_switch.register_stop_handle(chain.id)
    token = kill_switch.set_current_chain_stop_event(stop_event)
    try:
        hop_index = 0
        while hop_index < len(chain.edges):
            edge = chain.edges[hop_index]

            if kill_switch.is_stop_requested():
                stop_reason = "stopped"
                break_hop_index = hop_index
                break

            if _budget_exceeded(chain, requests_sent=len(entries), started_at=started_at):
                stop_reason = "budget_exhausted"
                break_hop_index = hop_index
                break

            technique = technique_library.get_technique(edge.technique_id)
            if technique is None:
                stop_reason = "technique_not_found"
                break_hop_index = hop_index
                break_detail = {"technique_id": edge.technique_id}
                break

            source_node = _node_by_id(chain, edge.source_node_id)
            if source_node is None:
                stop_reason = "technique_not_found"
                break_hop_index = hop_index
                break_detail = {"error": "source_node assente nello snapshot della Chain", "source_node_id": edge.source_node_id}
                break

            if technique.payload_template.legs:
                legs = technique.payload_template.legs

                unsupported_leg = next(
                    (
                        leg
                        for leg in legs
                        if leg.concurrency not in ("sequential", "parallel", "timed_repeat")
                        or (leg.concurrency == "sequential" and leg.repeat != 1)
                        or (leg.concurrency == "parallel" and leg.repeat < 2)
                        or (leg.concurrency == "timed_repeat" and leg.repeat < 2)
                        or (leg.concurrency == "timed_repeat" and leg.role not in ("timing_baseline", "timing_probe"))
                    ),
                    None,
                )
                if unsupported_leg is not None:
                    stop_reason = "unsupported_hop_configuration"
                    break_hop_index = hop_index
                    break_detail = {
                        "error": (
                            "leg con configurazione non supportata: concurrency deve essere "
                            "'sequential' con repeat==1, 'parallel' con repeat>=2 (race condition), "
                            "oppure 'timed_repeat' con repeat>=2 e role in "
                            "('timing_baseline','timing_probe') (verifica time-based) - ogni altra "
                            "combinazione è fail-closed"
                        ),
                        "technique_id": technique.id,
                        "role": unsupported_leg.role,
                        "concurrency": unsupported_leg.concurrency,
                        "repeat": unsupported_leg.repeat,
                    }
                    break

                parallel_legs = [leg for leg in legs if leg.concurrency == "parallel"]
                timed_repeat_legs = [leg for leg in legs if leg.concurrency == "timed_repeat"]
                timing_baseline_legs = [leg for leg in timed_repeat_legs if leg.role == "timing_baseline"]
                timing_probe_legs = [leg for leg in timed_repeat_legs if leg.role == "timing_probe"]

                if len(parallel_legs) > 1:
                    stop_reason = "unsupported_hop_configuration"
                    break_hop_index = hop_index
                    break_detail = {
                        "error": "al massimo una leg con concurrency=='parallel' per hop è supportata in questo passaggio",
                        "technique_id": technique.id,
                    }
                    break

                has_parallel_leg = bool(parallel_legs)
                has_timed_repeat_legs = bool(timed_repeat_legs)

                if has_parallel_leg and has_timed_repeat_legs:
                    stop_reason = "unsupported_hop_configuration"
                    break_hop_index = hop_index
                    break_detail = {
                        "error": (
                            "una leg concurrency=='parallel' e una leg concurrency=='timed_repeat' "
                            "non sono combinabili nello stesso hop"
                        ),
                        "technique_id": technique.id,
                    }
                    break

                if has_parallel_leg and not parallel_legs[0].notes.strip():
                    # dichiarare in `notes` l'effetto collaterale reale
                    stop_reason = "unsupported_hop_configuration"
                    break_hop_index = hop_index
                    break_detail = {
                        "error": (
                            "leg con concurrency=='parallel' (race condition) deve dichiarare in "
                            "`notes` l'effetto collaterale reale atteso sulla risorsa one-time, "
                            "visibile all'operatore prima dell'approvazione"
                        ),
                        "technique_id": technique.id,
                        "role": parallel_legs[0].role,
                    }
                    break

                if has_parallel_leg and technique.verification.type != "concurrent_duplicate_success":
                    stop_reason = "unsupported_hop_configuration"
                    break_hop_index = hop_index
                    break_detail = {
                        "error": (
                            "un hop con una leg concurrency=='parallel' richiede "
                            "verification.type=='concurrent_duplicate_success' - l'esito di una "
                            "raffica concorrente non è valutabile come risposta singola aggregata"
                        ),
                        "technique_id": technique.id,
                        "verification_type": technique.verification.type,
                    }
                    break

                if not has_parallel_leg and technique.verification.type == "concurrent_duplicate_success":
                    stop_reason = "unsupported_hop_configuration"
                    break_hop_index = hop_index
                    break_detail = {
                        "error": (
                            "verification.type=='concurrent_duplicate_success' richiede almeno "
                            "una leg con concurrency=='parallel' nello stesso hop"
                        ),
                        "technique_id": technique.id,
                    }
                    break

                if has_timed_repeat_legs:
                    if technique.verification.type != "time_based_anomaly":
                        stop_reason = "unsupported_hop_configuration"
                        break_hop_index = hop_index
                        break_detail = {
                            "error": (
                                "un hop con una o più leg concurrency=='timed_repeat' richiede "
                                "verification.type=='time_based_anomaly' - l'esito di un campionamento "
                                "di latenza non è valutabile come risposta singola aggregata"
                            ),
                            "technique_id": technique.id,
                            "verification_type": technique.verification.type,
                        }
                        break

                    if len(timing_baseline_legs) != 1 or len(timing_probe_legs) != 1 or len(timed_repeat_legs) != 2:
                        stop_reason = "unsupported_hop_configuration"
                        break_hop_index = hop_index
                        break_detail = {
                            "error": (
                                "verification.type=='time_based_anomaly' richiede esattamente due leg "
                                "concurrency=='timed_repeat': una role=='timing_baseline' e una "
                                "role=='timing_probe', nessun'altra leg timed_repeat"
                            ),
                            "technique_id": technique.id,
                            "timed_repeat_roles": [leg.role for leg in timed_repeat_legs],
                        }
                        break

                    baseline_leg = timing_baseline_legs[0]
                    probe_leg = timing_probe_legs[0]

                    if legs.index(baseline_leg) >= legs.index(probe_leg):
                        stop_reason = "unsupported_hop_configuration"
                        break_hop_index = hop_index
                        break_detail = {
                            "error": (
                                "la leg role=='timing_baseline' deve precedere la leg "
                                "role=='timing_probe' nella sequenza"
                            ),
                            "technique_id": technique.id,
                        }
                        break

                    if baseline_leg.repeat != settings.timing_verification_baseline_samples:
                        stop_reason = "unsupported_hop_configuration"
                        break_hop_index = hop_index
                        break_detail = {
                            "error": (
                                "il numero di campioni della leg timing_baseline deve combaciare con "
                                "config.timing_verification_baseline_samples (unica fonte di verità, "
                                "mai un numero diverso nel template)"
                            ),
                            "technique_id": technique.id,
                            "leg_repeat": baseline_leg.repeat,
                            "expected_repeat": settings.timing_verification_baseline_samples,
                        }
                        break

                    if probe_leg.repeat != settings.timing_verification_probe_samples:
                        stop_reason = "unsupported_hop_configuration"
                        break_hop_index = hop_index
                        break_detail = {
                            "error": (
                                "il numero di campioni della leg timing_probe deve combaciare con "
                                "config.timing_verification_probe_samples"
                            ),
                            "technique_id": technique.id,
                            "leg_repeat": probe_leg.repeat,
                            "expected_repeat": settings.timing_verification_probe_samples,
                        }
                        break

                    if settings.timing_verification_method != "stdev_multiplier":
                        # metodo di config non è nemmeno riconosciuto -
                        stop_reason = "unsupported_hop_configuration"
                        break_hop_index = hop_index
                        break_detail = {
                            "error": (
                                f"timing_verification_method non riconosciuto in config: "
                                f"{settings.timing_verification_method!r} (ammesso solo 'stdev_multiplier')"
                            ),
                            "technique_id": technique.id,
                        }
                        break

                elif technique.verification.type == "time_based_anomaly":
                    stop_reason = "unsupported_hop_configuration"
                    break_hop_index = hop_index
                    break_detail = {
                        "error": (
                            "verification.type=='time_based_anomaly' richiede almeno due leg "
                            "concurrency=='timed_repeat' (timing_baseline + timing_probe)"
                        ),
                        "technique_id": technique.id,
                    }
                    break

                if (
                    not has_parallel_leg
                    and not has_timed_repeat_legs
                    and technique.verification.type not in (
                        "status_code", "body_contains", "body_regex", "header_present", "header_absent",
                    )
                ):
                    stop_reason = "unsupported_hop_configuration"
                    break_hop_index = hop_index
                    break_detail = {
                        "error": (
                            "verification.type non compatibile con un hop a N leg sequenziali "
                            "(atteso uno dei 5 tipi 'semplici' valutati sull'aggregato, oppure "
                            "concurrent_duplicate_success/time_based_anomaly con le leg dedicate): "
                            "diff_between_requests e out_of_band_callback non sono combinabili "
                            "con `legs` in questo passaggio"
                        ),
                        "technique_id": technique.id,
                        "verification_type": technique.verification.type,
                    }
                    break

                leg_entries_requests: list[dict] = []
                leg_entries_responses: list[dict] = []
                aggregate_response: Optional[dict] = None
                concurrent_shot_responses: Optional[list[dict]] = None
                timing_baseline_responses: Optional[list[dict]] = None
                timing_probe_responses: Optional[list[dict]] = None
                sequence_stop_reason: Optional[str] = None
                sequence_break_detail: Optional[dict] = None

                for leg_index, leg in enumerate(legs):
                    if kill_switch.is_stop_requested():
                        sequence_stop_reason = "stopped"
                        sequence_break_detail = {
                            "leg_index": leg_index,
                            "role": leg.role,
                            "detail": "kill-switch alzato a metà sequenza",
                        }
                        break

                    leg_request = payload_instantiation.instantiate_payload(
                        technique, source_node, leg=leg,
                    )
                    if leg_request is None:
                        sequence_stop_reason = "out_of_scope" if leg_index == 0 else "request_error"
                        sequence_break_detail = {
                            "leg_index": leg_index,
                            "role": leg.role,
                            "error": "impossibile instanziare un payload valido per questa leg",
                            "technique_id": technique.id,
                            "source_node_target": source_node.target,
                        }
                        break

                    if settings.scope_enforcement_enabled:
                        leg_host = _extract_host(leg_request["url"])
                        if not leg_host or not is_host_in_scope(leg_host):
                            sequence_stop_reason = "out_of_scope" if leg_index == 0 else "request_error"
                            sequence_break_detail = {
                                "leg_index": leg_index,
                                "role": leg.role,
                                "host": leg_host,
                                "url": leg_request["url"],
                            }
                            break

                    if leg.concurrency == "parallel":
                        shot_responses = _fire_concurrent_shots(leg_request, leg.repeat)
                        for shot_index, shot_response in enumerate(shot_responses):
                            leg_entries_requests.append(
                                {"role": leg.role, "shot_index": shot_index, "request": leg_request}
                            )
                            leg_entries_responses.append(
                                {"role": leg.role, "shot_index": shot_index, "response": shot_response}
                            )
                        concurrent_shot_responses = shot_responses
                        aggregate_response = shot_responses[-1] if shot_responses else None

                        if shot_responses and all(not r.get("ok") for r in shot_responses):
                            sequence_stop_reason = "request_error"
                            sequence_break_detail = {
                                "leg_index": leg_index,
                                "role": leg.role,
                                "error": "tutte le copie concorrenti hanno fallito il trasporto",
                                "shot_count": len(shot_responses),
                            }
                            break

                        continue

                    if leg.concurrency == "timed_repeat":
                        shot_responses, stopped_mid_sampling = _timed_sequential_shots(
                            leg_request, leg.repeat
                        )
                        for shot_index, shot_response in enumerate(shot_responses):
                            leg_entries_requests.append(
                                {"role": leg.role, "shot_index": shot_index, "request": leg_request}
                            )
                            leg_entries_responses.append(
                                {"role": leg.role, "shot_index": shot_index, "response": shot_response}
                            )
                        if leg.role == "timing_baseline":
                            timing_baseline_responses = shot_responses
                        else:
                            timing_probe_responses = shot_responses
                        aggregate_response = shot_responses[-1] if shot_responses else None

                        if stopped_mid_sampling:
                            sequence_stop_reason = "stopped"
                            sequence_break_detail = {
                                "leg_index": leg_index,
                                "role": leg.role,
                                "detail": "kill-switch alzato durante il campionamento di latenza",
                                "samples_completed": len(shot_responses),
                                "samples_expected": leg.repeat,
                            }
                            break

                        if shot_responses and all(not r.get("ok") for r in shot_responses):
                            sequence_stop_reason = "request_error"
                            sequence_break_detail = {
                                "leg_index": leg_index,
                                "role": leg.role,
                                "error": "tutti i campioni di questa leg hanno fallito il trasporto",
                                "shot_count": len(shot_responses),
                            }
                            break

                        continue

                    leg_response = offensive.send_crafted_request(
                        method=leg_request["method"],
                        url=leg_request["url"],
                        headers=leg_request["headers"],
                        body=leg_request["body"],
                    )
                    leg_entries_requests.append({"role": leg.role, "shot_index": 0, "request": leg_request})
                    leg_entries_responses.append({"role": leg.role, "shot_index": 0, "response": leg_response})
                    aggregate_response = leg_response

                    if not leg_response.get("ok"):
                        sequence_stop_reason = "request_error"
                        sequence_break_detail = {
                            "leg_index": leg_index,
                            "role": leg.role,
                            "error": leg_response.get("error"),
                        }
                        break

                if not leg_entries_requests:
                    stop_reason = sequence_stop_reason
                    break_hop_index = hop_index
                    break_detail = sequence_break_detail
                    break

                logged_request = {"legs": leg_entries_requests}
                logged_response = {"legs": leg_entries_responses, "aggregate": aggregate_response}

                if sequence_stop_reason == "stopped":
                    entry = ReplayLogEntry(
                        chain_id=chain.id,
                        hop_index=hop_index,
                        request=logged_request,
                        response={**logged_response, "incomplete_sequence": True, "detail": sequence_break_detail},
                        timestamp=time.time(),
                        verification_outcome=HopVerificationOutcome.FAILURE,
                    )
                    store.append_replay_log_entry(entry)
                    entries.append(entry)
                    _emit(on_event, {"type": "chain_hop", "chain_id": chain.id, "entry": entry.model_dump()})

                    stop_reason = "stopped"
                    break_hop_index = hop_index
                    break_detail = sequence_break_detail
                    break

                if sequence_stop_reason == "request_error":
                    entry = ReplayLogEntry(
                        chain_id=chain.id,
                        hop_index=hop_index,
                        request=logged_request,
                        response={**logged_response, "incomplete_sequence": True, "detail": sequence_break_detail},
                        timestamp=time.time(),
                        verification_outcome=HopVerificationOutcome.ERROR,
                    )
                    store.append_replay_log_entry(entry)
                    entries.append(entry)
                    _emit(on_event, {"type": "chain_hop", "chain_id": chain.id, "entry": entry.model_dump()})

                    rerouted_chain = _try_reroute_after_hop_failure(
                        chain, hop_index, requests_sent=len(entries), failure_reason="request_error",
                        on_event=on_event,
                    )
                    if rerouted_chain is not None:
                        chain = rerouted_chain
                        continue

                    stop_reason = "request_error"
                    break_hop_index = hop_index
                    break_detail = sequence_break_detail
                    break

                duplicate_success_count: Optional[int] = None
                timing_summary: Optional[dict] = None

                if technique.verification.type == "time_based_anomaly":
                    timing_outcome, detail, timing_summary = _evaluate_time_based_verification(
                        timing_baseline_responses or [], timing_probe_responses or [],
                    )
                    logged_response["timing_verification"] = timing_summary

                    if timing_outcome == "error":
                        # metodo non riconosciuto, o zero campioni probe
                        entry = ReplayLogEntry(
                            chain_id=chain.id,
                            hop_index=hop_index,
                            request=logged_request,
                            response=logged_response,
                            timestamp=time.time(),
                            verification_outcome=HopVerificationOutcome.ERROR,
                        )
                        store.append_replay_log_entry(entry)
                        entries.append(entry)
                        _emit(on_event, {"type": "chain_hop", "chain_id": chain.id, "entry": entry.model_dump()})

                        rerouted_chain = _try_reroute_after_hop_failure(
                            chain, hop_index, requests_sent=len(entries), failure_reason="request_error",
                            on_event=on_event,
                        )
                        if rerouted_chain is not None:
                            chain = rerouted_chain
                            continue

                        stop_reason = "request_error"
                        break_hop_index = hop_index
                        break_detail = {
                            "technique_id": technique.id,
                            "error": detail,
                            "timing_verification": timing_summary,
                        }
                        break

                    passed = timing_outcome == "success"
                elif technique.verification.type == "concurrent_duplicate_success":
                    passed, detail, duplicate_success_count = _evaluate_concurrent_duplicate_verification(
                        technique.verification.expected, concurrent_shot_responses or [],
                    )
                    logged_response["concurrent_duplicate_success_count"] = duplicate_success_count
                else:
                    passed, detail = _evaluate_hop_verification(technique, aggregate_response)

                outcome = HopVerificationOutcome.SUCCESS if passed else HopVerificationOutcome.FAILURE
                entry = ReplayLogEntry(
                    chain_id=chain.id,
                    hop_index=hop_index,
                    request=logged_request,
                    response=logged_response,
                    timestamp=time.time(),
                    verification_outcome=outcome,
                )
                store.append_replay_log_entry(entry)
                store.record_technique_outcome(technique.id, outcome)
                verdict.record_deterministic_hop_verdict(
                    chain=chain,
                    hop_index=hop_index,
                    technique=technique,
                    passed=passed,
                    detail=detail,
                    on_event=on_event,
                )
                entries.append(entry)
                _emit(on_event, {"type": "chain_hop", "chain_id": chain.id, "entry": entry.model_dump()})

                if not passed:
                    rerouted_chain = _try_reroute_after_hop_failure(
                        chain, hop_index, requests_sent=len(entries), failure_reason="verification_failed",
                        on_event=on_event,
                    )
                    if rerouted_chain is not None:
                        chain = rerouted_chain
                        continue

                    stop_reason = "verification_failed"
                    break_hop_index = hop_index
                    break_detail = {
                        "technique_id": technique.id,
                        "verification_type": technique.verification.type,
                        "expected": technique.verification.expected,
                        "detail": detail,
                        "status_code": (aggregate_response or {}).get("status_code"),
                        "concurrent_duplicate_success_count": duplicate_success_count,
                        "timing_verification": timing_summary,
                    }
                    break

                hop_index += 1
                continue

            if technique.execution_kind == "browser":
                invocation = browser_payload_instantiation.instantiate_browser_invocation(
                    technique, source_node
                )
                if invocation is None:
                    stop_reason = "out_of_scope"
                    break_hop_index = hop_index
                    break_detail = {
                        "error": "impossibile instanziare la sessione browser per questo hop",
                        "technique_id": technique.id,
                        "source_node_target": source_node.target,
                    }
                    break

                if settings.scope_enforcement_enabled:
                    initial_host = _extract_host(invocation["url"])
                    if not initial_host or not is_host_in_scope(initial_host):
                        stop_reason = "out_of_scope"
                        break_hop_index = hop_index
                        break_detail = {"host": initial_host, "url": invocation["url"]}
                        break

                session_dir = Path(settings.browser_tool_screenshot_dir) / f"chain_{chain.id}_hop_{hop_index}"
                browser_run_id = f"chainhop_{chain.id}_{hop_index}"

                browser_result = browser_execution.run_browser_session_sandboxed(
                    url=invocation["url"],
                    actions=invocation["actions"],
                    screenshot_dir=session_dir,
                    run_id=browser_run_id,
                    should_stop=kill_switch.is_stop_requested,
                    on_raw_event=lambda ev: _emit(
                        on_event,
                        {
                            "type": "chain_hop_browser_event",
                            "chain_id": chain.id,
                            "hop_index": hop_index,
                            "event": ev,
                        },
                    ),
                )

                logged_request = {"url": invocation["url"], "actions": invocation["actions"]}
                logged_response = {
                    "browser_session": True,
                    "ok": browser_result.ok,
                    "status": browser_result.status,
                    "failure_reason": browser_result.failure_reason,
                    "technique_id": technique.id,
                    "events": browser_result.events,
                    "screenshot_dir": browser_result.screenshot_dir,
                    "run_id": browser_result.run_id,
                }

                if browser_result.status == "stopped":
                    entry = ReplayLogEntry(
                        chain_id=chain.id,
                        hop_index=hop_index,
                        request=logged_request,
                        response=logged_response,
                        timestamp=time.time(),
                        verification_outcome=HopVerificationOutcome.FAILURE,
                    )
                    store.append_replay_log_entry(entry)
                    entries.append(entry)
                    _emit(on_event, {"type": "chain_hop", "chain_id": chain.id, "entry": entry.model_dump()})

                    stop_reason = "stopped"
                    break_hop_index = hop_index
                    break_detail = {
                        "technique_id": technique.id,
                        "detail": "kill-switch alzato durante la sessione browser",
                    }
                    break

                if not browser_result.ok:
                    # failure_reason del worker come
                    entry = ReplayLogEntry(
                        chain_id=chain.id,
                        hop_index=hop_index,
                        request=logged_request,
                        response=logged_response,
                        timestamp=time.time(),
                        verification_outcome=HopVerificationOutcome.ERROR,
                    )
                    store.append_replay_log_entry(entry)
                    entries.append(entry)
                    _emit(on_event, {"type": "chain_hop", "chain_id": chain.id, "entry": entry.model_dump()})

                    rerouted_chain = _try_reroute_after_hop_failure(
                        chain, hop_index, requests_sent=len(entries), failure_reason="request_error",
                        on_event=on_event,
                    )
                    if rerouted_chain is not None:
                        chain = rerouted_chain
                        continue

                    stop_reason = "request_error"
                    break_hop_index = hop_index
                    break_detail = {
                        "technique_id": technique.id,
                        "error": browser_result.failure_reason or browser_result.status,
                        "request": logged_request,
                    }
                    break

                passed, detail = _evaluate_hop_verification(technique, logged_response)
                outcome = HopVerificationOutcome.SUCCESS if passed else HopVerificationOutcome.FAILURE
                entry = ReplayLogEntry(
                    chain_id=chain.id,
                    hop_index=hop_index,
                    request=logged_request,
                    response=logged_response,
                    timestamp=time.time(),
                    verification_outcome=outcome,
                )
                store.append_replay_log_entry(entry)
                store.record_technique_outcome(technique.id, outcome)
                verdict.record_deterministic_hop_verdict(
                    chain=chain,
                    hop_index=hop_index,
                    technique=technique,
                    passed=passed,
                    detail=detail,
                    on_event=on_event,
                )
                entries.append(entry)
                _emit(on_event, {"type": "chain_hop", "chain_id": chain.id, "entry": entry.model_dump()})

                if not passed:
                    rerouted_chain = _try_reroute_after_hop_failure(
                        chain, hop_index, requests_sent=len(entries), failure_reason="verification_failed",
                        on_event=on_event,
                    )
                    if rerouted_chain is not None:
                        chain = rerouted_chain
                        continue

                    stop_reason = "verification_failed"
                    break_hop_index = hop_index
                    break_detail = {
                        "technique_id": technique.id,
                        "verification_type": technique.verification.type,
                        "expected": technique.verification.expected,
                        "detail": detail,
                    }
                    break

                hop_index += 1
                continue

            oob_token: Optional[str] = None
            oob_placeholders: Optional[dict[str, str]] = None
            if (
                technique.verification is not None
                and technique.verification.type == "out_of_band_callback"
            ):
                if not out_of_band_callback.check_listener_reachable():
                    stop_reason = "out_of_band_channel_unreachable"
                    break_hop_index = hop_index
                    break_detail = {
                        "error": "listener out-of-band non configurato o non raggiungibile",
                        "technique_id": technique.id,
                    }
                    break
                oob_token, oob_placeholders = out_of_band_callback.placeholders_for_hop(
                    chain.id, edge.id
                )

            request = payload_instantiation.instantiate_payload(
                technique, source_node, oob_placeholders=oob_placeholders
            )
            if request is None:
                stop_reason = "out_of_scope"
                break_hop_index = hop_index
                break_detail = {
                    "error": "impossibile instanziare un payload valido per questo hop",
                    "technique_id": technique.id,
                    "source_node_target": source_node.target,
                }
                break

            if settings.scope_enforcement_enabled:
                host = _extract_host(request["url"])
                if not host or not is_host_in_scope(host):
                    stop_reason = "out_of_scope"
                    break_hop_index = hop_index
                    break_detail = {"host": host, "url": request["url"]}
                    break

            if (
                technique.verification is not None
                and technique.verification.type == "diff_between_requests"
            ):
                baseline_request = payload_instantiation.instantiate_baseline_request(
                    technique, source_node, request
                )
                if baseline_request is None:
                    stop_reason = "out_of_scope"
                    break_hop_index = hop_index
                    break_detail = {
                        "error": "impossibile instanziare la richiesta baseline per questo hop diff_between_requests",
                        "technique_id": technique.id,
                        "source_node_target": source_node.target,
                    }
                    break

                if settings.scope_enforcement_enabled:
                    baseline_host = _extract_host(baseline_request["url"])
                    if not baseline_host or not is_host_in_scope(baseline_host):
                        stop_reason = "out_of_scope"
                        break_hop_index = hop_index
                        break_detail = {"host": baseline_host, "url": baseline_request["url"], "leg": "baseline"}
                        break

                diff_result = offensive.diff_requests(baseline=baseline_request, variant=request)
                logged_request = {"baseline": baseline_request, "variant": request}
                transport_ok = bool(diff_result["baseline"].get("ok")) and bool(diff_result["variant"].get("ok"))

                if not transport_ok:
                    entry = ReplayLogEntry(
                        chain_id=chain.id,
                        hop_index=hop_index,
                        request=logged_request,
                        response=diff_result,
                        timestamp=time.time(),
                        verification_outcome=HopVerificationOutcome.ERROR,
                    )
                    store.append_replay_log_entry(entry)
                    entries.append(entry)
                    _emit(on_event, {"type": "chain_hop", "chain_id": chain.id, "entry": entry.model_dump()})

                    rerouted_chain = _try_reroute_after_hop_failure(
                        chain, hop_index, requests_sent=len(entries), failure_reason="request_error",
                        on_event=on_event,
                    )
                    if rerouted_chain is not None:
                        chain = rerouted_chain
                        continue

                    stop_reason = "request_error"
                    break_hop_index = hop_index
                    break_detail = {
                        "error": diff_result["baseline"].get("error") or diff_result["variant"].get("error"),
                        "request": logged_request,
                    }
                    break

                passed, detail = _evaluate_diff_verification(technique.verification.expected, diff_result)
                outcome = HopVerificationOutcome.SUCCESS if passed else HopVerificationOutcome.FAILURE
                entry = ReplayLogEntry(
                    chain_id=chain.id,
                    hop_index=hop_index,
                    request=logged_request,
                    response=diff_result,
                    timestamp=time.time(),
                    verification_outcome=outcome,
                )
                store.append_replay_log_entry(entry)
                store.record_technique_outcome(technique.id, outcome)
                verdict.record_deterministic_hop_verdict(
                    chain=chain,
                    hop_index=hop_index,
                    technique=technique,
                    passed=passed,
                    detail=detail,
                    on_event=on_event,
                )
                entries.append(entry)
                _emit(on_event, {"type": "chain_hop", "chain_id": chain.id, "entry": entry.model_dump()})

                if not passed:
                    rerouted_chain = _try_reroute_after_hop_failure(
                        chain, hop_index, requests_sent=len(entries), failure_reason="verification_failed",
                        on_event=on_event,
                    )
                    if rerouted_chain is not None:
                        chain = rerouted_chain
                        continue

                    stop_reason = "verification_failed"
                    break_hop_index = hop_index
                    break_detail = {
                        "technique_id": technique.id,
                        "verification_type": technique.verification.type,
                        "expected": technique.verification.expected,
                        "detail": detail,
                    }
                    break

                hop_index += 1
                continue

            if (
                technique.verification is not None
                and technique.verification.type == "out_of_band_callback"
            ):
                response = offensive.send_crafted_request(
                    method=request["method"],
                    url=request["url"],
                    headers=request["headers"],
                    body=request["body"],
                )

                if not response.get("ok"):
                    entry = ReplayLogEntry(
                        chain_id=chain.id,
                        hop_index=hop_index,
                        request=request,
                        response=response,
                        timestamp=time.time(),
                        verification_outcome=HopVerificationOutcome.ERROR,
                    )
                    store.append_replay_log_entry(entry)
                    entries.append(entry)
                    _emit(on_event, {"type": "chain_hop", "chain_id": chain.id, "entry": entry.model_dump()})

                    rerouted_chain = _try_reroute_after_hop_failure(
                        chain, hop_index, requests_sent=len(entries), failure_reason="request_error",
                        on_event=on_event,
                    )
                    if rerouted_chain is not None:
                        chain = rerouted_chain
                        continue

                    stop_reason = "request_error"
                    break_hop_index = hop_index
                    break_detail = {"error": response.get("error"), "request": request}
                    break

                wait_deadline = _oob_wait_deadline_seconds(chain, started_at)
                wait_result = out_of_band_callback.wait_for_callback(
                    oob_token, deadline_seconds=wait_deadline
                )

                logged_response = dict(response)
                logged_response["oob_wait"] = {
                    "token": oob_token,
                    "outcome": wait_result.outcome,
                    "waited_seconds": wait_result.waited_seconds,
                    "deadline_seconds": wait_deadline,
                    "callback": wait_result.callback,
                }

                if wait_result.outcome == "received":
                    entry = ReplayLogEntry(
                        chain_id=chain.id,
                        hop_index=hop_index,
                        request=request,
                        response=logged_response,
                        timestamp=time.time(),
                        verification_outcome=HopVerificationOutcome.SUCCESS,
                    )
                    store.append_replay_log_entry(entry)
                    store.record_technique_outcome(technique.id, HopVerificationOutcome.SUCCESS)
                    verdict.record_deterministic_hop_verdict(
                        chain=chain,
                        hop_index=hop_index,
                        technique=technique,
                        passed=True,
                        detail=f"callback ricevuta (token={oob_token})",
                        on_event=on_event,
                    )
                    entries.append(entry)
                    _emit(on_event, {"type": "chain_hop", "chain_id": chain.id, "entry": entry.model_dump()})
                    hop_index += 1
                    continue

                entry = ReplayLogEntry(
                    chain_id=chain.id,
                    hop_index=hop_index,
                    request=request,
                    response=logged_response,
                    timestamp=time.time(),
                    verification_outcome=HopVerificationOutcome.FAILURE,
                )
                store.append_replay_log_entry(entry)
                store.record_technique_outcome(technique.id, HopVerificationOutcome.FAILURE)
                verdict.record_deterministic_hop_verdict(
                    chain=chain,
                    hop_index=hop_index,
                    technique=technique,
                    passed=False,
                    detail=f"nessuna callback entro {wait_deadline:.1f}s "
                    f"(token={oob_token}, outcome={wait_result.outcome})",
                    on_event=on_event,
                )
                entries.append(entry)
                _emit(on_event, {"type": "chain_hop", "chain_id": chain.id, "entry": entry.model_dump()})

                if wait_result.outcome == "stopped":
                    stop_reason = "stopped"
                    break_hop_index = hop_index
                    break_detail = {
                        "technique_id": technique.id,
                        "verification_type": technique.verification.type,
                        "detail": "kill-switch alzato durante l'attesa della callback out-of-band",
                        "oob_token": oob_token,
                    }
                    break

                rerouted_chain = _try_reroute_after_hop_failure(
                    chain, hop_index, requests_sent=len(entries), failure_reason="verification_failed",
                    on_event=on_event,
                )
                if rerouted_chain is not None:
                    chain = rerouted_chain
                    continue

                stop_reason = "verification_failed"
                break_hop_index = hop_index
                break_detail = {
                    "technique_id": technique.id,
                    "verification_type": technique.verification.type,
                    "expected": technique.verification.expected,
                    "detail": (
                        f"nessuna callback out-of-band ricevuta entro {wait_deadline:.1f}s "
                        f"(token={oob_token})"
                    ),
                }
                break

            response = offensive.send_crafted_request(
                method=request["method"],
                url=request["url"],
                headers=request["headers"],
                body=request["body"],
            )

            if not response.get("ok"):
                outcome = HopVerificationOutcome.ERROR
                entry = ReplayLogEntry(
                    chain_id=chain.id,
                    hop_index=hop_index,
                    request=request,
                    response=response,
                    timestamp=time.time(),
                    verification_outcome=outcome,
                )
                store.append_replay_log_entry(entry)
                entries.append(entry)
                _emit(on_event, {"type": "chain_hop", "chain_id": chain.id, "entry": entry.model_dump()})

                rerouted_chain = _try_reroute_after_hop_failure(
                    chain, hop_index, requests_sent=len(entries), failure_reason="request_error",
                    on_event=on_event,
                )
                if rerouted_chain is not None:
                    chain = rerouted_chain
                    continue

                stop_reason = "request_error"
                break_hop_index = hop_index
                break_detail = {"error": response.get("error"), "request": request}
                break

            # (passed, detail) in entrambi i rami: reroute/stop_reason
            if (
                technique.verification is not None
                and technique.verification.type in _SIMPLE_DETERMINISTIC_VERIFICATION_TYPES
            ):
                passed, detail = _evaluate_hop_verification(technique, response)
                verdict.record_deterministic_hop_verdict(
                    chain=chain,
                    hop_index=hop_index,
                    technique=technique,
                    passed=passed,
                    detail=detail,
                    on_event=on_event,
                )
            else:
                passed, detail = verdict.record_llm_hop_verdict(
                    chain=chain,
                    hop_index=hop_index,
                    technique=technique,
                    response=response,
                    on_event=on_event,
                )
            outcome = HopVerificationOutcome.SUCCESS if passed else HopVerificationOutcome.FAILURE

            entry = ReplayLogEntry(
                chain_id=chain.id,
                hop_index=hop_index,
                request=request,
                response=response,
                timestamp=time.time(),
                verification_outcome=outcome,
            )
            store.append_replay_log_entry(entry)
            store.record_technique_outcome(technique.id, outcome)
            entries.append(entry)
            _emit(on_event, {"type": "chain_hop", "chain_id": chain.id, "entry": entry.model_dump()})

            if not passed:
                rerouted_chain = _try_reroute_after_hop_failure(
                    chain, hop_index, requests_sent=len(entries), failure_reason="verification_failed",
                    on_event=on_event,
                )
                if rerouted_chain is not None:
                    chain = rerouted_chain
                    continue

                stop_reason = "verification_failed"
                break_hop_index = hop_index
                break_detail = {
                    "technique_id": technique.id,
                    "verification_type": (
                        technique.verification.type
                        if technique.verification is not None
                        else "llm_verdict"
                    ),
                    "expected": (
                        technique.verification.expected
                        if technique.verification is not None
                        else None
                    ),
                    "detail": detail,
                    "status_code": response.get("status_code"),
                }
                break

            hop_index += 1
    finally:
        kill_switch.reset_current_chain_stop_event(token)
        kill_switch.unregister_stop_handle(chain.id)

    completed = stop_reason is None
    if completed:
        store.update_chain_status(chain.id, ChainStatus.CONFIRMED)
        _emit(on_event, {"type": "chain_status", "chain_id": chain.id, "status": ChainStatus.CONFIRMED.value})
    else:
        store.update_chain_status(chain.id, ChainStatus.FAILED, failure_reason=stop_reason)
        logger.info(
            "chain %s interrotta all'hop %s: %s (%s)",
            chain.id, break_hop_index, stop_reason, break_detail,
        )
        _emit(
            on_event,
            {
                "type": "chain_status",
                "chain_id": chain.id,
                "status": ChainStatus.FAILED.value,
                "stop_reason": stop_reason,
                "break_hop_index": break_hop_index,
                "break_detail": break_detail,
            },
        )

    return ChainResult(
        chain_id=chain.id,
        entries=entries,
        completed=completed,
        stop_reason=stop_reason,
        break_hop_index=break_hop_index,
        break_detail=break_detail,
    )
