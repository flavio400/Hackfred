from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml

from .models import (
    CapabilityType,
    CapabilityNode,
    PayloadConstraints,
    Technique,
    TechniqueStatus,
)


logger = logging.getLogger(__name__)

_DEFAULT_PATH = Path(__file__).resolve().parent / "techniques.yaml"

_PATH_LOCK = threading.RLock()
_CURRENT_PATH: Optional[Path] = None


def _resolve_default_path() -> Path:
    try:
        from .config import settings

        raw = getattr(settings, "techniques_path", None)
        if raw and str(raw).strip():
            return Path(raw).expanduser().resolve()
    except Exception:  # noqa: BLE001
        pass
    return _DEFAULT_PATH


def init_techniques_path_from_store() -> None:
    global _CURRENT_PATH
    with _PATH_LOCK:
        if _CURRENT_PATH is not None:
            return
        try:
            from .store import store as _store

            override = _store.get_kv("techniques.path")
            if isinstance(override, str) and override.strip():
                _CURRENT_PATH = Path(override).expanduser().resolve()
                return
        except Exception:  # noqa: BLE001 - store non pronto, fallback
            pass
        _CURRENT_PATH = _resolve_default_path()


def current_techniques_path() -> Path:
    global _CURRENT_PATH
    with _PATH_LOCK:
        if _CURRENT_PATH is None:
            init_techniques_path_from_store()
        return _CURRENT_PATH


def set_techniques_path(path: str | Path) -> "TechniqueLoadReport":
    global _CURRENT_PATH, _TECHNIQUES, _PRECONDITION_INDEX, _LAST_LOAD_REPORT
    resolved = Path(path).expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"file tecniche non trovato: {resolved}")
    with _PATH_LOCK:
        techniques, report = load_techniques_with_report(resolved)
        _TECHNIQUES = techniques
        _PRECONDITION_INDEX = _build_precondition_index(techniques)
        _LAST_LOAD_REPORT = report
        _CURRENT_PATH = resolved
    try:
        from .store import store as _store

        _store.set_kv("techniques.path", str(resolved))
    except Exception:  # noqa: BLE001 - persistenza non bloccante
        pass
    return report


# log.warning: a 315 voci si nota, a 1000+ no. Il loader ora produce un


@dataclass(frozen=True)
class TechniqueLoadIssue:

    entry_id: str
    kind: str
    detail: str

    def to_dict(self) -> dict:
        return {"entry_id": self.entry_id, "kind": self.kind, "detail": self.detail}


@dataclass
class TechniqueLoadReport:

    path: str = ""
    total_entries: int = 0
    loaded_ids: list[str] = field(default_factory=list)
    issues: list[TechniqueLoadIssue] = field(default_factory=list)
    duplicate_signatures: dict[str, list[str]] = field(default_factory=dict)
    by_capability_type: dict[str, int] = field(default_factory=dict)
    by_status: dict[str, int] = field(default_factory=dict)
    by_source: dict[str, int] = field(default_factory=dict)

    @property
    def loaded_count(self) -> int:
        return len(self.loaded_ids)

    @property
    def discarded_count(self) -> int:
        return len(self.issues)

    @property
    def ok(self) -> bool:
        return self.discarded_count == 0

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "total_entries": self.total_entries,
            "loaded_count": self.loaded_count,
            "discarded_count": self.discarded_count,
            "ok": self.ok,
            "by_capability_type": dict(sorted(self.by_capability_type.items())),
            "by_status": dict(sorted(self.by_status.items())),
            "by_source": dict(sorted(self.by_source.items())),
            "issues": [i.to_dict() for i in self.issues],
            "duplicate_signatures": {
                sig: sorted(ids) for sig, ids in sorted(self.duplicate_signatures.items())
            },
        }


class TechniqueLibraryError(RuntimeError):

    def __init__(self, report: TechniqueLoadReport) -> None:
        self.report = report
        details = "; ".join(
            f"{i.entry_id}: {i.kind} ({i.detail})" for i in report.issues[:20]
        )
        super().__init__(
            f"technique_library: {report.discarded_count} voci scartate su "
            f"{report.total_entries} ({details})"
        )


def technique_signature(technique: Technique) -> str:

    payload = technique.payload_template
    tool = technique.tool_invocation
    browser = technique.browser_invocation
    verification = technique.verification
    doc = {
        "pre": [
            technique.precondition.capability_type.value,
            sorted(technique.precondition.params_pattern.items()),
        ],
        "post": [
            technique.postcondition.capability_type.value,
            sorted(technique.postcondition.params_derivation.items()),
        ],
        "exec": technique.execution_kind,
        "method": (payload.method or "").upper(),
        "target": payload.target_hint,
        "baseline": [
            (payload.baseline_method or "").upper(),
            payload.baseline_target_hint,
        ],
        "legs": [
            [leg.role, (leg.method or "").upper(), leg.target_hint]
            for leg in payload.legs
        ],
        "tool": tool.model_dump() if tool is not None else None,
        "browser": browser.model_dump() if browser is not None else None,
        "verification": (
            [verification.type.value, verification.expected]
            if verification is not None
            else None
        ),
    }
    raw = json.dumps(doc, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def _parse_header_expected(expected: str) -> tuple[str, str]:
    name, sep, pattern = expected.partition(":")
    name = name.strip()
    pattern = pattern.strip()
    if not sep or not pattern:
        return name, "*"
    return name, pattern


_PROSE_WORD_THRESHOLD = 6


def _looks_like_prose(text: str, *, word_threshold: int = _PROSE_WORD_THRESHOLD) -> bool:
    if re.search(r"\s{2,}", text):
        return True
    return len(text.split()) > word_threshold


def _validate_expected_format(entry_id: str, verification: dict) -> Optional[str]:
    vtype = verification.get("type")
    expected = verification.get("expected", "")
    if not isinstance(expected, str):
        return f"verification.expected deve essere una stringa (ricevuto {type(expected).__name__})"

    if vtype == "status_code":
        parts = [s.strip() for s in expected.split(",") if s.strip()]
        if not parts:
            return "verification.expected per status_code è vuoto (atteso almeno un codice numerico)"
        for part in parts:
            if not part.isdigit():
                return (
                    f"verification.expected per status_code deve essere una lista di interi "
                    f"separati da virgola (es. '200,201'), trovato il token non numerico {part!r} "
                    f"in {expected!r}"
                )
        return None

    if vtype == "body_regex":
        try:
            re.compile(expected)
        except re.error as exc:
            return f"verification.expected per body_regex non compila come regex ({expected!r}): {exc}"

        # separato da spazio). Solo warning (non scarto): una regex
        stripped = expected.strip()
        if _looks_like_prose(stripped):
            logger.warning(
                "technique_library: voce '%s' ha verification.type=='body_regex' con "
                "expected che compila come regex valida ma sembra prosa libera piuttosto "
                "che un vero pattern (%d parole, soglia %d, o spazi multipli consecutivi): "
                "%r - voce CARICATA comunque (euristica, non verificabile con certezza), "
                "revisione manuale consigliata",
                entry_id,
                len(stripped.split()),
                _PROSE_WORD_THRESHOLD,
                expected,
            )
        return None

    if vtype in ("header_present", "header_absent"):
        header_name, _pattern = _parse_header_expected(expected)
        if not header_name:
            return (
                f"verification.expected per {vtype} non identifica un nome di header valido "
                f"(ricevuto {expected!r}, atteso '<HeaderName>' o '<HeaderName>: <pattern>')"
            )
        if any(ch.isspace() for ch in header_name):
            return (
                f"verification.expected per {vtype} contiene whitespace nel nome header "
                f"({header_name!r}) - un header HTTP reale non ha spazi nel nome; se intendevi "
                "verificare più di un header, serve una voce separata per ciascuno, non un AND "
                "nello stesso campo expected"
            )
        return None

    if vtype == "body_contains":
        # ora SCARTA la voce invece di limitarsi a un warning: sui dati
        stripped = expected.strip()
        if _looks_like_prose(stripped):
            return (
                f"verification.expected per body_contains sembra prosa libera piuttosto che "
                f"un frammento letterale di risposta ({len(stripped.split())} parole, soglia "
                f"{_PROSE_WORD_THRESHOLD}, o spazi multipli consecutivi): {expected!r} - un "
                "frammento letterale reale di body HTTP (un valore, un nome di campo, uno "
                "snippet JSON/HTML) è tipicamente poche parole senza spazi doppi; se è "
                "davvero il testo atteso, riscrivilo come sottostringa letterale più breve o "
                "passa a verification.type=='body_regex' con un pattern esplicito"
            )
        return None

    if vtype == "tool_sqlmap_injectable":
        if expected.strip():
            return (
                "verification.expected per tool_sqlmap_injectable deve essere vuoto "
                f"(il criterio è binario, derivato da SqlmapParsedResult.injectable - "
                f"nessun parametro aggiuntivo è previsto), trovato {expected!r}"
            )
        return None

    return None


def _validate_positive_sample(technique: Technique) -> Optional[str]:

    sample = (technique.validation_sample or "").strip()
    if not sample or technique.verification is None:
        return None
    vtype = technique.verification.type
    if vtype.value == "body_regex" or vtype.value == "tool_output_regex":
        try:
            if re.search(technique.verification.expected, sample) is None:
                return (
                    f"validation_sample non matcha verification.expected "
                    f"({technique.verification.expected!r}): il criterio non riconosce "
                    f"il campione positivo dichiarato"
                )
        except re.error as exc:
            return f"verification.expected non compila come regex: {exc}"
    elif vtype.value in ("body_contains", "tool_output_contains"):
        if technique.verification.expected not in sample:
            return (
                "validation_sample non contiene verification.expected "
                f"({technique.verification.expected!r})"
            )
    return None


def load_techniques_with_report(
    path: Optional[Path] = None,
    *,
    strict: bool = False,
    reject_duplicate_signatures: bool = False,
) -> tuple[dict[str, Technique], TechniqueLoadReport]:

    target = path if path is not None else current_techniques_path()
    with open(target, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}

    entries = raw.get("techniques", [])
    techniques: dict[str, Technique] = {}
    report = TechniqueLoadReport(path=str(target), total_entries=len(entries))
    signatures: dict[str, list[str]] = {}

    for entry in entries:
        entry_id = entry.get("id", "<senza id>")
        try:
            technique = Technique(**entry)
        except Exception as exc:  # noqa: BLE001 - voce malformata, non fatale
            logger.warning(
                "technique_library: voce '%s' scartata (schema non valido): %s",
                entry_id,
                exc,
            )
            report.issues.append(
                TechniqueLoadIssue(entry_id=entry_id, kind="schema", detail=str(exc))
            )
            continue

        verification_raw = entry.get("verification") or {}
        format_error = _validate_expected_format(entry_id, verification_raw)
        if format_error is not None:
            logger.warning(
                "technique_library: voce '%s' scartata (formato di verification.expected "
                "non valido per verification.type=%r): %s",
                entry_id,
                verification_raw.get("type"),
                format_error,
            )
            report.issues.append(
                TechniqueLoadIssue(
                    entry_id=entry_id, kind="expected_format", detail=format_error
                )
            )
            continue

        sample_error = _validate_positive_sample(technique)
        if sample_error is not None:
            logger.warning(
                "technique_library: voce '%s' scartata (validation_sample incoerente): %s",
                entry_id,
                sample_error,
            )
            report.issues.append(
                TechniqueLoadIssue(
                    entry_id=entry_id, kind="invalid_sample", detail=sample_error
                )
            )
            continue

        if technique.id in techniques:
            logger.warning(
                "technique_library: id duplicato '%s', tengo la prima occorrenza",
                entry_id,
            )
            report.issues.append(
                TechniqueLoadIssue(
                    entry_id=entry_id,
                    kind="duplicate_id",
                    detail=f"id già presente (vince la prima occorrenza: {technique.id})",
                )
            )
            continue

        signature = technique_signature(technique)
        signatures.setdefault(signature, []).append(technique.id)
        techniques[technique.id] = technique
        report.loaded_ids.append(technique.id)

    report.duplicate_signatures = {
        sig: ids for sig, ids in signatures.items() if len(ids) > 1
    }
    if reject_duplicate_signatures:
        for sig, ids in report.duplicate_signatures.items():
            report.issues.append(
                TechniqueLoadIssue(
                    entry_id=ids[0],
                    kind="duplicate_signature",
                    detail=f"firma {sig} condivisa da {sorted(ids)}",
                )
            )

    for technique in techniques.values():
        report.by_capability_type[technique.precondition.capability_type.value] = (
            report.by_capability_type.get(technique.precondition.capability_type.value, 0)
            + 1
        )
        report.by_status[technique.status.value] = (
            report.by_status.get(technique.status.value, 0) + 1
        )
        report.by_source[technique.source] = (
            report.by_source.get(technique.source, 0) + 1
        )

    logger.info(
        "technique_library: caricate %d/%d tecniche da %s (scartate: %d, "
        "gruppi duplicati: %d)",
        len(techniques),
        len(entries),
        target,
        report.discarded_count,
        len(report.duplicate_signatures),
    )
    if strict and report.issues:
        raise TechniqueLibraryError(report)
    return techniques, report


def load_techniques(path: Optional[Path] = None) -> dict[str, Technique]:
    techniques, _report = load_techniques_with_report(path)
    return techniques


def load_techniques_strict(path: Optional[Path] = None) -> dict[str, Technique]:

    techniques, _report = load_techniques_with_report(path, strict=True)
    return techniques


def _build_precondition_index(
    techniques: dict[str, Technique],
) -> dict[CapabilityType, list[Technique]]:
    index: dict[CapabilityType, list[Technique]] = {}
    for technique in techniques.values():
        index.setdefault(technique.precondition.capability_type, []).append(technique)
    return index


_TECHNIQUES, _LAST_LOAD_REPORT = load_techniques_with_report()
_PRECONDITION_INDEX: dict[CapabilityType, list[Technique]] = _build_precondition_index(
    _TECHNIQUES
)


def last_load_report() -> TechniqueLoadReport:

    return _LAST_LOAD_REPORT


def reload_techniques(path: Optional[Path] = None) -> TechniqueLoadReport:

    global _TECHNIQUES, _PRECONDITION_INDEX, _LAST_LOAD_REPORT
    techniques, report = load_techniques_with_report(path)
    _TECHNIQUES = techniques
    _PRECONDITION_INDEX = _build_precondition_index(techniques)
    _LAST_LOAD_REPORT = report
    return report


def _pattern_matches(pattern: str, value: Optional[str]) -> bool:
    if value is None:
        return False
    if pattern == "*":
        return True
    if pattern.startswith("regex:"):
        expr = pattern[len("regex:"):]
        try:
            return re.match(expr, value) is not None
        except re.error:
            logger.warning("technique_library: regex non valida nel pattern '%s'", pattern)
            return False
    return pattern == value


pattern_matches = _pattern_matches


def _precondition_satisfied(technique: Technique, node: CapabilityNode) -> bool:
    if technique.precondition.capability_type != node.capability_type:
        return False
    for key, pattern in technique.precondition.params_pattern.items():
        if not _pattern_matches(pattern, node.params.get(key)):
            return False
    return True


def is_eligible(technique: Technique, *, include_inactive: bool = False) -> bool:

    if technique.status == TechniqueStatus.DEPRECATED:
        return False
    if technique.status == TechniqueStatus.QUARANTINE:
        return include_inactive
    return True


def match_techniques(
    node: CapabilityNode, *, include_inactive: bool = False
) -> list[Technique]:
    candidates = _PRECONDITION_INDEX.get(node.capability_type, [])
    return [
        t
        for t in candidates
        if is_eligible(t, include_inactive=include_inactive)
        and _precondition_satisfied(t, node)
    ]


def technique_applies_to_node(
    technique: Technique, node: CapabilityNode, *, include_inactive: bool = False
) -> bool:
    """True se la tecnica è eleggibile e la sua precondition combacia col nodo.

    A differenza di ``match_techniques`` non consulta la libreria globale:
    funziona anche per una tecnica passata esplicitamente (draft, test,
    libreria alternativa).
    """
    return is_eligible(technique, include_inactive=include_inactive) and (
        _precondition_satisfied(technique, node)
    )


def node_has_no_matching_technique(node: CapabilityNode) -> bool:
    return not match_techniques(node)


def list_techniques(
    capability_type: Optional[CapabilityType] = None,
    *,
    include_inactive: bool = False,
) -> list[Technique]:
    if capability_type is None:
        source = list(_TECHNIQUES.values())
    else:
        source = list(_PRECONDITION_INDEX.get(capability_type, []))
    return [t for t in source if is_eligible(t, include_inactive=include_inactive)]


def get_technique(technique_id: str) -> Optional[Technique]:

    return _TECHNIQUES.get(technique_id)


def technique_to_yaml_source(technique: Technique) -> str:
    return yaml.dump(
        technique.model_dump(),
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
    )
