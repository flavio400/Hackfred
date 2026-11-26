from __future__ import annotations

import logging
import shutil
from dataclasses import dataclass, field
from typing import Callable, Optional

from .config import settings
from .models import CapabilityNode, CapabilityType, Technique, ToolName
from .payload_instantiation import render_payload_template

logger = logging.getLogger("hackfred.tool_payload_instantiation")




@dataclass(frozen=True)
class ToolProfile:
    allowed_template_flags: dict[str, str]
    known_destructive_flags: frozenset[str] = field(default_factory=frozenset)
    numeric_clamps: dict[str, tuple[int, Callable[[], int]]] = field(default_factory=dict)
    mandatory_template_flags: frozenset[str] = field(default_factory=frozenset)
    build_forced_args: Callable[[Technique, str], Optional[list[str]]] = field(
        default=lambda technique, target_url: None
    )
    extra_value_checks: dict[str, Callable[[str], bool]] = field(default_factory=dict)



_SQLMAP_ALLOWED_TEMPLATE_FLAGS: dict[str, str] = {
    "-p": "parametro HTTP da testare (nome, non valore)",
    "--risk": "livello di rischio dei payload (clamped)",
    "--level": "livello di profondità dei test (clamped)",
    "--time-sec": "secondi di attesa per i test time-based",
    "--threads": "parallelismo interno di sqlmap (clamped)",
    "--random-agent": "User-Agent casuale (flag booleano)",
}

_SQLMAP_KNOWN_DESTRUCTIVE_FLAGS = frozenset({
    "--dump", "--dump-all", "--sql-shell", "--sql-query", "--os-shell",
    "--os-pwn", "--os-cmd", "--file-read", "--file-write", "--file-dest",
    "--tamper", "--proxy", "--eval", "-c", "--config-file", "--all",
    "--passwords", "--privileges", "--users", "--search", "--purge",
})

_SQLMAP_TECHNIQUE_LETTERS: dict[CapabilityType, str] = {
    CapabilityType.SQLI_BOOLEAN: "B",
    CapabilityType.SQLI_ERROR: "EU",
}

_SQLMAP_NUMERIC_CLAMPS: dict[str, tuple[int, Callable[[], int]]] = {
    "--risk": (1, lambda: settings.sqlmap_max_risk),
    "--level": (1, lambda: settings.sqlmap_max_level),
    "--threads": (1, lambda: settings.sqlmap_max_threads),
}


def _sqlmap_forced_args(technique: Technique, target_url: str) -> Optional[list[str]]:
    technique_letters = _SQLMAP_TECHNIQUE_LETTERS.get(
        technique.precondition.capability_type
    )
    if technique_letters is None:
        logger.info(
            "instantiate_tool_invocation: capability_type %s non ha un "
            "mapping sqlmap --technique noto, hop non instanziabile "
            "(tecnica %s)",
            technique.precondition.capability_type, technique.id,
        )
        return None
    return ["-u", target_url, "--batch", "--technique", technique_letters]


_SQLMAP_PROFILE = ToolProfile(
    allowed_template_flags=_SQLMAP_ALLOWED_TEMPLATE_FLAGS,
    known_destructive_flags=_SQLMAP_KNOWN_DESTRUCTIVE_FLAGS,
    numeric_clamps=_SQLMAP_NUMERIC_CLAMPS,
    mandatory_template_flags=frozenset(),
    build_forced_args=_sqlmap_forced_args,
)



_NUCLEI_ALLOWED_TEMPLATE_FLAGS: dict[str, str] = {
    "-t": "percorso di UN singolo file di template nuclei (mai una "
          "directory/tag generico - vedi _nuclei_value_checks)",
    "-severity": "filtro di severità dei template (es. 'info,low')",
    "-c": "concorrenza interna di nuclei (clamped)",
    "-rate-limit": "richieste al secondo massime verso il target (clamped)",
    "-timeout": "timeout per singola richiesta del template, in secondi",
    "-retries": "numero di retry per richiesta fallita",
}

_NUCLEI_KNOWN_DESTRUCTIVE_FLAGS = frozenset({
    "-dast", "-fuzz", "-im", "-irr", "-headless",
})

_NUCLEI_NUMERIC_CLAMPS: dict[str, tuple[int, Callable[[], int]]] = {
    "-c": (1, lambda: settings.nuclei_max_concurrency),
    "-rate-limit": (1, lambda: settings.nuclei_max_rate_limit),
}


def _nuclei_template_is_single_file(value: str) -> bool:
    candidate = value.strip()
    return bool(candidate) and not candidate.endswith("/") and candidate.endswith((".yaml", ".yml"))


def _nuclei_forced_args(technique: Technique, target_url: str) -> Optional[list[str]]:
    return [
        "-u", target_url,
        "-silent", "-jsonl", "-no-color", "-duc",
    ]


_NUCLEI_PROFILE = ToolProfile(
    allowed_template_flags=_NUCLEI_ALLOWED_TEMPLATE_FLAGS,
    known_destructive_flags=_NUCLEI_KNOWN_DESTRUCTIVE_FLAGS,
    numeric_clamps=_NUCLEI_NUMERIC_CLAMPS,
    mandatory_template_flags=frozenset({"-t"}),
    build_forced_args=_nuclei_forced_args,
    extra_value_checks={"-t": _nuclei_template_is_single_file},
)



_TOOL_PROFILES: dict[ToolName, ToolProfile] = {
    ToolName.SQLMAP: _SQLMAP_PROFILE,
    ToolName.NUCLEI: _NUCLEI_PROFILE,
}


def _profile_for(tool_name: ToolName) -> Optional[ToolProfile]:
    return _TOOL_PROFILES.get(tool_name)


def instantiate_tool_invocation(
    technique: Technique, source_node: CapabilityNode
) -> Optional[list[str]]:
    
    if technique.execution_kind != "tool" or technique.tool_invocation is None:
        logger.warning(
            "instantiate_tool_invocation: chiamata su una Technique non "
            "tool-backed (id=%s, execution_kind=%s) - errore del chiamante",
            technique.id, technique.execution_kind,
        )
        return None

    inv = technique.tool_invocation

    profile = _profile_for(inv.tool_name)
    if profile is None:
        logger.warning(
            "instantiate_tool_invocation: tool_name %s senza ToolProfile "
            "registrato, hop non instanziabile (fail-closed)",
            inv.tool_name,
        )
        return None

    binary = shutil.which(inv.tool_name.value)
    if binary is None:
        logger.warning(
            "instantiate_tool_invocation: binario '%s' non trovato nel "
            "PATH, hop non instanziabile",
            inv.tool_name.value,
        )
        return None

    if inv.target_param == "target":
        target_url = source_node.target
    else:
        target_url = source_node.params.get(inv.target_param)
    if not (target_url or "").strip():
        logger.info(
            "instantiate_tool_invocation: target_param '%s' non risolvibile "
            "sul nodo %s (tecnica %s), hop non instanziabile",
            inv.target_param, source_node.id, technique.id,
        )
        return None

    forced = profile.build_forced_args(technique, target_url)
    if forced is None:
        return None

    argv: list[str] = [binary, *forced]

    seen_flags: set[str] = set()
    for arg in inv.fixed_args:
        if arg.flag not in profile.allowed_template_flags:
            reason = (
                "flag esplicitamente vietato (solo modalità non distruttiva "
                "ammessa per un hop tool-backed)"
                if arg.flag in profile.known_destructive_flags
                else "flag non presente nell'allowlist per questo tool"
            )
            logger.warning(
                "instantiate_tool_invocation: tecnica %s dichiara il flag "
                "'%s' (%s), hop non instanziabile - nessuna richiesta/"
                "invocazione verrà tentata",
                technique.id, arg.flag, reason,
            )
            return None

        value: Optional[str]
        if arg.value_template:
            value = render_payload_template(arg.value_template, source_node)
            if value is None:
                logger.info(
                    "instantiate_tool_invocation: value_template del flag "
                    "'%s' non risolvibile sul nodo %s (tecnica %s), hop "
                    "non instanziabile",
                    arg.flag, source_node.id, technique.id,
                )
                return None
        else:
            value = None

        if arg.flag in profile.numeric_clamps and value is not None:
            min_value, max_getter = profile.numeric_clamps[arg.flag]
            try:
                numeric = int(value)
            except (TypeError, ValueError):
                logger.warning(
                    "instantiate_tool_invocation: valore non numerico '%s' "
                    "per il flag '%s' (tecnica %s), hop non instanziabile",
                    value, arg.flag, technique.id,
                )
                return None
            clamped = max(min_value, min(numeric, max_getter()))
            if clamped != numeric:
                logger.info(
                    "instantiate_tool_invocation: valore %d del flag '%s' "
                    "clampato a %d (tetto configurato, tecnica %s)",
                    numeric, arg.flag, clamped, technique.id,
                )
            value = str(clamped)

        if value is not None and arg.flag in profile.extra_value_checks:
            if not profile.extra_value_checks[arg.flag](value):
                logger.warning(
                    "instantiate_tool_invocation: valore '%s' del flag '%s' "
                    "rifiutato dalla validazione aggiuntiva del profilo "
                    "(tecnica %s), hop non instanziabile",
                    value, arg.flag, technique.id,
                )
                return None

        argv.append(arg.flag)
        if value is not None:
            argv.append(value)
        seen_flags.add(arg.flag)

    missing_mandatory = profile.mandatory_template_flags - seen_flags
    if missing_mandatory:
        logger.warning(
            "instantiate_tool_invocation: tecnica %s non dichiara i flag "
            "obbligatori %s per tool_name %s, hop non instanziabile - "
            "nessun invocazione generica 'scansiona tutto' ammessa",
            technique.id, sorted(missing_mandatory), inv.tool_name,
        )
        return None

    return argv
