
from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml

from . import technique_library
from .llm_client import llm_client_curation

logger = logging.getLogger(__name__)

_MIGRATABLE_TYPES = {
    "status_code",
    "body_contains",
    "body_regex",
    "header_present",
    "header_absent",
}

_DEFAULT_TECHNIQUES_PATH = technique_library._DEFAULT_PATH
_DEFAULT_MAX_ATTEMPTS = 4




def _looks_like_prose_body_contains(expected: str) -> bool:
    stripped = expected.strip()
    return len(stripped) > 120 or bool(re.search(r"\s{2,}", stripped))


@dataclass
class IsolatedEntry:
    entry_id: str
    entry_index: int
    verification_type: str
    old_expected: str
    reason: str
    entry_raw: dict


def isolate_nonconformant_entries(raw_entries: list[dict]) -> list[IsolatedEntry]:
    isolated: list[IsolatedEntry] = []
    for idx, entry in enumerate(raw_entries):
        entry_id = entry.get("id", f"<senza id, indice {idx}>")
        verification = entry.get("verification") or {}
        vtype = verification.get("type")
        if vtype not in _MIGRATABLE_TYPES:
            continue
        expected = verification.get("expected", "")
        if not isinstance(expected, str):
            continue

        format_error = technique_library._validate_expected_format(entry_id, verification)
        if format_error is not None:
            isolated.append(
                IsolatedEntry(
                    entry_id=entry_id,
                    entry_index=idx,
                    verification_type=vtype,
                    old_expected=expected,
                    reason=f"validator: {format_error}",
                    entry_raw=entry,
                )
            )
            continue

        if vtype == "body_contains" and _looks_like_prose_body_contains(expected):
            isolated.append(
                IsolatedEntry(
                    entry_id=entry_id,
                    entry_index=idx,
                    verification_type=vtype,
                    old_expected=expected,
                    reason=(
                        "euristica body_contains: sembra prosa libera piuttosto che un "
                        "frammento letterale di risposta (stesso check che "
                        "technique_library._validate_expected_format logga come warning "
                        "senza scartare la voce)"
                    ),
                    entry_raw=entry,
                )
            )
    return isolated



_FORMAT_INSTRUCTIONS: dict[str, str] = {
    "status_code": (
        "Il nuovo expected deve essere una lista di interi separati da virgola, senza "
        "spazi, es. \"200,201\" oppure \"200\". Estrai SOLO i codici ESPLICITAMENTE "
        "menzionati nel testo attuale. Se il testo usa un linguaggio vago tipo \"o altra "
        "risposta che indica successo\" SENZA elencare codici numerici aggiuntivi, NON "
        "indovinare quali altri codici potrebbero valere: usa solo i codici scritti "
        "esplicitamente, o dichiara cannot_resolve se il testo non ne menziona nessuno "
        "in modo non ambiguo."
    ),
    "body_regex": (
        "Il nuovo expected deve essere una regex Python valida (deve compilare con "
        "re.compile), pensata per re.search sul body della risposta HTTP. Traduci il "
        "frammento letterale o il pattern descritto nel testo attuale in una regex "
        "specifica (usa (?i) se il confronto deve essere case-insensitive, come nelle "
        "regex già presenti nel resto della libreria). Non generalizzare oltre quello "
        "che il testo attuale descrive."
    ),
    "header_present": (
        "Il nuovo expected deve essere ESATTAMENTE nella forma '<HeaderName>' (qualunque "
        "valore, purché l'header sia presente) oppure '<HeaderName>: <pattern>' dove "
        "<pattern> è '*', una regex, o un valore esatto - un SOLO header per voce, niente "
        "AND fra due header diversi nello stesso campo. Se il testo attuale descrive una "
        "condizione su DUE header diversi (es. 'Access-Control-Allow-Origin ... AND "
        "Access-Control-Allow-Credentials ...'), lo schema di questo verification.type non "
        "può esprimere un AND fra due header: scegli l'header primario (quello che dà il "
        "nome alla tecnica / il soggetto principale della frase) per expected, e dichiara "
        "cannot_resolve spiegando che il vincolo sul secondo header andrebbe modellato "
        "come una voce separata o un cambio di verification.type - non comprimere le due "
        "condizioni in un unico campo."
    ),
    "header_absent": (
        "Stesse regole di header_present sopra, ma la condizione è che l'header NON sia "
        "presente (o non soddisfi il pattern)."
    ),
    "body_contains": (
        "Il nuovo expected deve essere una stringa che è un FRAMMENTO LETTERALE atteso nel "
        "body della risposta (non una descrizione del frammento). Estrai dal testo attuale "
        "il testo esatto, se citato esplicitamente (es. fra virgolette) o chiaramente "
        "implicito dal contesto; se il testo attuale descrive solo un CONCETTO astratto "
        "senza fornire alcun frammento letterale plausibile, dichiara cannot_resolve "
        "invece di inventare un testo che potrebbe non comparire mai nella risposta reale."
    ),
}

_SYSTEM_PROMPT = (
    "Sei un traduttore di formato per criteri di verifica di sicurezza. Il tuo UNICO "
    "compito è riscrivere il campo 'expected' di una verifica, già scritto in prosa "
    "libera dall'operatore, nella sintassi stretta richiesta dal suo verification.type - "
    "SENZA cambiare il significato, SENZA valutare se la tecnica è valida o utile, SENZA "
    "inventare dettagli che il contesto fornito non supporta. Se il testo attuale non "
    "basta a produrre un valore non ambiguo nella sintassi richiesta, dichiaralo "
    "esplicitamente invece di indovinare un valore plausibile.\n\n"
    "Rispondi SEMPRE con un singolo oggetto JSON, nient'altro (niente markdown, niente "
    "spiegazioni fuori dal JSON). Esattamente una delle due forme:\n"
    '  {"expected": "<il nuovo valore nella sintassi richiesta>"}\n'
    '  {"cannot_resolve": "<breve motivo per cui il contesto non basta>"}\n'
)


def _build_context_block(entry: dict) -> str:
    context = {
        "id": entry.get("id"),
        "name": entry.get("name"),
        "precondition": entry.get("precondition"),
        "postcondition": entry.get("postcondition"),
        "payload_template": entry.get("payload_template"),
        "notes": entry.get("notes"),
    }
    return yaml.safe_dump(context, sort_keys=False, allow_unicode=True, default_flow_style=False)


def _build_messages(
    isolated: IsolatedEntry,
    previous_candidate: Optional[str],
    previous_error: Optional[str],
) -> list[dict]:
    format_instr = _FORMAT_INSTRUCTIONS[isolated.verification_type]
    context_block = _build_context_block(isolated.entry_raw)

    user_parts = [
        f"verification.type = {isolated.verification_type!r}\n",
        f"Istruzioni di formato per questo tipo:\n{format_instr}\n",
        f"Contesto della tecnica (id/precondition/postcondition/payload_template/notes):\n"
        f"```yaml\n{context_block}```\n",
        f"Testo ATTUALE (non conforme) di verification.expected:\n"
        f"{isolated.old_expected!r}\n",
    ]
    if previous_candidate is not None and previous_error is not None:
        user_parts.append(
            f"Il tuo tentativo precedente è stato: {previous_candidate!r}\n"
            f"Non è stato accettato dal validatore per questo motivo: {previous_error}\n"
            "Correggi tenendo conto di questo errore specifico."
        )

    return [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": "\n".join(user_parts)},
    ]


def _parse_llm_json(content: Optional[str]) -> tuple[Optional[str], Optional[str], Optional[str]]:
    if content is None:
        return None, None, "risposta vuota dal modello (content=None)"
    text = content.strip()
    text = re.sub(r"^```(?:json)?\s*", "", text)
    text = re.sub(r"\s*```$", "", text)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, None, f"risposta non è JSON valido: {exc}"

    if not isinstance(parsed, dict):
        return None, None, f"risposta JSON non è un oggetto (ricevuto {type(parsed).__name__})"

    if "cannot_resolve" in parsed:
        reason = parsed.get("cannot_resolve")
        if not isinstance(reason, str) or not reason.strip():
            return None, None, "cannot_resolve presente ma vuoto o non stringa"
        return None, reason.strip(), None

    if "expected" in parsed:
        candidate = parsed.get("expected")
        if not isinstance(candidate, str):
            return None, None, f"'expected' non è una stringa (ricevuto {type(candidate).__name__})"
        if "\n" in candidate:
            return None, None, "la risposta contiene un valore multilinea, non patchabile"
        return candidate, None, None

    return None, None, "risposta JSON senza né 'expected' né 'cannot_resolve'"


@dataclass
class MigrationResult:
    entry: IsolatedEntry
    status: str
    new_expected: Optional[str] = None
    final_reason: str = ""
    attempts_log: list[str] = field(default_factory=list)


def regenerate_one(isolated: IsolatedEntry, max_attempts: int) -> MigrationResult:
    previous_candidate: Optional[str] = None
    previous_error: Optional[str] = None
    attempts_log: list[str] = []

    for attempt in range(1, max_attempts + 1):
        messages = _build_messages(isolated, previous_candidate, previous_error)
        try:
            response = llm_client_curation.chat(messages)
        except Exception as exc:  # noqa: BLE001 - errore di rete/provider, non fatale per lo script
            attempts_log.append(f"tentativo {attempt}: errore chiamata LLM: {exc}")
            previous_candidate, previous_error = None, f"errore di rete/provider: {exc}"
            continue

        message = response.choices[0].message if response.choices else None
        content = getattr(message, "content", None) if message else None
        candidate, cannot_resolve, parse_error = _parse_llm_json(content)

        if parse_error is not None:
            attempts_log.append(f"tentativo {attempt}: {parse_error} (risposta grezza: {content!r})")
            previous_candidate, previous_error = content, parse_error
            continue

        if cannot_resolve is not None:
            attempts_log.append(f"tentativo {attempt}: il modello ha dichiarato cannot_resolve: {cannot_resolve}")
            return MigrationResult(
                entry=isolated,
                status="manual_review",
                final_reason=f"modello: non risolvibile senza indovinare - {cannot_resolve}",
                attempts_log=attempts_log,
            )

        assert candidate is not None
        format_error = technique_library._validate_expected_format(
            isolated.entry_id, {"type": isolated.verification_type, "expected": candidate}
        )
        if format_error is None and isolated.verification_type == "body_contains":
            if _looks_like_prose_body_contains(candidate):
                format_error = (
                    "il nuovo valore soddisfa ancora l'euristica 'sembra prosa libera' "
                    "(lunghezza > 120 caratteri o whitespace multiplo) - non è un "
                    "miglioramento verificabile rispetto all'originale"
                )

        if format_error is None:
            attempts_log.append(f"tentativo {attempt}: accettato -> {candidate!r}")
            return MigrationResult(
                entry=isolated,
                status="accepted",
                new_expected=candidate,
                attempts_log=attempts_log,
            )

        attempts_log.append(f"tentativo {attempt}: rifiutato dal validator ({format_error}) -> {candidate!r}")
        previous_candidate, previous_error = candidate, format_error

    return MigrationResult(
        entry=isolated,
        status="manual_review",
        final_reason=f"esauriti {max_attempts} tentativi senza un output conforme al validator",
        attempts_log=attempts_log,
    )




def write_review_file(results: list[MigrationResult], path: Path) -> None:
    accepted = [r for r in results if r.status == "accepted"]
    manual = [r for r in results if r.status == "manual_review"]

    lines: list[str] = []
    lines.append("# Review migrazione verification.expected\n")
    lines.append(
        f"{len(results)} voci isolate come non conformi - "
        f"{len(accepted)} accettate (rigenerate e validate), "
        f"{len(manual)} lasciate a revisione manuale.\n"
    )

    lines.append("\n## Accettate (vecchio / nuovo expected)\n")
    if not accepted:
        lines.append("\n(nessuna)\n")
    for r in accepted:
        lines.append(f"\n### `{r.entry.entry_id}` (verification.type = `{r.entry.verification_type}`)\n")
        lines.append(f"- **motivo isolamento**: {r.entry.reason}\n")
        lines.append(f"- **vecchio**: `{r.entry.old_expected}`\n")
        lines.append(f"- **nuovo**:   `{r.new_expected}`\n")
        lines.append("- **log tentativi**:\n")
        for a in r.attempts_log:
            lines.append(f"  - {a}\n")

    lines.append("\n## Da rivedere a mano (nessuna modifica applicata)\n")
    if not manual:
        lines.append("\n(nessuna)\n")
    for r in manual:
        lines.append(f"\n### `{r.entry.entry_id}` (verification.type = `{r.entry.verification_type}`)\n")
        lines.append(f"- **motivo isolamento**: {r.entry.reason}\n")
        lines.append(f"- **expected attuale (invariato)**: `{r.entry.old_expected}`\n")
        lines.append(f"- **motivo mancata accettazione**: {r.final_reason}\n")
        lines.append("- **log tentativi**:\n")
        for a in r.attempts_log:
            lines.append(f"  - {a}\n")

    path.write_text("".join(lines), encoding="utf-8")
    logger.info("review: scritto %s (%d accettate, %d da rivedere a mano)", path, len(accepted), len(manual))


def write_results_json(results: list[MigrationResult], path: Path) -> None:
    payload = [
        {
            "id": r.entry.entry_id,
            "verification_type": r.entry.verification_type,
            "isolation_reason": r.entry.reason,
            "old_expected": r.entry.old_expected,
            "status": r.status,
            "new_expected": r.new_expected,
            "final_reason": r.final_reason,
            "attempts_log": r.attempts_log,
        }
        for r in results
    ]
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")




def _yaml_dquote(value: str) -> str:
    if "\n" in value:
        raise ValueError("valore multilinea: non patchabile su una singola riga YAML")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _find_entry_block(lines: list[str], entry_id: str) -> tuple[int, int]:
    start_pattern = re.compile(r"^  - id:\s*" + re.escape(entry_id) + r"\s*$")
    next_entry_pattern = re.compile(r"^  - id:\s*\S")

    starts = [i for i, line in enumerate(lines) if start_pattern.match(line)]
    if not starts:
        raise ValueError(f"id '{entry_id}' non trovato nel file (nessuna riga '  - id: {entry_id}')")
    if len(starts) > 1:
        raise ValueError(f"id '{entry_id}' trovato {len(starts)} volte nel file - atteso univoco")

    start = starts[0]
    end = len(lines)
    for i in range(start + 1, len(lines)):
        if next_entry_pattern.match(lines[i]):
            end = i
            break
    return start, end


def _patch_expected_line(lines: list[str], entry_id: str, new_expected: str) -> None:
    start, end = _find_entry_block(lines, entry_id)
    block = lines[start:end]

    verification_idx = None
    for i, line in enumerate(block):
        if re.match(r"^    verification:\s*$", line):
            verification_idx = i
            break
    if verification_idx is None:
        raise ValueError(f"id '{entry_id}': nessuna riga '    verification:' trovata nel blocco")

    sub_end = len(block)
    for i in range(verification_idx + 1, len(block)):
        # es. confidence_baseline/notes) che non sia essa stessa parte di
        stripped = block[i].rstrip("\n")
        if stripped.strip() == "":
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        if indent <= 4:
            sub_end = i
            break

    expected_idx = None
    for i in range(verification_idx + 1, sub_end):
        if re.match(r"^      expected:", block[i]):
            expected_idx = i
            break
    if expected_idx is None:
        raise ValueError(f"id '{entry_id}': nessuna riga '      expected:' trovata nel sottoblocco verification")

    lines[start + expected_idx] = f"      expected: {_yaml_dquote(new_expected)}\n"


def apply_patches(original_lines: list[str], accepted: list[MigrationResult]) -> list[str]:
    patched = list(original_lines)
    for r in accepted:
        assert r.new_expected is not None
        _patch_expected_line(patched, r.entry.entry_id, r.new_expected)
    return patched




def sanity_check_proposed(proposed_text: str, accepted: list[MigrationResult]) -> list[str]:
    problems: list[str] = []
    try:
        parsed = yaml.safe_load(proposed_text)
    except yaml.YAMLError as exc:
        return [f"il file proposto non è YAML valido dopo il patch: {exc}"]

    by_id = {e.get("id"): e for e in parsed.get("techniques", []) if isinstance(e, dict)}
    for r in accepted:
        entry = by_id.get(r.entry.entry_id)
        if entry is None:
            problems.append(f"'{r.entry.entry_id}': non trovato nel file proposto dopo il patch")
            continue
        verification = entry.get("verification") or {}
        if verification.get("expected") != r.new_expected:
            problems.append(
                f"'{r.entry.entry_id}': expected nel file proposto "
                f"({verification.get('expected')!r}) non combacia col valore accettato "
                f"({r.new_expected!r})"
            )
            continue
        format_error = technique_library._validate_expected_format(r.entry.entry_id, verification)
        if format_error is not None:
            problems.append(
                f"'{r.entry.entry_id}': ancora non conforme nel file proposto dopo il patch: {format_error}"
            )
    return problems




def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument(
        "--techniques-path",
        type=Path,
        default=_DEFAULT_TECHNIQUES_PATH,
        help="Path di techniques.yaml (default: quello accanto a technique_library.py)",
    )
    parser.add_argument(
        "--max-attempts",
        type=int,
        default=_DEFAULT_MAX_ATTEMPTS,
        help=f"Tentativi massimi di rigenerazione per voce (default: {_DEFAULT_MAX_ATTEMPTS})",
    )
    parser.add_argument(
        "--review-output",
        type=Path,
        default=None,
        help="Path del file di review Markdown (default: techniques_migration_review.md accanto a techniques.yaml)",
    )
    parser.add_argument(
        "--results-json",
        type=Path,
        default=None,
        help="Path del companion JSON machine-readable (default: techniques_migration_results.json accanto a techniques.yaml)",
    )
    parser.add_argument(
        "--proposed-output",
        type=Path,
        default=None,
        help="Path del techniques.yaml proposto con le patch applicate (default: techniques.proposed.yaml accanto all'originale)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help=(
            "Dopo aver scritto review+proposed, sovrascrive DAVVERO techniques.yaml con la "
            "versione proposta. Senza questo flag lo script è un dry-run: produce solo i "
            "file di review/proposed, non tocca l'originale. Vedi il docstring di modulo "
            "per il perché questo non è il default."
        ),
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    techniques_path: Path = args.techniques_path
    review_path = args.review_output or techniques_path.with_name("techniques_migration_review.md")
    results_json_path = args.results_json or techniques_path.with_name("techniques_migration_results.json")
    proposed_path = args.proposed_output or techniques_path.with_name("techniques.proposed.yaml")

    raw_text = techniques_path.read_text(encoding="utf-8")
    raw = yaml.safe_load(raw_text) or {}
    raw_entries = raw.get("techniques", [])
    logger.info("letto %s: %d voci totali", techniques_path, len(raw_entries))

    isolated = isolate_nonconformant_entries(raw_entries)
    logger.info("isolate %d voci non conformi su %d", len(isolated), len(raw_entries))
    if not isolated:
        logger.info("nessuna voce da migrare - niente da fare")
        return 0

    results: list[MigrationResult] = []
    for i, entry in enumerate(isolated, start=1):
        logger.info(
            "[%d/%d] rigenerazione '%s' (type=%s)...",
            i,
            len(isolated),
            entry.entry_id,
            entry.verification_type,
        )
        result = regenerate_one(entry, args.max_attempts)
        logger.info("  -> %s", result.status if result.status == "accepted" else f"{result.status}: {result.final_reason}")
        results.append(result)

    write_review_file(results, review_path)
    write_results_json(results, results_json_path)

    accepted = [r for r in results if r.status == "accepted"]
    manual = [r for r in results if r.status == "manual_review"]
    logger.info(
        "rigenerazione completata: %d accettate, %d da rivedere a mano (vedi %s)",
        len(accepted),
        len(manual),
        review_path,
    )

    if not accepted:
        logger.info("nessuna voce accettata - nessuna patch da scrivere")
        return 0

    original_lines = raw_text.splitlines(keepends=True)
    try:
        patched_lines = apply_patches(original_lines, accepted)
    except ValueError as exc:
        logger.error("patch fallita, NESSUN file scritto: %s", exc)
        return 1
    proposed_text = "".join(patched_lines)

    problems = sanity_check_proposed(proposed_text, accepted)
    if problems:
        logger.error("sanity check del file proposto fallito, NESSUN file scritto:")
        for p in problems:
            logger.error("  - %s", p)
        return 1

    proposed_path.write_text(proposed_text, encoding="utf-8")
    logger.info("scritto %s (%d voci patchate, verificato YAML valido + conforme al validator)", proposed_path, len(accepted))

    if args.apply:
        techniques_path.write_text(proposed_text, encoding="utf-8")
        logger.info("--apply: %s sovrascritto con la versione proposta", techniques_path)
    else:
        logger.info(
            "dry-run (nessun --apply): %s NON modificato. Rivedi %s, poi rilancia con --apply "
            "per applicare (o copia manualmente %s sopra %s).",
            techniques_path,
            review_path,
            proposed_path,
            techniques_path,
        )

    if manual:
        logger.warning(
            "%d voci restano non conformi e NON sono state toccate (revisione manuale "
            "necessaria, vedi %s): %s",
            len(manual),
            review_path,
            ", ".join(r.entry.entry_id for r in manual),
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
