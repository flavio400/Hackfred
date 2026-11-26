
from __future__ import annotations

import ast
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
APP_DIR = BACKEND_ROOT / "app"
SLOTS_FILE = APP_DIR / "llm_slots.py"

_ALLOWED_WITHOUT_SLOT: set[str] = set()


def _load_registry() -> tuple[set[str], set[str]]:
    tree = ast.parse(SLOTS_FILE.read_text(encoding="utf-8"), filename=str(SLOTS_FILE))
    slot_names: set[str] = set()
    constant_names: set[str] = set()
    for node in tree.body:
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1):
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name):
            continue
        if target.id == "SLOTS" and isinstance(node.value, ast.Dict):
            for key in node.value.keys:
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    slot_names.add(key.value)
        elif target.id.isupper() and isinstance(node.value, ast.Constant):
            if isinstance(node.value.value, str):
                constant_names.add(target.id)
                slot_names.add(node.value.value)
    return slot_names, constant_names


def _iter_sources() -> list[Path]:
    return sorted(
        path
        for path in APP_DIR.rglob("*.py")
        if "__pycache__" not in path.parts and "tests" not in path.parts
    )


def _check_source(
    path: Path,
    slot_names: set[str],
    constant_names: set[str],
) -> list[str]:
    violations: list[str] = []
    relative = path.relative_to(BACKEND_ROOT)
    text = path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError as exc:
        return [f"{relative}:{exc.lineno}: errore di sintassi: {exc.msg}"]

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "llm_slots"
            and node.attr.isupper()
            and node.attr not in constant_names
        ):
            violations.append(
                f"{relative}:{node.lineno}: llm_slots.{node.attr} non e' una "
                "costante esportata dal registro"
            )
        if isinstance(node, ast.Call):
            for keyword in node.keywords:
                if keyword.arg != "json_slot":
                    continue
                value = keyword.value
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    if value.value not in slot_names:
                        violations.append(
                            f"{relative}:{node.lineno}: json_slot={value.value!r} "
                            "non esiste in llm_slots.SLOTS"
                        )
            func = node.func
            func_name = (
                func.id
                if isinstance(func, ast.Name)
                else func.attr
                if isinstance(func, ast.Attribute)
                else ""
            )
            if func_name == "run_micro_judge":
                has_slot = any(kw.arg == "json_slot" for kw in node.keywords)
                key = f"{relative}:{node.lineno}"
                if not has_slot and key not in _ALLOWED_WITHOUT_SLOT:
                    violations.append(
                        f"{key}: run_micro_judge() senza json_slot= "
                        "(aggiungere lo slot o l'eccezione documentata)"
                    )
    return violations


def _check_registry_coherence() -> list[str]:
    violations: list[str] = []
    tree = ast.parse(
        SLOTS_FILE.read_text(encoding="utf-8"), filename=str(SLOTS_FILE)
    )
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
            continue
        if node.func.id != "LLMSlot":
            continue
        kwargs = {kw.arg: kw.value for kw in node.keywords if kw.arg}
        decision = kwargs.get("decision_field")
        required = kwargs.get("required_fields")
        if (
            isinstance(decision, ast.Constant)
            and isinstance(decision.value, str)
            and decision.value
            and isinstance(required, ast.Tuple)
        ):
            names = [
                elt.value
                for elt in required.elts
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
            ]
            if names and decision.value not in names:
                violations.append(
                    f"llm_slots.py: slot con decision_field={decision.value!r} "
                    f"assente da required_fields {names!r}"
                )
    return violations


def main(argv: list[str]) -> int:
    quiet = "--quiet" in argv
    if not SLOTS_FILE.is_file():
        print(f"ERRORE: {SLOTS_FILE} non trovato", file=sys.stderr)
        return 1

    slot_names, constant_names = _load_registry()
    violations: list[str] = []
    if not slot_names:
        violations.append("llm_slots.py non dichiara nessuno slot")

    for path in _iter_sources():
        if path == SLOTS_FILE:
            continue
        violations.extend(_check_source(path, slot_names, constant_names))
    violations.extend(_check_registry_coherence())

    if violations:
        print("Violazioni del contratto slot LLM:", file=sys.stderr)
        for violation in violations:
            print(f"  - {violation}", file=sys.stderr)
        return 1

    if not quiet:
        print(f"OK: {len(slot_names)} slot LLM, nessuna violazione.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
