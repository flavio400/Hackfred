
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parents[1]
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app import technique_coverage_audit as audit  # noqa: E402
from app import technique_health  # noqa: E402
from app import technique_library as tl  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="output JSON")
    parser.add_argument(
        "--reject-duplicates",
        action="store_true",
        help="tratta i duplicati funzionali come errori (consigliato per le nuove voci)",
    )
    args = parser.parse_args()

    try:
        _techniques, load_report = tl.load_techniques_with_report(
            strict=True, reject_duplicate_signatures=args.reject_duplicates
        )
        load_error = None
    except tl.TechniqueLibraryError as exc:
        load_report = exc.report
        load_error = str(exc)

    coverage = audit.build_coverage_audit_report()
    health = technique_health.health_report()

    problems: list[str] = []
    if load_error:
        problems.append(load_error)
    if args.reject_duplicates and load_report.duplicate_signatures:
        problems.append(
            f"{len(load_report.duplicate_signatures)} gruppi di duplicati funzionali"
        )

    if args.json:
        print(
            json.dumps(
                {
                    "ok": not problems,
                    "problems": problems,
                    "library": load_report.to_dict(),
                    "coverage": coverage.to_json_dict(),
                    "health": health["summary"],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print("=== LIBRERIA ===")
        print(
            f"caricate {load_report.loaded_count}/{load_report.total_entries}, "
            f"scartate {load_report.discarded_count}, "
            f"gruppi duplicati {len(load_report.duplicate_signatures)}"
        )
        if load_report.issues:
            for issue in load_report.issues[:20]:
                print(f"  - {issue.entry_id}: {issue.kind}: {issue.detail}")
        print()
        print(coverage.to_text())
        print()
        print("=== SALUTE ===")
        print(json.dumps(health["summary"], indent=2, ensure_ascii=False))
        if health["quarantined"]:
            print("Quarantena:")
            for item in health["quarantined"][:20]:
                print(
                    f"  - {item['technique_id']}: {item['quarantine_reason']} "
                    f"({item['successes']}/{item['attempts']})"
                )
        if problems:
            print()
            for problem in problems:
                print(f"ERRORE: {problem}", file=sys.stderr)

    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
