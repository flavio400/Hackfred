from __future__ import annotations

import re
import time

import yaml

from app import technique_library as tl
from app.models import Technique




def test_real_library_loads_without_discarded_entries() -> None:
    report = tl.last_load_report()
    assert report.total_entries > 0
    assert report.discarded_count == 0, report.to_dict()["issues"]
    assert report.loaded_count == report.total_entries


def test_real_library_has_no_duplicate_ids() -> None:
    ids = tl.last_load_report().loaded_ids
    assert len(ids) == len(set(ids))


def test_real_library_regexes_compile_and_samples_are_coherent() -> None:
    for technique in tl.list_techniques(include_inactive=True):
        if technique.verification is None:
            continue
        if technique.verification.type.value in ("body_regex", "tool_output_regex"):
            re.compile(technique.verification.expected)
        error = tl._validate_positive_sample(technique)
        assert error is None, (technique.id, error)


def test_duplicate_signatures_are_measured_not_fatal() -> None:
    report = tl.last_load_report()
    assert isinstance(report.duplicate_signatures, dict)
    assert report.ok
    assert sum(len(v) for v in report.duplicate_signatures.values()) <= report.loaded_count


def _technique(
    tid: str,
    *,
    pre: str = "sqli_error",
    post: str = "rce",
    target: str = "{target}",
    status: str = "active",
    source: str = "curated",
) -> dict:
    return {
        "id": tid,
        "name": tid,
        "precondition": {"capability_type": pre, "params_pattern": {"param": "*"}},
        "postcondition": {"capability_type": post, "params_derivation": {}},
        "payload_template": {
            "description": "test",
            "method": "GET",
            "target_hint": target,
            "notes": "",
        },
        "verification": {"type": "body_contains", "expected": "marker_ok"},
        "status": status,
        "source": source,
    }


def test_technique_signature_is_functional_not_cosmetic() -> None:
    a = Technique(**_technique("a", target="{target}?id=1"))
    b = Technique(**_technique("b", target="{target}?id=1"))
    c = Technique(**_technique("c", target="{target}?id=2"))
    assert tl.technique_signature(a) == tl.technique_signature(b)
    assert tl.technique_signature(a) != tl.technique_signature(c)


def test_status_filtering_excludes_quarantine_and_deprecated(tmp_path) -> None:
    path = tmp_path / "library.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "techniques": [
                    _technique("active_one", status="active"),
                    _technique("quarantined_one", status="quarantine"),
                    _technique("deprecated_one", status="deprecated"),
                ]
            }
        ),
        encoding="utf-8",
    )
    techniques, report = tl.load_techniques_with_report(path)
    assert report.discarded_count == 0
    assert set(techniques) == {"active_one", "quarantined_one", "deprecated_one"}

    active = [t.id for t in techniques.values() if tl.is_eligible(t)]
    with_inactive = [
        t.id for t in techniques.values() if tl.is_eligible(t, include_inactive=True)
    ]
    assert active == ["active_one"]
    assert set(with_inactive) == {"active_one", "quarantined_one"}


def test_strict_loader_rejects_a_malformed_entry(tmp_path) -> None:
    bad = _technique("bad_prose")
    bad["verification"] = {
        "type": "body_contains",
        "expected": "il messaggio di errore deve contenere il nome della tabella",
    }
    good = _technique("good_one")
    path = tmp_path / "library.yaml"
    path.write_text(
        yaml.safe_dump({"techniques": [good, bad]}), encoding="utf-8"
    )

    techniques, report = tl.load_techniques_with_report(path)
    assert set(techniques) == {"good_one"}
    assert report.discarded_count == 1
    assert report.issues[0].kind == "expected_format"

    try:
        tl.load_techniques_with_report(path, strict=True)
    except tl.TechniqueLibraryError as exc:
        assert exc.report.discarded_count == 1
    else:
        raise AssertionError("il caricamento strict avrebbe dovuto fallire")


def test_validation_sample_gate_rejects_non_matching_regex(tmp_path) -> None:
    entry = _technique("bad_sample")
    entry["verification"] = {"type": "body_regex", "expected": r"root:.*:0:0:"}
    entry["validation_sample"] = "questo campione non contiene passwd"
    path = tmp_path / "library.yaml"
    path.write_text(yaml.safe_dump({"techniques": [entry]}), encoding="utf-8")

    techniques, report = tl.load_techniques_with_report(path)
    assert techniques == {}
    assert report.issues[0].kind == "invalid_sample"


def test_one_thousand_techniques_load_and_index_quickly(tmp_path) -> None:

    pre_types = [
        "sqli_error",
        "ssrf",
        "idor",
        "xss_reflected",
        "xxe",
        "command_injection",
        "path_traversal",
        "jwt_forge",
        "deserialize_untrusted",
        "open_redirect",
    ]
    entries = [
        _technique(
            f"bulk_{i:04d}",
            pre=pre_types[i % len(pre_types)],
            target=f"{{target}}?variant={i}",
        )
        for i in range(1000)
    ]
    path = tmp_path / "bulk.yaml"
    path.write_text(yaml.safe_dump({"techniques": entries}), encoding="utf-8")

    started = time.perf_counter()
    techniques, report = tl.load_techniques_with_report(path)
    elapsed = time.perf_counter() - started

    assert len(techniques) == 1000
    assert report.discarded_count == 0
    assert report.loaded_count == 1000
    assert len(report.duplicate_signatures) == 0
    assert set(report.by_capability_type) == set(pre_types)
    assert all(count == 100 for count in report.by_capability_type.values())
    assert elapsed < 5.0, f"caricamento di 1000 tecniche troppo lento: {elapsed:.2f}s"

    from app.technique_library import _build_precondition_index
    from app.models import CapabilityType

    index = _build_precondition_index(techniques)
    assert len(index[CapabilityType.SQLI_ERROR]) == 100
