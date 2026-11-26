from __future__ import annotations

from app import signal_registry as sr
from app import technique_coverage_audit as audit
from app.models import CapabilityType


VALID_TYPES = {t.value for t in CapabilityType}


def test_every_signal_maps_to_a_real_capability_type() -> None:
    for name, spec in sr.SIGNAL_SPECS.items():
        assert spec.capability_type.value in VALID_TYPES, (name, spec)
        assert 1 <= spec.confidence <= 5, (name, spec.confidence)


def test_seedable_map_contains_no_operator_only_signal() -> None:
    for name in sr.OPERATOR_ONLY_UNMAPPED_SIGNALS:
        assert name not in sr.SIGNAL_TYPE_TO_CAPABILITY


def test_new_signals_are_no_longer_collapsed_into_generic_types() -> None:
    expected = {
        "csrf_candidate": "csrf",
        "xml_endpoint_observed": "xxe",
        "serialized_cookie_observed": "deserialize_untrusted",
        "encrypted_blob_param": "padding_oracle",
        "websocket_endpoint": "websocket_abuse",
        "dom_clobbering": "dom_clobbering",
        "postmessage_no_origin_check": "postmessage_misconfig",
        "takeover_candidate": "subdomain_takeover",
        "cloud_key": "cloud_key_exposure",
        "http_parameter_pollution": "parameter_pollution",
    }
    for signal, cap in expected.items():
        assert sr.map_signal_type_to_capability(signal) == cap, signal


def test_operator_only_signal_is_not_seeded() -> None:
    assert sr.map_signal_type_to_capability("version_disclosure") == "version_disclosure"
    assert sr.is_operator_only("version_disclosure")
    assert not sr.is_operator_only("sqli_candidate")


def test_prefix_signals_still_work() -> None:
    assert sr.map_signal_type_to_capability("sensitive_data:aws_key") == "credential_leak"
    assert sr.map_signal_type_to_capability("cloud_key:gcp") == "cloud_key_exposure"
    assert sr.confidence_for_signal("sensitive_data:aws_key") == 4


def test_seedable_types_are_a_subset_of_the_enum() -> None:
    seedable = sr.seedable_capability_types()
    assert seedable <= VALID_TYPES
    for cap in (
        "csrf",
        "dom_xss",
        "subdomain_takeover",
        "cloud_key_exposure",
        "parameter_pollution",
        "websocket_abuse",
    ):
        assert cap in seedable, cap


def test_audit_report_is_consistent() -> None:
    report = sr.audit_report()
    assert report["total_signals"] == len(sr.SIGNAL_SPECS)
    assert set(report["seedable_capability_types"]) == sr.seedable_capability_types()
    for cap, names in report["seedable_by_capability_type"].items():
        assert cap in VALID_TYPES
        for name in names:
            assert sr.map_signal_type_to_capability(name) == cap


def test_coverage_audit_includes_scale_measures() -> None:
    report = audit.build_coverage_audit_report()
    assert report.total_techniques >= 300
    assert report.library_load_issues == 0
    assert isinstance(report.capability_types_without_techniques, list)
    assert isinstance(report.duplicate_signature_groups, list)
    assert report.technique_status_counts.get("active", 0) >= 300
    assert "csrf" in report.signals_by_capability_type
    payload = report.to_json_dict()
    assert "capability_types_without_techniques" in payload
    assert "technique_status_counts" in payload
    assert "duplicate_signature_groups" in payload
