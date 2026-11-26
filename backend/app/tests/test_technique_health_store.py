from __future__ import annotations

from app.tests._support import install_test_store

store = install_test_store()

from app.models import HopVerificationOutcome, TechniqueAttempt  # noqa: E402


def _attempt(technique_id: str, outcome: HopVerificationOutcome, ts: float) -> TechniqueAttempt:
    return TechniqueAttempt(
        hunt_id="hunt-health",
        chain_id="chain-health",
        node_id="node-health",
        node_key="sqli_error|https://x|{}",
        technique_id=technique_id,
        target="https://x",
        outcome=outcome,
        created_at=ts,
    )


def test_attempt_summary_counts_last_timestamps_and_consecutive_failures() -> None:
    store.record_technique_attempt(
        _attempt("t_consecutive", HopVerificationOutcome.SUCCESS, 100.0)
    )
    store.record_technique_attempt(
        _attempt("t_consecutive", HopVerificationOutcome.FAILURE, 200.0)
    )
    store.record_technique_attempt(
        _attempt("t_consecutive", HopVerificationOutcome.ERROR, 300.0)
    )
    store.record_technique_attempt(
        _attempt("t_consecutive", HopVerificationOutcome.STUBBED, 400.0)
    )

    summary = store.technique_attempt_summary()["t_consecutive"]
    assert summary["attempts"] == 3
    assert summary["successes"] == 1
    assert summary["failures"] == 2
    assert summary["consecutive_failures"] == 2
    assert summary["last_success_at"] == 100.0
    assert summary["last_failure_at"] == 300.0


def test_consecutive_failures_reset_after_a_success() -> None:
    store.record_technique_attempt(
        _attempt("t_reset", HopVerificationOutcome.FAILURE, 10.0)
    )
    store.record_technique_attempt(
        _attempt("t_reset", HopVerificationOutcome.FAILURE, 20.0)
    )
    store.record_technique_attempt(
        _attempt("t_reset", HopVerificationOutcome.SUCCESS, 30.0)
    )

    summary = store.technique_attempt_summary()["t_reset"]
    assert summary["consecutive_failures"] == 0
    assert summary["successes"] == 1
    assert summary["failures"] == 2
