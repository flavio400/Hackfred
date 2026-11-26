from __future__ import annotations

import pytest

from app import authorization
from app.config import settings
from app.models import ScopeTarget
from app.tests._support import install_test_store


@pytest.fixture()
def scoped_store(monkeypatch):
    store = install_test_store()
    authorization.store = store
    store.add_scope_target(ScopeTarget(pattern="example.com"))
    monkeypatch.setattr(settings, "scope_enforcement_enabled", True)
    return store


def test_run_nuclei_single_target_is_extracted():
    assert authorization._targets_for_tool_call(
        "run_nuclei", {"target": "https://app.example.com/login"}
    ) == ["app.example.com"]


def test_run_nuclei_target_list_is_deduped():
    hosts = authorization._targets_for_tool_call(
        "run_nuclei",
        {
            "target": [
                "https://a.example.com",
                "https://a.example.com/x",
                "b.example.com:8443",
            ]
        },
    )
    assert hosts == ["a.example.com", "b.example.com"]


def test_run_nuclei_list_file_is_read(tmp_path):
    path = tmp_path / "targets.txt"
    path.write_text(
        "# commento\nhttps://a.example.com\nb.example.com:443\n\n", encoding="utf-8"
    )
    assert authorization._targets_for_tool_call(
        "run_nuclei", {"list_file": str(path)}
    ) == ["a.example.com", "b.example.com"]


def test_run_nuclei_in_scope_is_allowed(scoped_store):
    assert authorization._enforce_scope(
        "run_nuclei", {"target": "https://app.example.com"}
    ) is None


def test_run_nuclei_out_of_scope_is_blocked(scoped_store):
    result = authorization._enforce_scope(
        "run_nuclei", {"target": "https://evil.invalid"}
    )
    assert result is not None
    assert result["status"] == "blocked_out_of_scope"


def test_run_nuclei_list_file_with_out_of_scope_host_is_blocked(
    scoped_store, tmp_path
):
    path = tmp_path / "targets.txt"
    path.write_text(
        "https://app.example.com\nhttps://evil.invalid\n", encoding="utf-8"
    )
    result = authorization._enforce_scope(
        "run_nuclei", {"list_file": str(path)}
    )
    assert result is not None
    assert result["status"] == "blocked_out_of_scope"
    assert "evil.invalid" in result["error"]


def test_run_nuclei_unreadable_list_file_fails_closed(scoped_store):
    result = authorization._enforce_scope(
        "run_nuclei", {"list_file": "/path/that/does/not/exist.txt"}
    )
    assert result is not None
    assert result["status"] == "blocked_out_of_scope"
