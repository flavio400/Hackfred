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


@pytest.mark.parametrize(
    ("tool_name", "args", "expected"),
    [
        ("run_testssl", {"target": "https://app.example.com:443/login"}, ["app.example.com"]),
        ("run_wafw00f", {"url": "https://app.example.com"}, ["app.example.com"]),
        ("run_arjun", {"url": "https://app.example.com/api"}, ["app.example.com"]),
        ("run_graphw00f", {"url": "https://app.example.com/graphql"}, ["app.example.com"]),
        ("run_github_subdomains", {"domain": "example.com"}, ["example.com"]),
        ("run_cloud_enum", {"keyword": ["example.com"]}, ["example.com"]),
        ("run_fav_up", {"url": "https://app.example.com/favicon.ico"}, ["app.example.com"]),
        ("run_gowitness", {"url": "https://app.example.com"}, ["app.example.com"]),
        ("run_linkfinder", {"input_target": "https://app.example.com/app.js"}, ["app.example.com"]),
        ("run_asnmap", {"domain": "example.com"}, ["example.com"]),
        ("run_asnmap", {"ip": "192.0.2.10"}, ["192.0.2.10"]),
        ("run_uncover", {"query": "app.example.com"}, ["app.example.com"]),
        ("run_dnsx", {"domain": "example.com"}, ["example.com"]),
        ("run_puredns", {"mode": "resolve", "target": "example.com"}, ["example.com"]),
        ("run_dnsrecon", {"domain": "example.com"}, ["example.com"]),
    ],
)
def test_target_args_are_mapped(tool_name, args, expected):
    assert authorization._targets_for_tool_call(tool_name, args) == expected


@pytest.mark.parametrize(
    ("tool_name", "arg_name"),
    [
        ("run_subjack", "list_file"),
        ("run_massdns", "list_file"),
        ("run_subjs", "list_file"),
        ("run_gowitness", "list_file"),
        ("run_arjun", "list_file"),
        ("run_dnsx", "list_file"),
        ("run_asnmap", "list_file"),
        ("run_naabu", "list_file"),
        ("run_katana", "list_file"),
    ],
)
def test_list_file_targets_are_read(tool_name, arg_name, tmp_path):
    target_file = tmp_path / "targets.txt"
    target_file.write_text(
        "# commento\nhttps://a.example.com/x\nb.example.com:443\n\n", encoding="utf-8"
    )
    assert authorization._targets_for_tool_call(
        tool_name, {arg_name: str(target_file)}
    ) == ["a.example.com", "b.example.com"]


def test_subjs_input_data_is_mapped():
    assert authorization._targets_for_tool_call(
        "run_subjs", {"input_data": ["https://a.example.com/x", "b.example.com"]}
    ) == ["a.example.com", "b.example.com"]


@pytest.mark.parametrize(
    ("tool_name", "args"),
    [
        ("run_testssl", {"target": "https://app.example.com"}),
        ("run_wafw00f", {"url": "https://app.example.com"}),
        ("run_arjun", {"url": "https://app.example.com"}),
        ("run_graphw00f", {"url": "https://app.example.com/graphql"}),
        ("run_github_subdomains", {"domain": "app.example.com"}),
        ("run_cloud_enum", {"keyword": "app.example.com"}),
        ("run_fav_up", {"url": "https://app.example.com"}),
        ("run_gowitness", {"url": "https://app.example.com"}),
        ("run_linkfinder", {"input_target": "https://app.example.com/app.js"}),
        ("run_asnmap", {"domain": "app.example.com"}),
        ("run_uncover", {"query": "app.example.com"}),
        ("run_dnsx", {"domain": "app.example.com"}),
        ("run_puredns", {"mode": "resolve", "target": "app.example.com"}),
        ("run_dnsrecon", {"domain": "app.example.com"}),
    ],
)
def test_new_tool_targets_are_enforced(scoped_store, tool_name, args):
    assert authorization._enforce_scope(tool_name, args) is None

    out_of_scope = {
        key: (value.replace("app.example.com", "evil.invalid") if isinstance(value, str) else value)
        for key, value in args.items()
    }
    result = authorization._enforce_scope(tool_name, out_of_scope)
    assert result is not None
    assert result["status"] == "blocked_out_of_scope"


def test_list_file_tool_out_of_scope_is_blocked(scoped_store, tmp_path):
    target_file = tmp_path / "targets.txt"
    target_file.write_text("app.example.com\nevil.invalid\n", encoding="utf-8")
    result = authorization._enforce_scope(
        "run_subjack", {"list_file": str(target_file)}
    )
    assert result is not None
    assert result["status"] == "blocked_out_of_scope"
    assert "evil.invalid" in result["error"]


@pytest.mark.parametrize(
    ("tool_name", "args"),
    [
        # query/keyword possono essere ricerche OSINT non riconducibili a un
        # host: restano utilizzabili (non vengono bloccate a priori).
        ("run_cloud_enum", {"keyword": "my-company"}),
        ("run_uncover", {"query": "org:Example"}),
    ],
)
def test_mcp_keyword_query_without_host_is_allowed(scoped_store, tool_name, args):
    from app.mcp_loader import autoload_default

    autoload_default()
    assert authorization._enforce_scope(tool_name, args) is None


@pytest.mark.parametrize(
    ("tool_name", "args", "expected"),
    [
        ("run_uncover", {"query": 'ssl:"app.example.com"'}, ["app.example.com"]),
        ("run_uncover", {"query": "https://app.example.com/login"}, ["app.example.com"]),
        ("run_cloud_enum", {"keyword": "asset di app.example.com"}, ["app.example.com"]),
        ("run_cloud_enum", {"keyword": ["example.com", "192.0.2.10"]}, ["example.com", "192.0.2.10"]),
    ],
)
def test_osint_fields_extract_only_host_like_tokens(tool_name, args, expected):
    assert authorization._targets_for_tool_call(tool_name, args) == expected


def test_osint_keyword_file_without_hosts_is_allowed(scoped_store, tmp_path):
    keyword_file = tmp_path / "keywords.txt"
    keyword_file.write_text("my-company\norg:Example\n", encoding="utf-8")
    assert authorization._targets_for_tool_call(
        "run_cloud_enum", {"keyword_file": str(keyword_file)}
    ) == []
    assert authorization._enforce_scope(
        "run_cloud_enum", {"keyword_file": str(keyword_file)}
    ) is None


def test_osint_query_file_hosts_are_enforced(scoped_store, tmp_path):
    query_file = tmp_path / "queries.txt"
    query_file.write_text("app.example.com\nevil.invalid\n", encoding="utf-8")
    result = authorization._enforce_scope(
        "run_uncover", {"query_file": str(query_file)}
    )
    assert result is not None
    assert result["status"] == "blocked_out_of_scope"
    assert "evil.invalid" in result["error"]


def test_mcp_explicit_empty_target_is_blocked(scoped_store):
    from app.mcp_loader import autoload_default

    autoload_default()
    result = authorization._enforce_scope("run_testssl", {"target": ""})
    assert result is not None
    assert result["status"] == "blocked_out_of_scope"


def test_recon_tools_are_registered_as_mcp_tools():
    from app.mcp_loader import autoload_default, is_mcp_tool

    autoload_default()
    expected = {
        "run_testssl",
        "run_wafw00f",
        "run_arjun",
        "run_subjack",
        "run_graphw00f",
        "run_github_subdomains",
        "run_cloud_enum",
        "run_fav_up",
        "run_gowitness",
        "run_linkfinder",
        "run_subjs",
        "run_asnmap",
        "run_uncover",
        "run_dnsx",
        "run_massdns",
        "run_puredns",
        "run_dnsrecon",
    }
    missing = {name for name in expected if not is_mcp_tool(name)}
    assert not missing, f"tool non registrati nell'MCP di default: {sorted(missing)}"
