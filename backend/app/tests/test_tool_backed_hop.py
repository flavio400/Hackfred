from __future__ import annotations

import os
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app import models  # noqa: E402
from app.config import settings  # noqa: E402
from app import tool_execution as te  # noqa: E402
from app import tool_payload_instantiation as tpi  # noqa: E402
from app import sqlmap_output_parser as sop  # noqa: E402


FAKE_SQLMAP_DIR = os.path.join(os.path.dirname(__file__), "bin")


@pytest.fixture
def fake_sqlmap_on_path(monkeypatch):
    monkeypatch.setenv("PATH", FAKE_SQLMAP_DIR + os.pathsep + os.environ.get("PATH", ""))
    yield


@pytest.fixture
def boolean_node():
    return models.CapabilityNode(
        hunt_id="hunt_1",
        capability_type=models.CapabilityType.SQLI_BOOLEAN,
        target="https://shop.example.test/items?id=1",
        params={"param": "id"},
    )


def _tool_technique(fixed_args, operator_notice="sqlmap in rilevazione, nessun dump - test"):
    return models.Technique(
        id="sqlmap_boolean_probe",
        name="sqlmap boolean probe",
        precondition=models.TechniquePrecondition(
            capability_type=models.CapabilityType.SQLI_BOOLEAN,
            params_pattern={"param": "*"},
        ),
        postcondition=models.TechniquePostcondition(
            capability_type=models.CapabilityType.SQLI_BOOLEAN,
        ),
        verification=models.TechniqueVerification(
            type=models.VerificationType.TOOL_EXIT_CODE, expected="0"
        ),
        execution_kind="tool",
        tool_invocation=models.ToolInvocationTemplate(
            tool_name=models.ToolName.SQLMAP,
            operator_notice=operator_notice,
            fixed_args=fixed_args,
        ),
    )




def test_instantiate_tool_invocation_happy_path(fake_sqlmap_on_path, boolean_node):
    technique = _tool_technique(
        fixed_args=[
            models.ToolArgSpec(flag="-p", value_template="{param}"),
            models.ToolArgSpec(flag="--risk", value_template="1"),
            models.ToolArgSpec(flag="--random-agent", value_template=""),
        ]
    )

    argv = tpi.instantiate_tool_invocation(technique, boolean_node)

    assert argv is not None
    assert argv[0].endswith("sqlmap")
    assert "-u" in argv and argv[argv.index("-u") + 1] == boolean_node.target
    assert "--batch" in argv
    assert "--technique" in argv and argv[argv.index("--technique") + 1] == "B"
    assert "-p" in argv and argv[argv.index("-p") + 1] == "id"
    assert "--random-agent" in argv
    i = argv.index("--random-agent")
    assert i == len(argv) - 1 or argv[i + 1].startswith("-")


def test_instantiate_tool_invocation_rejects_destructive_flag(fake_sqlmap_on_path, boolean_node):
    technique = _tool_technique(
        fixed_args=[models.ToolArgSpec(flag="--dump", value_template="")]
    )
    assert tpi.instantiate_tool_invocation(technique, boolean_node) is None


def test_instantiate_tool_invocation_rejects_unknown_flag(fake_sqlmap_on_path, boolean_node):
    technique = _tool_technique(
        fixed_args=[models.ToolArgSpec(flag="--proxy", value_template="http://evil")]
    )
    assert tpi.instantiate_tool_invocation(technique, boolean_node) is None


def test_instantiate_tool_invocation_clamps_risk_and_level(fake_sqlmap_on_path, boolean_node, monkeypatch):
    monkeypatch.setattr(settings, "sqlmap_max_risk", 1)
    monkeypatch.setattr(settings, "sqlmap_max_level", 3)
    technique = _tool_technique(
        fixed_args=[
            models.ToolArgSpec(flag="--risk", value_template="3"),
            models.ToolArgSpec(flag="--level", value_template="5"),
        ]
    )

    argv = tpi.instantiate_tool_invocation(technique, boolean_node)

    assert argv is not None
    assert argv[argv.index("--risk") + 1] == "1"
    assert argv[argv.index("--level") + 1] == "3"


def test_instantiate_tool_invocation_fails_closed_on_unresolvable_param(
    fake_sqlmap_on_path, boolean_node
):
    technique = _tool_technique(
        fixed_args=[models.ToolArgSpec(flag="-p", value_template="{param_che_non_esiste}")]
    )
    assert tpi.instantiate_tool_invocation(technique, boolean_node) is None


def test_instantiate_tool_invocation_fails_closed_without_technique_mapping(
    fake_sqlmap_on_path,
):
    node = models.CapabilityNode(
        hunt_id="hunt_1",
        capability_type=models.CapabilityType.XSS_STORED,
        target="https://shop.example.test/comment",
        params={},
    )
    technique = models.Technique(
        id="sqlmap_on_xss_invalid",
        name="invalid",
        precondition=models.TechniquePrecondition(capability_type=models.CapabilityType.XSS_STORED),
        postcondition=models.TechniquePostcondition(capability_type=models.CapabilityType.XSS_STORED),
        verification=models.TechniqueVerification(type=models.VerificationType.TOOL_EXIT_CODE, expected="0"),
        execution_kind="tool",
        tool_invocation=models.ToolInvocationTemplate(
            tool_name=models.ToolName.SQLMAP,
            operator_notice="tecnica di test, mapping assente di proposito",
        ),
    )
    assert tpi.instantiate_tool_invocation(technique, node) is None


def test_instantiate_tool_invocation_fails_closed_when_binary_missing(boolean_node, monkeypatch):
    monkeypatch.setenv("PATH", "/nonexistent-bin-dir")
    technique = _tool_technique(fixed_args=[])
    assert tpi.instantiate_tool_invocation(technique, boolean_node) is None


def test_instantiate_tool_invocation_wrong_execution_kind_returns_none():
    http_technique = models.Technique(
        id="http_one",
        name="http",
        precondition=models.TechniquePrecondition(capability_type=models.CapabilityType.SQLI_ERROR),
        postcondition=models.TechniquePostcondition(capability_type=models.CapabilityType.SQLI_ERROR),
        verification=models.TechniqueVerification(type=models.VerificationType.STATUS_CODE, expected="200"),
    )
    node = models.CapabilityNode(
        hunt_id="h", capability_type=models.CapabilityType.SQLI_ERROR, target="https://x.test/"
    )
    assert tpi.instantiate_tool_invocation(http_technique, node) is None




@pytest.fixture
def fake_nuclei_on_path(monkeypatch):
    monkeypatch.setenv("PATH", FAKE_SQLMAP_DIR + os.pathsep + os.environ.get("PATH", ""))
    yield


@pytest.fixture
def info_disclosure_node():
    return models.CapabilityNode(
        hunt_id="hunt_1",
        capability_type=models.CapabilityType.INFO_DISCLOSURE,
        target="https://victim.example.test/",
        params={"endpoint": "/.git/config"},
    )


def _nuclei_technique(fixed_args, operator_notice="nuclei, template singolo - test"):
    return models.Technique(
        id="nuclei_git_config_probe",
        name="nuclei git-config probe",
        precondition=models.TechniquePrecondition(
            capability_type=models.CapabilityType.INFO_DISCLOSURE,
            params_pattern={"endpoint": "*"},
        ),
        postcondition=models.TechniquePostcondition(
            capability_type=models.CapabilityType.INFO_DISCLOSURE,
        ),
        verification=models.TechniqueVerification(
            type=models.VerificationType.TOOL_OUTPUT_REGEX,
            expected=r"\"template-id\"\s*:\s*\"git-config\"",
        ),
        execution_kind="tool",
        tool_invocation=models.ToolInvocationTemplate(
            tool_name=models.ToolName.NUCLEI,
            operator_notice=operator_notice,
            fixed_args=fixed_args,
        ),
    )


def test_nuclei_happy_path_forces_output_flags(fake_nuclei_on_path, info_disclosure_node):
    technique = _nuclei_technique(
        fixed_args=[
            models.ToolArgSpec(flag="-t", value_template="http/exposures/configs/git-config.yaml"),
            models.ToolArgSpec(flag="-severity", value_template="info,low,medium"),
        ]
    )

    argv = tpi.instantiate_tool_invocation(technique, info_disclosure_node)

    assert argv is not None
    assert argv[0].endswith("nuclei") or "nuclei" in argv[0]
    assert "-u" in argv and argv[argv.index("-u") + 1] == info_disclosure_node.target
    for forced in ("-silent", "-jsonl", "-no-color", "-duc"):
        assert forced in argv
    assert "-t" in argv and argv[argv.index("-t") + 1] == "http/exposures/configs/git-config.yaml"


def test_nuclei_rejects_missing_template_flag(fake_nuclei_on_path, info_disclosure_node):
    technique = _nuclei_technique(
        fixed_args=[models.ToolArgSpec(flag="-severity", value_template="info")]
    )
    assert tpi.instantiate_tool_invocation(technique, info_disclosure_node) is None


def test_nuclei_rejects_template_directory_not_single_file(fake_nuclei_on_path, info_disclosure_node):
    technique = _nuclei_technique(
        fixed_args=[models.ToolArgSpec(flag="-t", value_template="http/exposures/")]
    )
    assert tpi.instantiate_tool_invocation(technique, info_disclosure_node) is None


def test_nuclei_rejects_template_tag_not_single_file(fake_nuclei_on_path, info_disclosure_node):
    technique = _nuclei_technique(
        fixed_args=[models.ToolArgSpec(flag="-t", value_template="cves")]
    )
    assert tpi.instantiate_tool_invocation(technique, info_disclosure_node) is None


def test_nuclei_rejects_dast_flag(fake_nuclei_on_path, info_disclosure_node):
    technique = _nuclei_technique(
        fixed_args=[
            models.ToolArgSpec(flag="-t", value_template="http/exposures/configs/git-config.yaml"),
            models.ToolArgSpec(flag="-dast", value_template=""),
        ]
    )
    assert tpi.instantiate_tool_invocation(technique, info_disclosure_node) is None


def test_nuclei_clamps_rate_limit_and_concurrency(fake_nuclei_on_path, info_disclosure_node, monkeypatch):
    monkeypatch.setattr(settings, "nuclei_max_rate_limit", 20)
    monkeypatch.setattr(settings, "nuclei_max_concurrency", 5)
    technique = _nuclei_technique(
        fixed_args=[
            models.ToolArgSpec(flag="-t", value_template="http/exposures/configs/git-config.yaml"),
            models.ToolArgSpec(flag="-rate-limit", value_template="999"),
            models.ToolArgSpec(flag="-c", value_template="999"),
        ]
    )

    argv = tpi.instantiate_tool_invocation(technique, info_disclosure_node)

    assert argv is not None
    assert argv[argv.index("-rate-limit") + 1] == "20"
    assert argv[argv.index("-c") + 1] == "5"




def test_sandbox_wrap_sets_memory_and_network_confinement(monkeypatch):
    monkeypatch.setattr(settings, "tool_sandbox_memory_max", "2G")
    monkeypatch.setattr(settings, "tool_backed_hop_timeout_seconds", 600)

    wrapped = te._sandbox_wrap(
        ["sqlmap", "-u", "https://x.test/"], allowed_ip="93.184.216.34", hard_timeout=600
    )

    joined = " ".join(wrapped)
    assert "systemd-run" in wrapped[0]
    assert "MemoryMax=2G" in joined
    assert "MemorySwapMax=0" in joined
    assert "IPAddressDeny=any" in joined
    assert "IPAddressAllow=93.184.216.34" in joined
    assert "RuntimeMaxSec=600" in joined
    assert wrapped[-3:] == ["sqlmap", "-u", "https://x.test/"]


def test_resolve_host_ip_literal_ip_no_dns():
    assert te.resolve_host_ip("http://127.0.0.1:8080/x") == "127.0.0.1"


def test_resolve_host_ip_failure_is_fail_closed(monkeypatch):
    import socket as socket_mod

    def _raise(*_args, **_kwargs):
        raise socket_mod.gaierror("simulated DNS failure")

    monkeypatch.setattr(te.socket, "gethostbyname", _raise)
    assert te.resolve_host_ip("http://this.does.not.resolve.invalid/x") is None


def test_run_tool_sandboxed_fails_closed_when_sandbox_unavailable(monkeypatch):
    monkeypatch.setattr(te, "_sandbox_usable", lambda: False)
    result = te.run_tool_sandboxed(["sqlmap", "-u", "https://x.test/"], "https://x.test/")
    assert result.ok is False
    assert result.error == "tool_sandbox_unavailable"




@pytest.fixture
def bypass_sandbox_wrap(monkeypatch):
    monkeypatch.setattr(te, "_sandbox_usable", lambda: True)
    monkeypatch.setattr(te, "_sandbox_wrap", lambda cmd, allowed_ip, timeout: cmd)
    yield


def _fake_sqlmap_argv(*extra_args: str) -> list[str]:
    return [os.path.join(FAKE_SQLMAP_DIR, "sqlmap"), "-u", "http://127.0.0.1:9/x", *extra_args]


def test_run_tool_sandboxed_captures_stdout_on_success(bypass_sandbox_wrap, monkeypatch):
    monkeypatch.setattr(settings, "tool_backed_hop_kill_poll_seconds", 0.1)
    monkeypatch.setattr(settings, "tool_backed_hop_timeout_seconds", 10)

    result = te.run_tool_sandboxed(_fake_sqlmap_argv(), "http://127.0.0.1:9/x")

    assert result.ok is True
    assert result.returncode == 0
    assert "injection point" in result.stdout
    assert result.timed_out is False
    assert result.stopped_by_kill_switch is False


def test_run_tool_sandboxed_reports_tool_failure_without_crashing(bypass_sandbox_wrap, monkeypatch):
    monkeypatch.setattr(settings, "tool_backed_hop_kill_poll_seconds", 0.1)
    monkeypatch.setattr(settings, "tool_backed_hop_timeout_seconds", 10)

    result = te.run_tool_sandboxed(
        [os.path.join(FAKE_SQLMAP_DIR, "sqlmap"), "--batch"], "http://127.0.0.1:9/x"
    )

    assert result.ok is False
    assert result.returncode == 1


def test_run_tool_sandboxed_enforces_timeout(bypass_sandbox_wrap, monkeypatch):
    monkeypatch.setattr(settings, "tool_backed_hop_kill_poll_seconds", 0.1)
    monkeypatch.setattr(settings, "sqlmap_timeout_seconds", 0.5)

    started = time.time()
    result = te.run_tool_sandboxed(_fake_sqlmap_argv("--sleep", "5"), "http://127.0.0.1:9/x")
    elapsed = time.time() - started

    assert result.timed_out is True
    assert result.ok is False
    assert elapsed < 3.0


def test_run_tool_sandboxed_respects_kill_switch_mid_execution(bypass_sandbox_wrap, monkeypatch):
    monkeypatch.setattr(settings, "tool_backed_hop_kill_poll_seconds", 0.1)
    monkeypatch.setattr(settings, "tool_backed_hop_timeout_seconds", 30)

    calls = {"n": 0}

    def should_stop():
        calls["n"] += 1
        return calls["n"] >= 2

    started = time.time()
    result = te.run_tool_sandboxed(
        _fake_sqlmap_argv("--sleep", "10"), "http://127.0.0.1:9/x", should_stop=should_stop
    )
    elapsed = time.time() - started

    assert result.stopped_by_kill_switch is True
    assert result.ok is False
    assert result.timed_out is False
    assert elapsed < 3.0




class _FakeResult:
    def __init__(self, ok: bool, stdout: str):
        self.ok = ok
        self.stdout = stdout


def test_parse_sqlmap_output_injectable():
    stdout = (
        "sqlmap identified the following injection point(s) with a total of "
        "47 HTTP(s) requests:\n\n"
        "Parameter: id (GET)\n"
        "    Type: boolean-based blind\n"
        "    Title: AND boolean-based blind - WHERE or HAVING clause\n"
        "    Payload: id=1 AND 1=1\n\n"
        "    Type: error-based\n"
        "    Title: MySQL >= 5.0 AND error-based\n\n"
        "back-end DBMS: MySQL >= 5.0.12 (MariaDB fork)\n"
    )
    parsed = sop.parse_sqlmap_output(_FakeResult(ok=True, stdout=stdout))

    assert parsed.executed is True
    assert parsed.injectable is True
    assert parsed.http_requests_sent == 47
    assert parsed.dbms == "MySQL >= 5.0.12 (MariaDB fork)"
    assert len(parsed.parameters) == 1
    assert parsed.parameters[0].parameter == "id"
    assert parsed.parameters[0].http_method == "GET"
    assert "boolean-based blind" in parsed.parameters[0].injection_types
    assert "error-based" in parsed.parameters[0].injection_types
    assert parsed.parse_warnings == []


def test_parse_sqlmap_output_not_injectable():
    stdout = "all tested parameters do not appear to be injectable.\n"
    parsed = sop.parse_sqlmap_output(_FakeResult(ok=True, stdout=stdout))

    assert parsed.executed is True
    assert parsed.injectable is False
    assert parsed.parameters == []


def test_parse_sqlmap_output_not_executed_is_distinct_from_not_injectable():
    parsed = sop.parse_sqlmap_output(_FakeResult(ok=False, stdout=""))

    assert parsed.executed is False
    assert parsed.injectable is False
    assert parsed.parse_warnings


def test_parse_sqlmap_output_unrecognized_format_is_fail_closed_not_a_crash():
    parsed = sop.parse_sqlmap_output(_FakeResult(ok=True, stdout="output completamente inatteso\n"))

    assert parsed.executed is True
    assert parsed.injectable is False
    assert parsed.parameters == []


def test_parse_sqlmap_output_end_to_end_with_real_stub(bypass_sandbox_wrap, monkeypatch):
    monkeypatch.setattr(settings, "tool_backed_hop_kill_poll_seconds", 0.1)
    monkeypatch.setattr(settings, "tool_backed_hop_timeout_seconds", 10)

    exec_result = te.run_tool_sandboxed(_fake_sqlmap_argv(), "http://127.0.0.1:9/x")
    parsed = sop.parse_sqlmap_output(exec_result)

    assert parsed.executed is True
    assert parsed.injectable is True
    assert parsed.dbms is not None
