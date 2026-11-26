
import os

from app.models import UploadedFile
from app.tests._support import install_test_store
from app.tools import registry


RAW = "GET /a HTTP/1.1\r\nHost: ex.com\r\n\r\n"


def _add_file(store, tmp_path, file_id: str, name: str, text: str, kind: str = "http_dump"):
    path = tmp_path / f"{file_id}_{name}"
    path.write_text(text, encoding="utf-8")
    store.add_file(
        UploadedFile(
            id=file_id,
            filename=name,
            path=str(path),
            size=len(text),
            content_type="text/plain",
            kind=kind,
        )
    )
    return path


def test_valid_dump_is_parsed(tmp_path):
    store = install_test_store()
    _add_file(store, tmp_path, "file_ok01", "dump.txt", RAW)

    result = registry._tool_parse_uploaded_file("file_ok01")

    assert result["total_requests"] == 1
    assert "error" not in result


def test_zero_requests_is_an_explicit_error_not_an_empty_summary(tmp_path):
    store = install_test_store()
    _add_file(store, tmp_path, "file_zero1", "notes.txt", "solo testo, nessuna richiesta")

    result = registry._tool_parse_uploaded_file("file_zero1")

    assert result.get("error")
    assert "total_requests" not in result
    assert result.get("hint")


def test_missing_file_id_lists_available_ids(tmp_path):
    store = install_test_store()
    _add_file(store, tmp_path, "file_present1", "dump.txt", RAW)

    result = registry._tool_parse_uploaded_file("file_missing1")

    assert "non trovato" in result["error"]
    assert "file_present1" in result["available_file_ids"]


def test_file_removed_from_disk_is_reported(tmp_path):
    store = install_test_store()
    path = _add_file(store, tmp_path, "file_gone01", "dump.txt", RAW)
    os.remove(path)

    result = registry._tool_parse_uploaded_file("file_gone01")

    assert result.get("error")
    assert "disco" in result["error"]
    assert "total_requests" not in result


def test_analysis_target_requires_an_existing_file(tmp_path):
    store = install_test_store()
    _add_file(store, tmp_path, "file_http001", "dump.txt", RAW)
    _add_file(store, tmp_path, "file_js00001", "app.js", "var a=1;", kind="js_library")

    resolved, error = registry._analysis_target_error("file_http001", "http_dump", "")
    assert error is None and resolved == "file_http001"

    missing_id, error = registry._analysis_target_error(None, "http_dump", "nessun id qui")
    assert missing_id is None and "file_id mancante" in error["error"]

    _, error = registry._analysis_target_error("file_nope001", "http_dump", "")
    assert "non trovato" in error["error"]

    _, error = registry._analysis_target_error("file_http001", "js_library", "")
    assert "kind" in error["error"]


def test_file_id_is_extracted_from_instruction_when_not_explicit(tmp_path):
    store = install_test_store()
    _add_file(store, tmp_path, "file_http002", "dump.txt", RAW)

    resolved, error = registry._analysis_target_error(
        None, "http_dump", "analizza file_http002 per favore"
    )

    assert error is None
    assert resolved == "file_http002"


def test_analysis_subagent_can_list_uploaded_files():
    from app import analysis_agent

    names = {s["function"]["name"] for s in analysis_agent._ANALYSIS_TOOLS_SCHEMA}

    assert "list_uploaded_files" in names
    assert "parse_uploaded_file" in names


def test_dump_analysis_command_rejects_missing_file_without_llm(tmp_path):
    from app import agent

    install_test_store()

    reply = agent.run_dump_analysis_command("file_inesistente", "/analyze-dump")

    assert "non trovato" in reply
