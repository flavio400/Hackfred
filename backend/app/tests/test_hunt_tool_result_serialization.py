
import json

from app import hunt_agent
from app.config import settings


def _cap() -> int:
    return settings.hunt_tool_result_max_chars


def _result_with_files(contents: list[str]) -> dict:
    return {
        "status": "done",
        "output_files": [
            {
                "path": f"app/outputs/f{i}.txt",
                "size_chars": len(content),
                "content": content,
            }
            for i, content in enumerate(contents)
        ],
    }


def test_output_files_content_survives_truncation():
    content = "\n".join(f"https://ex.com/p{i}?id={i}" for i in range(2000))
    out = hunt_agent._serialize_tool_result(_result_with_files([content]))

    assert len(out) <= _cap()
    assert "https://ex.com/p0?id=0" in out
    assert "https://ex.com/p1999?id=1999" in out
    assert "caratteri omessi qui" in out


def test_read_output_file_content_is_not_dropped():
    out = hunt_agent._serialize_tool_result(
        {"path": "app/outputs/nuclei.txt", "size_chars": 50000, "content": "A" * 50000}
    )

    assert len(out) <= _cap()
    assert '"content"' in out
    assert "A" * 200 in out


def test_many_output_files_are_all_represented():
    out = hunt_agent._serialize_tool_result(
        _result_with_files([str(i) * 9000 for i in range(6)])
    )

    assert len(out) <= _cap()
    for i in range(6):
        assert str(i) * 20 in out, f"contenuto del file {i} perso"


def test_small_result_is_returned_unchanged():
    payload = {"path": "app/outputs/x.txt", "size_chars": 10, "content": "y" * 10}
    out = hunt_agent._serialize_tool_result(payload)

    assert json.loads(out) == payload


def test_never_exceeds_cap_on_many_sizes():
    for size in (0, 1, _cap() - 1, _cap(), _cap() + 1, 50_000, 200_000):
        out = hunt_agent._serialize_tool_result(
            {"status": "done", "content": "z" * size, "signals": ["sqli"] * 500}
        )
        assert len(out) <= _cap(), f"size={size} -> {len(out)}"


def test_heuristic_lines_after_a_giant_line_are_kept():
    out = hunt_agent._serialize_tool_result(
        {
            "status": "done",
            "content": "Q" * 30000,
            "notes": "possible sqli on param id",
        }
    )

    assert "possible sqli on param id" in out
