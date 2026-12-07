"""Unit tests for source code context extraction utility."""

from pathlib import Path

from app.utils.code_context import extract_code_context


def test_extract_code_context_formats_target_line(tmp_path: Path) -> None:
    file_path = tmp_path / "example.py"
    file_path.write_text("line1\nline2\nline3\nline4\nline5\n", encoding="utf-8")

    ctx = extract_code_context(str(file_path), line_number=3, context_lines=1)
    assert ctx["start_line"] == 2
    assert ctx["end_line"] == 4
    assert ">>    3 | line3" in (ctx["context"] or "")
    assert "line2\nline3\nline4" == ctx["raw_code"]


def test_extract_code_context_missing_file(tmp_path: Path) -> None:
    ctx = extract_code_context(str(tmp_path / "missing.py"), line_number=1)
    assert ctx["context"] is None
    assert ctx["raw_code"] is None
