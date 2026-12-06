"""A hostile or generated .tf must not take the audit down.

Recursion in the descent parser is proportional to bracket nesting, so a few
hundred levels exhausted the Python stack and RecursionError escaped the CLI
as a crash. The parser now has a depth ceiling that raises HclError, and the
loader has a backstop for RecursionError.
"""
import pytest

from tfguard.hcl import HclError, parse
from tfguard.loader import load_file


def test_deep_nesting_raises_hcl_error_not_recursion_error():
    deep = "x = " + "[" * 400 + "]" * 400 + "\n"
    with pytest.raises(HclError) as exc:
        parse(deep)
    assert "nesting" in exc.value.message


def test_moderate_nesting_still_parses():
    ok = "x = " + "[" * 10 + "]" * 10 + "\n"
    parse(ok)


def test_loader_reports_a_deep_file_instead_of_crashing(tmp_path):
    path = tmp_path / "deep.tf"
    path.write_text("x = " + "[" * 400 + "]" * 400 + "\n", encoding="utf-8")
    loaded = load_file(str(path))
    assert loaded.doc is None
    assert loaded.error and "nesting" in loaded.error