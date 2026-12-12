"""BA-004: output paths must never collide with the input or each other.

The input is a few inert bytes. It is read at most, never executed.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "byteautopsy.py"
CONTENT = b"inert test bytes, not a PE"


def run_tool(cwd, *args):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *map(str, args)],
        cwd=cwd, capture_output=True, text=True, timeout=60,
    )


@pytest.fixture
def work(tmp_path):
    (tmp_path / "sample.exe").write_bytes(CONTENT)
    (tmp_path / "sub").mkdir()
    return tmp_path


def assert_rejected(result, work, message):
    assert result.returncode == 1
    assert message in result.stderr
    assert "Traceback" not in result.stderr
    assert (work / "sample.exe").read_bytes() == CONTENT
    assert sorted(p.name for p in work.iterdir() if p.is_file()) == ["sample.exe"]


# The same input file, spelled three different ways.
SPELLINGS = ["sample.exe", "./sample.exe", "sub/../sample.exe"]


@pytest.mark.parametrize("target", SPELLINGS)
def test_markdown_cannot_overwrite_input(work, target):
    result = run_tool(work, "sample.exe", "--out", target)
    assert_rejected(result, work, "Markdown output path would overwrite the input")


@pytest.mark.parametrize("target", SPELLINGS)
def test_json_cannot_overwrite_input(work, target):
    result = run_tool(work, "sample.exe", "--json", target)
    assert_rejected(result, work, "JSON output path would overwrite the input")


@pytest.mark.parametrize(
    "md, js",
    [
        ("same.out", "same.out"),
        ("same.out", "sub/../same.out"),
        (None, "sample_report.md"),  # JSON collides with the default Markdown name
    ],
)
def test_markdown_and_json_cannot_match(work, md, js):
    args = ["sample.exe", "--json", js]
    if md:
        args += ["--out", md]
    result = run_tool(work, *args)
    assert_rejected(result, work, "Markdown and JSON output paths are the same")


@pytest.mark.parametrize("make_link", [os.symlink, os.link], ids=["symlink", "hardlink"])
def test_link_to_input_is_rejected(work, make_link):
    try:
        make_link(work / "sample.exe", work / "alias.md")
    except (OSError, NotImplementedError):
        pytest.skip("links not available on this system")
    result = run_tool(work, "sample.exe", "--out", "alias.md")
    assert result.returncode == 1
    assert "overwrite the input" in result.stderr
    assert (work / "sample.exe").read_bytes() == CONTENT


def test_distinct_paths_pass_the_check(work):
    result = run_tool(work, "sample.exe", "--out", "a.md", "--json", "a.json")
    # The check lets it through; it then stops because the bytes are not a PE.
    assert "Not a valid PE" in result.stdout
    assert result.stderr == ""
