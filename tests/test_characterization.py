"""Black-box tests that record how ByteAutopsy's command line behaves today.

The "sample" is a tiny, inert PE assembled from bytes below. It is only ever
read by the analyzer, never executed.
"""
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "byteautopsy.py"
MARKER = b"http://example.test/path\x00"


def build_minimal_pe() -> bytes:
    """Return a PE32 image with one read-only data section and no imports."""
    dos = b"MZ".ljust(0x3C, b"\x00") + struct.pack("<I", 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x0102)
    optional = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B, 0, 0, 0, 0x200, 0, 0, 0x1000, 0x1000, 0x400000,
        0x1000, 0x200, 4, 0, 0, 0, 4, 0, 0, 0x2000, 0x200, 0,
        3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + bytes(16 * 8)
    section = struct.pack(
        "<8sIIIIIIHHI",
        b".rdata", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x40000040,
    )
    headers = (dos + b"PE\x00\x00" + coff + optional + section).ljust(0x200, b"\x00")
    return headers + MARKER.ljust(0x200, b"\x00")


def run_tool(*args):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *map(str, args)],
        capture_output=True, text=True, timeout=60,
    )


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "sample.exe"
    path.write_bytes(build_minimal_pe())
    return path


def test_writes_markdown_and_json(sample, tmp_path):
    md, js = tmp_path / "out.md", tmp_path / "out.json"
    result = run_tool(sample, "--out", md, "--json", js)

    assert result.returncode == 0, result.stderr
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    report = md.read_text(encoding="utf-8")
    data = json.loads(js.read_text(encoding="utf-8"))
    assert digest in report.lower()
    assert digest in json.dumps(data).lower()
    assert "example.test" in report


def test_input_is_not_modified(sample, tmp_path):
    before = sample.read_bytes()
    run_tool(sample, "--out", tmp_path / "out.md")
    assert sample.read_bytes() == before


@pytest.mark.parametrize(
    "content",
    [b"", b"MZ", b"not a PE file", build_minimal_pe()[:0x90]],
    ids=["empty", "magic-only", "text", "truncated-headers"],
)
def test_bad_input_fails_cleanly(tmp_path, content):
    bad = tmp_path / "bad.bin"
    bad.write_bytes(content)
    result = run_tool(bad, "--out", tmp_path / "out.md")

    assert result.returncode != 0
    assert "Traceback" not in result.stderr


def test_missing_file_fails_cleanly(tmp_path):
    result = run_tool(tmp_path / "nope.exe")
    assert result.returncode != 0
    assert "Traceback" not in result.stderr
