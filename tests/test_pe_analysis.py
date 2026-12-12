"""Unit tests for MITRE mapping warnings and ordinal import counting (BA-005)."""
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import byteautopsy


def test_missing_mitre_mapping_warns_to_stderr(tmp_path, capsys):
    missing = tmp_path / "does_not_exist.json"
    result = byteautopsy.load_mitre_mapping(str(missing))
    captured = capsys.readouterr()

    assert result == {}
    assert "MITRE mapping file not found" in captured.err


def test_ordinal_imports_are_counted(monkeypatch):
    fake_section = SimpleNamespace(
        Name=b".text\x00\x00\x00",
        Misc_VirtualSize=0x1000,
        SizeOfRawData=0x1000,
        Characteristics=0x60000020,
        get_entropy=lambda: 5.5,
    )
    fake_imports = [
        SimpleNamespace(name=b"WSAStartup", ordinal=None),
        SimpleNamespace(name=None, ordinal=115),
        SimpleNamespace(name=None, ordinal=116),
        SimpleNamespace(name=None, ordinal=117),
        SimpleNamespace(name=None, ordinal=118),
    ]
    fake_entry = SimpleNamespace(dll=b"WS2_32.dll", imports=fake_imports)
    fake_pe = SimpleNamespace(
        FILE_HEADER=SimpleNamespace(Machine=0x14C, TimeDateStamp=0),
        OPTIONAL_HEADER=SimpleNamespace(AddressOfEntryPoint=0x1000, Subsystem=3),
        sections=[fake_section],
        DIRECTORY_ENTRY_IMPORT=[fake_entry],
        parse_data_directories=lambda: None,
    )
    monkeypatch.setattr(byteautopsy.pefile, "PE", lambda *a, **kw: fake_pe)

    info = byteautopsy.analyze_pe(
        "dummy.exe",
        {
            "WSAStartup": {
                "technique": "T1071",
                "name": "App Layer Protocol",
                "tactic": "Command and Control",
            }
        },
    )
    assert info["import_count"] == 5
    assert "ordinal_115" in info["imports"][0]["functions"]
    assert len(info["flagged_imports"]) == 1
