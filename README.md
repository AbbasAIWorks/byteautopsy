# ByteAutopsy

![Tests](https://github.com/AbbasAIWorks/byteautopsy/actions/workflows/tests.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)

Automated static analysis and SOC triage report generator for Windows Portable Executable (`.exe` / `.dll`) files.

## Features
- **Zero-Execution Static Triage:** Computes MD5, SHA1, and SHA256 hashes without loading or executing target binaries.
- **PE Header & Section Analysis:** Inspects machine type, compile timestamp, entry point, section entropy (flagging likely packed/encrypted sections at `>= 7.2`), and suspicious `WRITABLE + EXECUTABLE` (RWX) sections.
- **MITRE ATT&CK API Mapping:** Maps suspicious imported Win32 APIs to ATT&CK techniques and tactics, counts ordinal-only imports, and warns if `mitre_mapping.json` is missing.
- **IOC Extraction:** Extracts IPv4 addresses, URLs, domains, emails, Windows registry paths, and file paths from printable strings.
- **Collision-Safe Output:** Prevents Markdown or JSON reports from overwriting the target binary or each other (including relative paths, symlinks, and hard links).
- **Explainable Heuristic Verdict:** Produces a transparent additive score (`Likely Benign`, `Suspicious`, or `Likely Malicious`) with human-readable reasoning in both Markdown and JSON formats.

## Installation
Requires **Python 3.10+**.

```bash
git clone [https://github.com/AbbasAIWorks/byteautopsy.git](https://github.com/AbbasAIWorks/byteautopsy.git)
cd byteautopsy
pip install -r requirements.txt
```

## Usage
```bash
# Generate default Markdown report (<sample>_report.md)
python byteautopsy.py sample.exe

# Specify custom Markdown and JSON output paths
python byteautopsy.py sample.exe --out report.md --json report.json

# Customize minimum extracted string length (default: 4)
python byteautopsy.py sample.exe --min-string-len 6
```

## Running Tests
```bash
pip install pytest
pytest tests -v
```

## Roadmap
- Defanged IOC output (`hxxp://`, `[.]`) and Markdown table escaping for untrusted strings
- UTF-16LE string extraction and TLS callback / overlay entropy checks
- Modular package layout (`parser`, `strings_iocs`, `attack`, `scoring`, `reporting`)
- YARA rule scaffolding export

## Disclaimer
For educational and authorized security analysis only. Always handle unknown binaries inside an isolated virtual machine with networking disabled.
