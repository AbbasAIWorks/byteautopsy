# Contributing to ByteAutopsy

Contributions—including new MITRE ATT&CK API mappings, PE header anomaly checks, and parser robustness tests—are welcome.

## Development Setup
```bash
git clone [https://github.com/AbbasAIWorks/byteautopsy.git](https://github.com/AbbasAIWorks/byteautopsy.git)
cd byteautopsy
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt pytest
pytest tests -v
