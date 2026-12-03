# Reproducing and verifying E34

1. Download every file of this bundle into one directory.
2. Save `verify_e34.py.txt` as `verify_e34.py`; `pip install cryptography`.
3. `python3 verify_e34.py .` -- `result` must be `INTACT`; it must reject every object in MALICIOUS.json.

The verifier imports nothing from CAIN. Implementation source is not published; SIGNATURE.json carries sha256 commitments to it.
