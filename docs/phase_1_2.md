# Phase 1.2 | ML-KEM

From the project root run `python -m pytest tests/test_post_quantum.py -q`.
The main application uses cryptography 51.0.1, defaults to ML-KEM-768
and also supports 1024. No automatic fallback. Authenticate public keys
separately. Pass the secret to the protocol KDF. Do not log secrets.
Successful decapsulation alone does not authenticate a message.

For the optional E06 experiment install `python -m pip install -r requirements-e06.txt`
and run `python -m pytest -q -rs`. Check for skips. E06 uses pqcrypto 1.0.0
for all three parameter sets. Its encapsulation returns ciphertext first,
whereas src.post_quantum returns the secret first. Tests check both directions
of interoperability for 768 and 1024. Do not combine timings from different
libraries into one parameter comparison. No performance measurements yet.

References
- https://doi.org/10.6028/NIST.FIPS.203
- https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mlkem/
- https://pypi.org/project/pqcrypto/1.0.0/

AI assistance disclosure draft: ChatGPT generated the Phase 1.2 wrappers,
tests and this note. Document your own review, local execution and changes
before submission.
