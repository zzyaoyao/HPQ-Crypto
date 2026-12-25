# Phase 1.4 | AES-256-GCM

From the project root run `python -m pytest tests/test_aes_gcm.py -q`.
Then run `python -m pytest -q -rs` and `python -m pip check`.

Use a new HKDF-derived 32-byte key for each file. Never reuse a key/nonce pair.
The sender calls encrypt(key, plaintext, aad=header). Keep the returned
12-byte nonce and sealed bytes (ciphertext followed by a 16-byte tag).
This adds 28 bytes before counting headers or key establishment.
The header is public. Supply exactly the same bytes to both operations.

The receiver calls decrypt(key, nonce, sealed, aad=header). Write the result
only after successful return. Reject malformed input and InvalidTag.
Do not retry with a weaker mode. Do not log keys, plaintext or shared secrets.
The tests use synthetic data and a fixed decryption fixture only.

This one-shot implementation holds the message in memory. It does not define
a container, prove nonce uniqueness or authenticate a sender identity.
Phase 2 must specify the header, key establishment and protocol binding.

References
- https://csrc.nist.gov/pubs/sp/800/38/d/final
- https://cryptography.io/en/latest/hazmat/primitives/aead/

AI assistance: ChatGPT drafted the module, tests and note. Document personal
review, modifications and local results in the submission.
