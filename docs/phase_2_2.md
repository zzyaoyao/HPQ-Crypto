# Phase 2.2 | Recipient key management

Run from the project root with the existing Phase 1 and 2.1 dependencies.

    python -m pytest tests/test_recipient_keys.py -q
    python -m pytest -q -rs

## Trust and lifecycle

1. Bob generates RecipientKeys.generate(Suite.HYBRID768). His private components remain local.
2. Bob exports keys.public_bundle().to_bytes(). Its layout is ASCII HPQK,
   byte 1, the suite byte, then the raw X25519 and ML-KEM public keys
   selected by the suite. HPQK is separate from the HPQC encrypted-file header.
3. Alice obtains the complete 32-byte public_bundle.key_id through an
   independently authenticated channel. Never take the trusted pin from the
   same untrusted input. Call PublicBundle.from_bytes with expected and
   trusted_id. The direct constructor is for already trusted components.
4. Bob checks his local public bundle against the parsed header with
   check_header. Matching the recipient does not authenticate the sender
   or message. The subsequent protocol must still validate AEAD before release.
5. For local backup, encrypted_parts(password) returns a tuple of independently
   password-encrypted PKCS8 DER blobs. X25519 precedes ML-KEM when both
   are present. Restore only from local trusted storage with the original
   suite and separately pinned fingerprint. A new key requires a new pin.
   Retain old keys for files encrypted to those recipients.

## Example using temporary inputs only

```python
import os
from src.protocol_header import Suite
from src.recipient_keys import RecipientKeys, PublicBundle

suite = Suite.HYBRID768
bob = RecipientKeys.generate(suite)
public = bob.public_bundle()
pin = public.key_id  # Simulated trusted channel in this single-process example.
alice_view = PublicBundle.from_bytes(public.to_bytes(), expected=suite, trusted_id=pin)
password = os.urandom(32)  # Test only. Lost on exit.
parts = bob.encrypted_parts(password)
restored = RecipientKeys.restore(parts, password, expected=suite, trusted_id=pin)
assert restored.public_bundle() == alice_view
```

This module does not write files, manage passwords, promise memory erasure,
or implement a protected key store. Never log or commit passwords or private
components, even encrypted. Use a strong independently protected passphrase
for future storage. The tests use temporary synthetic inputs only.

Reference https://cryptography.io/en/latest/hazmat/primitives/asymmetric/serialization/
AI disclosure: ChatGPT generated the module, tests and note. Document your
review, local results and personal changes in the final submission.
