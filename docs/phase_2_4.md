# Phase 2.4 | In-memory HPQC v1 envelopes

Requires Phases 1 through 2.3. From the repository root run

    python -m scripts.demo_envelope
    python -m pytest tests/test_envelope.py -q
    python -m pytest -q -rs

## API

The sender calls encrypt_bytes(plaintext, public_bytes, expected=suite,
trusted_id=pin). Obtain the recipient pin over an independent authenticated
channel. The local demonstration simulates that channel in one process.
The receiver calls decrypt_bytes(package, keys, expected=suite).
Set expected from local policy. Never negotiate from unauthenticated input.

Encoding is header || nonce[12] || ciphertext || tag[16]. The original
header bytes serve as HKDF context and GCM associated data. The returned
bytes may be empty after successful authentication. On EnvelopeError,
release no plaintext and never retry another suite. Type errors signal
incorrect API use. No files are written by this module.

## Reproducible demo

The demo encrypts bytes 0 through 255 repeated four times with fresh keys.
It compares every recovered byte and flips one tag bit in a separate copy.
The following lengths were measured in the development environment.
They exclude recipient public key distribution and filesystem metadata.

| Suite | Input bytes | Package bytes | Extra bytes | Restore | Changed tag |
|---|---:|---:|---:|---|---|
| CLASSICAL | 1024 | 1154 | 130 | PASS | REJECTED |
| PQ768 | 1024 | 2210 | 1186 | PASS | REJECTED |
| HYBRID768 | 1024 | 2242 | 1218 | PASS | REJECTED |
| PQ1024 | 1024 | 2690 | 1666 | PASS | REJECTED |
| HYBRID1024 | 1024 | 2722 | 1698 | PASS | REJECTED |

The 80 tests cover four input sizes, layout, recovery after restoring
private keys, eight modifications, wrong recipient and wrong local policy
for each suite. These are functional checks. No formal security claim,
sender identity verification, replay defense or streaming is provided.
Do not use pytest duration as an algorithm performance measurement.
See phase_2_1_protocol.md and phase_2_1_threat_model.md.

AI assistance: ChatGPT drafted this code, tests, demo and note. Record your
own execution, review and modifications before submission.
