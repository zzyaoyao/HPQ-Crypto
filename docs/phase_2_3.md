# Phase 2.3 | File-key establishment

Run from the HPQ-Crypto root after installing Phases 1 through 2.2.

    python -m scripts.demo_key_establishment
    python -m pytest tests/test_key_establishment.py -q
    python -m pytest -q -rs

## Contract

The local demo generates disposable keys and simulates trusted pin delivery.
In a deployment Alice needs an independently authenticated recipient fingerprint
and locally configured suite. Never copy the pin from an untrusted bundle.
The sender calls establish_sender(public_bytes, expected=suite, trusted_id=pin)
once per file. Transmit only the header alongside the eventual nonce and sealed
payload. Never serialize SenderResult or log either endpoint's key.

Bob calls establish_receiver(keys, raw_header, expected=suite). Key agreement
is provisional until successful AES-GCM decryption with the exact raw header
as AAD. Treat all failures as rejection without fallback or plaintext release.

| Mode | HKDF input in byte order | Header bytes |
|---|---|---:|
| CLASSICAL | X25519 | 102 |
| PQ768 | ML-KEM-768 | 1158 |
| HYBRID768 | X25519 then ML-KEM-768 | 1190 |
| PQ1024 | ML-KEM-1024 | 1638 |
| HYBRID1024 | X25519 then ML-KEM-1024 | 1670 |

Each component contributes 32 bytes. Phase 1.3 uses a fresh 32-byte salt
and the Phase 2.1 header as context after its fixed domain prefix.
The resulting file key is always 32 bytes.

## Evidence and limits

Tests independently recompute the schedule using direct library calls,
wire offsets and the specified ordering. They also exercise separate files,
recipient mismatch, restored keys and changed salt. A modified salt can
yield a different candidate key without a parser error. The AES-GCM check
in the negative test rejects the original sealed payload.

The recomputation shares the same cryptographic library. These are functional
tests of an experimental composition. They do not establish hybrid security,
sender identity, replay protection or forward secrecy. Phase 2.4 will test
the complete envelope. See phase_2_1_protocol.md and phase_2_1_threat_model.md.

AI disclosure: ChatGPT drafted the code, demo, tests and note. Record your
own review, local results and changes for submission.
