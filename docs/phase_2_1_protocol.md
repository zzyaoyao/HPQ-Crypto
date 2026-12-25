# HPQ-Crypto v1 protocol draft

Phase 2.1 implements only the header and recipient fingerprint. The remainder
is the proposed contract for later integration. This educational format is
independent of TLS, HPKE and standardized hybrid KEM encodings.

## Question and scope

How many bytes does each key establishment option add when all use the same
AES-256-GCM payload and HKDF-SHA256 interface? Compare IDs 1, 2 and 3 first.
IDs 4 and 5 are extensions. ML-KEM-512 is limited to separate E06 experiments.

## Canonical encoding

One file contains H || nonce[12] || ciphertext[plaintext length] || tag[16].
All sizes are bytes. Concatenation has no separators. All integer fields are
unsigned single bytes. H has these zero-based offsets.

| Offset | Bytes | Field |
|---|---:|---|
| 0 | 4 | ASCII HPQC |
| 4 | 1 | Version 1 |
| 5 | 1 | Suite ID |
| 6 | 32 | Recipient bundle fingerprint |
| 38 | 32 | Fresh public HKDF salt |
| 70 | X | Sender ephemeral raw X25519 public key |
| 70 + X | C | ML-KEM encapsulation ciphertext |

| ID | Mode | X | C | Header | Total overhead |
|---|---|---:|---:|---:|---:|
| 1 | X25519 | 32 | 0 | 102 | 130 |
| 2 | ML-KEM-768 | 0 | 1088 | 1158 | 1186 |
| 3 | X25519 and ML-KEM-768 | 32 | 1088 | 1190 | 1218 |
| 4 | ML-KEM-1024 | 0 | 1568 | 1638 | 1666 |
| 5 | X25519 and ML-KEM-1024 | 32 | 1568 | 1670 | 1698 |

These are calculated wire lengths, excluding key distribution, filenames,
external metadata and text encoding. No padding or file name is included.
The last 16 bytes of the AESGCM result already contain the tag.

Fingerprint = SHA-256(ASCII "HPQC/recipient/v1" || 0x00 || suite byte ||
recipient raw X25519 public key || recipient raw ML-KEM public key).
Omit absent fields. Public ML-KEM keys are 1184 or 1568 bytes respectively.
Use a trusted recipient bundle. Recompute the fingerprint locally.

## Planned sender and receiver

1. Fix the suite from local policy. Generate a fresh sender X25519 pair where
   required. Encapsulate to the trusted recipient ML-KEM key where required.
2. Encode H. Input to derive_file_key is the 32-byte X25519 secret for ID 1,
   the 32-byte KEM secret for IDs 2 and 4, or X25519 secret followed by KEM
   secret for IDs 3 and 5. This is an experimental composition, with no
   claim of proven robustness to a compromised component.
3. Use H.salt as salt and the exact encoded H as context in Phase 1.3.
   Use the same H as AAD in Phase 1.4. The nonce is generated inside encrypt.
4. Receiver requires at least header_size(expected) + 28 bytes. Slice exactly
   the header length, call Header.decode with the local suite, verify the
   fingerprint and validate key inputs via the established library APIs.
   Recover the same input in the same order and derive the file key.
5. Authenticate before writing plaintext. Reject errors uniformly. Never
   retry a different suite. Decapsulation alone cannot confirm success.

## Verification

Run python -m pytest tests/test_protocol_header.py -q from the repository root.
The 20 tests cover layouts, malformed fields, policy and the difference
between structural decoding and authentication. Synthetic fields are fixtures.

References
- https://www.rfc-editor.org/rfc/rfc7748#section-6.1
- https://doi.org/10.6028/NIST.FIPS.203
- https://www.rfc-editor.org/rfc/rfc5869#section-3.2
- https://www.rfc-editor.org/rfc/rfc9794
- https://doi.org/10.6028/NIST.SP.800-38D

ChatGPT drafted this specification, threat model, codec and tests.
Document personal review, execution and modifications before submitting.
