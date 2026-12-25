# HPQ-Crypto v1 threat model

An untrusted storage provider can observe, copy, modify, replace, truncate
or replay files. Endpoints, randomness and local suite policy are trusted.
The sender obtains an authentic recipient public-key bundle out of band.
A fingerprint inside a file cannot establish this trust.

| Event | Expected behavior or limitation |
|---|---|
| Unknown version, wrong suite or truncated header | Reject at framing or policy check |
| Changed salt with valid length | Parsing can succeed. Later AEAD must reject the altered original package |
| Wrong recipient | Compare the local fingerprint before processing. Require valid AEAD regardless |
| Entire new file made with public keys | May decrypt successfully. No sender identity guarantee |
| Replay of a valid file | Accepted without an external replay registry |
| Recipient private keys later exposed | No forward secrecy guarantee for archived files |
| Metadata observation | Size, suite and repeated recipient fingerprint are visible |

Phase 2.1 tests framing only. The planned authenticated workflow needs
integration tests for tampering and wrong keys before any end-to-end claims.
No side-channel evaluation, quantum experiment or formal security proof
is claimed. Use synthetic inputs for demonstrations.
