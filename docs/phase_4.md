# Phase 4 | Functional acceptance and failure handling

Run from the HPQ-Crypto root after Phase 3. No credentials or real files
are required. Each run creates new temporary recipients and isolated paths.

    python -m experiments.security_evaluation
    python -m pytest tests/test_phase4.py -q
    python -m pytest -q -rs

The runner saves results/raw/phase4_<run>.csv. A nonzero exit status
indicates a failure. Keep failing rows and document any reruns.
Each of the five suites uses one fresh package of 1024 synthetic bytes.
Changes are independent copies of that package.

| Case | Expected outcome | Output |
|---|---|---|
| valid | ACCEPTED | EXACT original bytes |
| magic, version, suite_id, recipient_id, salt | REJECTED | ABSENT |
| key_material, nonce, ciphertext, tag | REJECTED | ABSENT |
| truncated, appended, empty_package | REJECTED | ABSENT |
| wrong_recipient, wrong_policy | REJECTED | ABSENT |
| existing_output | EXISTS | PRESERVED |

Each named field change flips one bit. key_material selects the last
byte of the header, the X25519 public field for CLASSICAL and the KEM
ciphertext for the remaining suites. Hybrid ephemeral keys are not separately
varied here. A single rejection may occur at framing, recipient validation,
key establishment or AEAD. No specific rejection stage is inferred.

The verdict compares both observed status and final file state. Extra
files in the case directory fail the check. The 80 rows are functional
cases, separate from the seven pytest tests. They are not a security
probability or a measure of execution speed. The checks cannot establish
absence of transient writes, sender identity, replay prevention, formal
hybrid security, quantum resistance or safety of a production deployment.

For the report, summarize accepted/exact, rejected/absent and exists/preserved
separately using your own CSV. Include the run environment and limitations.
AI assistance: ChatGPT drafted the runner, tests and notes. Record the
review, local execution and any revisions you performed.
