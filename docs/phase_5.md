# Phase 5 | Reproducible latency and size measurements

Run from the HPQ-Crypto root with Phases 1–4 installed, including requirements-e06.txt.
Use a quiet system with stable power settings. Replace the path with your own log.

    python -m experiments.phase5 --phase4 results/raw/phase4_ff70f22cbf3f.csv

Add --quick for a smoke test only. Omit --phase4 to skip the separate CSV
audit if the source log is unavailable. The audit rejects duplicates, missing
cases, unexpected outcomes, incorrect verdicts and unexpected final file states.
It checks the record contents, not the provenance of the measurements.

## Full run

- A single process uses perf_counter_ns and randomized suite order per round
  with seed 202612. Random cryptographic data comes from independent sources.
- 30 warm-up rounds then 1,000 measured rounds for each of five suites.
  Generate measures recipient private key creation. Sender includes public bundle
  import, pin verification, key establishment, header construction and HKDF.
  Receiver includes header parsing, recipient comparison, recovery and HKDF.
  No separate HKDF timing is claimed. Public bundle preparation is outside timing.
- The E06 comparison uses pqcrypto for all three ML-KEM parameter sets and
  measures key generation, encapsulation and decapsulation separately.
  Compare within this group. Do not conflate it with the cryptography backend.
- For each of 1 KiB, 100 KiB, 1 MiB, 10 MiB and 50 MiB use a shared synthetic
  payload, 3 warm-up rounds and 30 measured rounds per suite. Encryption
  and decryption include the whole in-memory envelope operation, including
  fresh key establishment. Do not add the keys group to these times.
  Exclude disk I/O, long-term key generation and post-operation comparisons.
- Verify recovered secrets and exact bytes outside the timer. The run stops on
  a mismatch. No samples are dropped after warm-up. Time includes Python
  call overhead and operating system scheduling. No CPU affinity is enforced.
- Raw observations are in ns. Summary timing fields are in microseconds.
  Sample SD uses n-1. P95 uses inclusive interpolation. With 30 repetitions
  the tail estimate is descriptive. Overhead is extra bytes / input bytes × 100.
- 15,000 suite + 9,000 E06 + 1,500 payload observations = 25,500 rows across
  74 groups. These are timings, not independent files or security guarantees.

The unique results/phase5_full_* folder and sibling ZIP contain raw.csv,
summary.csv, run.json, four PNGs and the audited phase4.csv when supplied.
Check the mode field before reporting. Keep the original local run and
record CPU model, power settings and workload separately. No personal input
files or secret key material are needed.

AI assistance: ChatGPT prepared the runner, tests and methods. Record your
own execution, interpretation and modifications in the submission.
