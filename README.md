# HPQ-Crypto

**Design and Security Performance Analysis of a Hybrid Post-Quantum Encryption System Based on X25519 and ML-KEM**

Advanced Cryptography · Individual final project · Research prototype

How much latency and storage does adding X25519 to ML-KEM-768 cost when all
suites share the same AES-256-GCM payload format? In the recorded Windows
run, Hybrid768 added **32 bytes per envelope** over PQ768. Its median
encryption time increased by **81.13% for 1 KiB** and **1.85% for 50 MiB**.
These results describe this implementation and run.

**Submission status** · [Report and video checklist](report/README.md).
The PDF and video are pending. This source snapshot supports reproduction.

![Interactive dashboard showing the recorded 1 MiB comparison](docs/dashboard.png)

## Reproduce the project

From the repository root in Anaconda Prompt or PowerShell, use a fresh
64-bit CPython 3.11 environment. If hpqcrypto already exists, activate it
or use a different name for the clean installation.

```powershell
conda create -n hpqcrypto python=3.11 -y
conda activate hpqcrypto
python -m pip install -r requirements.txt
python -m pip check
python -m scripts.check_environment
python -m pytest -q
python -m scripts.verify_results
```

The expected result is **305 passed** with no skipped tests. The environment
suite checks the Python minor version and the pinned experiment packages.
The verifier checks 80 recorded scenarios, recalculates the descriptive
statistics for all 74 groups and checks the dashboard files against the archive.
No GPU, credentials, personal files or external datasets are required.

### Run the dashboard

```powershell
python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501 --browser.gatherUsageStats false --theme.base light
```

Open [localhost](http://127.0.0.1:8501). Choose Hybrid768, create a temporary
recipient under Key Management, then choose File Encryption → Round trip →
Use a built-in 1 KiB sample. Expect 1,024 source bytes, 2,242 package bytes
and matching SHA-256 values. In Security Evaluation, use Live checks for
a new 16-case run. Performance Dashboard displays the recorded benchmark.
See [dashboard guide](docs/phase_6.md) and [file CLI](docs/phase_3.md).
Use disposable files on a trusted local computer. Stop the server with Ctrl+C.

### Command-line validation

| Command | Expected outcome |
|---|---|
| `python -m scripts.demo_key_establishment` | Five matching 32-byte file keys |
| `python -m scripts.demo_envelope` | Five restored payloads and five rejected tag changes |
| `python -m scripts.demo_files` | 20/20 exact recoveries across TXT, PNG, PDF and ZIP |
| `python -m experiments.security_evaluation` | 80/80 expected outcomes and a new CSV |
| `python -m experiments.phase5 --quick --phase4 results/reference/phase4.csv` | 210 timing observations, for smoke testing only |
| `python -m experiments.phase5 --phase4 results/reference/phase4.csv` | 25,500 timings, 74 groups, four plots and a ZIP |
| `python -m scripts.compare_phase5` | Regenerate the paired bootstrap comparison using the recorded data |

The benchmark writes unique run folders under results/. The provided
reference files remain unchanged. For a new experiment replace the Phase 4
path with the CSV reported by the new security evaluation. To analyze a
different benchmark, pass its full ZIP to scripts.compare_phase5.

## System and method

1. The receiver generates the components required by the locally selected
   suite. The sender checks the public bundle against a fingerprint obtained
   over an independent trusted channel.
2. The sender performs ephemeral X25519, ML-KEM encapsulation or both. Hybrid
   mode places the X25519 secret before the ML-KEM secret in a fixed-width
   64-byte input. The recipient reconstructs it independently.
3. HKDF-SHA256 derives a 32-byte file key with a fresh 32-byte salt, a
   purpose label and the exact serialized header. AES-256-GCM authenticates
   that header as associated data. The package contains the header, 12-byte
   nonce, ciphertext and 16-byte tag.
4. The receiver enforces local suite policy and checks the recipient
   fingerprint. The file layer writes plaintext only after authentication
   succeeds and refuses to replace an existing destination.

[Protocol and field layout](docs/phase_2_1_protocol.md) ·
[Threat model](docs/phase_2_1_threat_model.md) ·
[Failure cases](docs/phase_4.md) · [Benchmark method](docs/phase_5.md)

## Recorded findings

Windows build 26300, Intel Core Ultra 7 270K Plus, 24 logical processors,
31.27 GiB visible RAM, Python 3.11.18, cryptography 51.0.1, pqcrypto 1.0.0.
The following medians use 1,000 trials per key operation and 30 trials per
payload size. File timings include key establishment and exclude disk I/O.

| Suite | Recipient generation (µs) | Sender (µs) | Receiver (µs) | 1 MiB encryption (µs) | Extra bytes |
|---|---:|---:|---:|---:|---:|
| Classical | 22.10 | 54.80 | 32.90 | 584.05 | 130 |
| PQ768 | 92.40 | 54.80 | 68.40 | 584.65 | 1,186 |
| Hybrid768 | 113.20 | 100.65 | 93.80 | 629.85 | 1,218 |
| PQ1024 | 127.70 | 73.40 | 90.80 | 596.60 | 1,666 |
| Hybrid1024 | 148.30 | 119.40 | 116.20 | 651.30 | 1,698 |

![Relative median latency with paired intervals](results/reference/HPQ-Phase5-Latency.png)

At 50 MiB the paired bootstrap interval for the relative encryption
difference spans approximately −2.07% to +2.71%. The run does not establish
a stable ranking for that size. E06 compares ML-KEM-512, 768 and 1024 on
pqcrypto only. Its timings are separate from the cryptography pipeline.

**Functional results** · Five successful recoveries, 70 rejected inputs
with no output file and five preserved destinations across five suites.
The 80 scenarios and 305 pytest tests overlap in purpose. They should
not be summed as independent security evidence.

[Raw timings](results/reference/raw.csv) · [Summary](results/reference/summary.csv) ·
[Failure matrix](results/reference/phase4.csv) · [Run metadata](results/reference/run.json) ·
[Bootstrap comparisons](results/reference/HPQ-Phase5-Comparisons.csv) ·
[Key operations](results/reference/keys.png) · [Latency](results/reference/latency.png) ·
[Overhead](results/reference/overhead.png) · [Parameter comparison](results/reference/E06.png)

## Scope and limitations

This is an experimental composition. Successful round trips and rejection
checks do not prove hybrid security or demonstrate resistance to a quantum
computer. The receiver fingerprint does not authenticate the sender.
Replay prevention, forward secrecy and a formal proof are outside scope.
The header reveals size, suite and a linkable recipient identifier. The
application limits plaintext to 64 MiB and processes it in memory. Public
key distribution is excluded from the byte counts.

## Contribution and disclosure

The student selected the topic, configured and operated the Windows
environment, integrated the staged releases, performed CLI recovery and
PowerShell hash verification, ran the test suite and experiments, and
checked the dashboard against the results. ChatGPT assisted with the
protocol design, generated substantial portions of the Python code,
automated tests, UI, technical documentation and analysis, and ran separate
Linux checks. The underlying cryptographic primitives come from third-party
libraries. See [implementation credits and references](docs/references.md).
The student should verify this disclosure against the submitted version.

## Repository map

| Path | Purpose |
|---|---|
| src/ | Cryptographic wrappers, protocol, keys, file I/O and dashboard adapter |
| scripts/ | Environment check, CLI, demos, analysis and release checks |
| experiments/ | Security matrix, benchmark and ML-KEM comparison |
| tests/ | Environment, unit, integration and dashboard tests |
| dashboard_data/ | Three recorded files consumed by the dashboard |
| results/reference/ | Frozen Windows dataset and derived figures |
| docs/ | Protocol, threat model, methods and validation notes |
| report/ | Phase 9 deliverables and status |

[Reproduction notes](docs/validation.md) · [Release checklist](docs/release.md)
