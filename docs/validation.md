# Validation record

## Student workstation

The original Windows run used CPython 3.11.18, cryptography 51.0.1 and OpenSSL
4.1.1. The Phase 6.1 console result was 305 passed in 10.14 seconds.
The original CLI demonstration recovered the Hybrid768 file and the student
confirmed matching SHA-256 hashes using both the Python CLI and PowerShell.
The observed Phase 3 demo covered 20 combinations. The reference directory
contains Phase 4 and 5 records from the supplied full run 76ff70fc. The
Phase 3 raw CSV was not included in that archive. Running demo_files
generates a new independent CSV.

## Phase 8 clean reproduction

The package was assembled from staged project sources. The initial environment
checker and 12 tests were reconstructed from the earlier setup instructions.
This is not a byte-for-byte audit of the student's local checkout.
A clean Linux CPython 3.11.18 virtual environment installed requirements.txt.
pip check found no conflicts. All four backend checks, 305 pytest tests and
20 disposable file combinations passed. The quick benchmark produced 210
observations. The reference verifier checked 80 cases and all 74 timing groups.
The Linux smoke run does not replace the Windows timing data. Test suite
duration is not an encryption benchmark.
