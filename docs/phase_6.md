# HPQ-Crypto | Interactive Dashboard

## Setup

Extract this add-on into the existing HPQ-Crypto project root with Phases 1–5.
Use the hpqcrypto environment in PyCharm PowerShell.

    python -m pytest tests/test_dashboard.py -q
    python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501 --theme.base light --theme.primaryColor "#116C88" --browser.gatherUsageStats false

Alternatively run `.\start_dashboard.bat` in the activated terminal.
Open http://127.0.0.1:8501 and stop with Ctrl+C. If the port is busy, change
the command to 8502. Streamlit 1.69.0 is already in the project requirements.

## Five-minute demo

- 0:00–0:45 Overview. Explain the migration question and fixed envelope size.
- 0:45–1:35 Select Hybrid768. In Key Management, generate temporary keys.
  Describe the conventional and post-quantum components and the fingerprint.
- 1:35–2:45 File Encryption, Round trip, built-in sample, Round trip file.
  Show 1024 input bytes, 2242 output bytes, 1218 extra bytes and matching
  digests. Download a package. Keep the same session for the Decrypt action.
- 2:45–3:45 Security Evaluation, Live checks, Run 16 checks. Distinguish
  rejected packages from successful recovery and preservation of existing files.
- 3:45–4:30 Performance Dashboard. Select encrypt, compare 1 KiB and 50 MiB.
  The recorded median relative differences are 81.13% and 1.85%. These are
  in-memory results for this run. See the separate bootstrap analysis.
- 4:30–5:00 Discuss limits and personal contributions. No formal proof,
  sender authentication, replay prevention or production deployment.

## Existing Bob keys

Select Hybrid768 and Key Management, Load from disk. Enter bob, the original
64-character independently recorded public fingerprint and the local password.
The app reads secrets/bob/part0.key and part1.key, just like the CLI. If you
previously kept the trusted pin in PowerShell, use $pin in that same shell.
Do not paste passwords into commands or record password entry in the video.
Use Decrypt with data/encrypted/demo.hpq and compare the recovered SHA-256.
If a key operation fails, check the active fingerprint before proceeding.

## Local usage and data boundaries

Run on a trusted personal machine, loopback only. This is not a hosted
multi-user service. Use test files. Input and output bytes pass through
the Python server and browser, and downloads persist. File encryption is
one-shot, with a 64 MiB plaintext limit. The package omits the filename.
Use trusted test names. Keep private keys, passwords and local downloads
out of version control. Only share public bundles with a separate trusted
pin. Do not open untrusted recovered files.

Temporary keys live in the current Streamlit session. Each suite has its
own slot. Opening an existing key or creating a disk key replaces that slot.
Clear session keys clears all slots and the displayed file result. It does
not erase downloaded files, disk keys or guarantee memory wiping. Disk key
creation uses the CLI format, requires a new folder and at least 12 password
characters. Use a strong unique passphrase. Preserve the fingerprint.

## Provenance

dashboard_data contains the unmodified summary.csv, phase4.csv and run.json
from phase5_full_76ff70fc.zip. The overview sizes follow the v1 format.
The performance page uses all 74 aggregate groups from 25,500 observations.
Phase 4 history is separate from the live temporary 16-case matrix. Live
checks use fresh keys, not your loaded recipient. No timings are generated
by the user interface. Keep the full Phase 5 archive for reproducibility.

AI disclosure: ChatGPT assisted in UI development, integration, tests and
documentation. Document your actual testing and changes in the final report.
