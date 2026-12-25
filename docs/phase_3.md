# Phase 3 | Disk files and command line

Use the project root and existing hpqcrypto environment. Install the Phase 1–2
files first. Only the sample generator needs Pillow (tested with 13.0.0).
Run these commands in PowerShell.

    python -m scripts.demo_files
    python -m pytest tests/test_file_crypto.py -q
    python -m pytest -q -rs
    python -m pip check

The demo uses a temporary directory for synthetic TXT, PNG, PDF and ZIP files.
It tests all five suites on identical inputs and verifies bytes and SHA-256.
Only the local CSV in results/raw persists. PDF timestamps can vary by run.
This CSV records sizes, not performance timings.

## Local CLI exercise

Use disposable, non-sensitive sample data. Choose a new directory for each
key pair. Enter a strong passphrase interactively and keep it separate.
Never commit secrets, even encrypted. Only recipient.pub may be distributed.
Verify its full fingerprint independently. In this single-user exercise,
copy the fingerprint printed during key generation into the prompt below.

```powershell
python -m scripts.hpq keygen --suite HYBRID768 --keys secrets/bob
$pin = Read-Host 'Paste the 64 hexadecimal characters from keygen'
New-Item -ItemType Directory -Force data/samples | Out-Null
'HPQ-Crypto sample' | Out-File -Encoding utf8 -NoClobber data/samples/demo.txt
python -m scripts.hpq encrypt --suite HYBRID768 --pin $pin --public secrets/bob/recipient.pub data/samples/demo.txt data/encrypted/demo.hpq
python -m scripts.hpq decrypt --suite HYBRID768 --pin $pin --keys secrets/bob data/encrypted/demo.hpq data/decrypted/demo.txt
python -m scripts.hpq verify data/samples/demo.txt data/decrypted/demo.txt
```

Expect SHA-256 MATCH. Substitute other source and destination paths as needed.
Quote paths containing spaces. No filename or extension is stored. Reuse
existing keys and the recorded pin for old files. Do not run keygen again
for the same directory. For each new encryption or decryption use a new
output name. Verification compares file hashes, not sender identity.

## Limits

This educational design processes a whole message in memory. The application
limit is 64 MiB of plaintext per file. Use trusted, private local directories
and regular files. Windows uses a same-directory rename, POSIX uses hard
links. Filesystems must support those operations. Failed authentication
creates no plaintext output. An abrupt process termination after successful
authentication may leave a temporary file. The CLI stores encrypted PKCS8
components locally. It does not manage OS permissions on Windows or supply
a credential vault, replay prevention or sender authentication.

AI disclosure: ChatGPT generated the CLI, file operations, demo, tests and
documentation. Record local testing, personal contributions and revisions.
